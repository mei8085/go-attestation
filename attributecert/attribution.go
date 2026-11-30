// Copyright 2026 Google Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not
// use this file except in compliance with the License. You may obtain a copy of
// the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
// License for the specific language governing permissions and limitations under
// the License.

package attributecert

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
)

var (
	// ErrInvalidMaterial indicates that the attribute certificate's holder
	// material or one of the candidate certificates is missing or malformed,
	// so no association can be derived from it.
	ErrInvalidMaterial = errors.New("attributecert: invalid certificate material")
	// ErrNoHolderMatch indicates that none of the candidate certificates is
	// identified by the attribute certificate's holder.
	ErrNoHolderMatch = errors.New("attributecert: no candidate certificate matches the holder")
	// ErrAmbiguousHolder indicates that more than one candidate certificate
	// is identified by the attribute certificate's holder, so the holder
	// association is not unique.
	ErrAmbiguousHolder = errors.New("attributecert: holder association is ambiguous")
	// ErrUntrustedSignature indicates that the attribute certificate's
	// signature did not verify against the issuer's public key.
	ErrUntrustedSignature = errors.New("attributecert: attribute certificate signature is not trusted")
)

// HolderAssociation records the basis on which the holder of a platform
// attribute certificate was associated with an endorsement certificate.
type HolderAssociation struct {
	// Certificate is the unique candidate certificate identified by the
	// attribute certificate's holder.
	Certificate *x509.Certificate
	// Issuer is the issuer name the holder asserts for the associated
	// certificate.
	Issuer pkix.Name
	// Serial is the serial number the holder asserts for the associated
	// certificate.
	Serial *big.Int
}

// MatchHolder returns the unique certificate from candidates that the
// attribute certificate's holder identifies, together with the basis of the
// association.
//
// A candidate matches when its issuer name equals the holder's issuer name
// (compared with X.501 distinguished name semantics, not by encoding) and
// its serial number equals the holder's serial number, as asserted by the
// holder's base certificate identifier (RFC 5755, Section 4.1). The result
// does not depend on the order of the candidates: if no candidate matches,
// the error wraps ErrNoHolderMatch; if more than one candidate matches, the
// association is ambiguous and the error wraps ErrAmbiguousHolder. If the
// holder material or any candidate is invalid, the error wraps
// ErrInvalidMaterial.
//
// MatchHolder does not modify the attribute certificate or the candidates.
func (c *AttributeCertificate) MatchHolder(candidates []*x509.Certificate) (*HolderAssociation, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: attribute certificate is nil", ErrInvalidMaterial)
	}
	if c.Holder.Serial == nil {
		return nil, fmt.Errorf("%w: holder serial number is missing", ErrInvalidMaterial)
	}
	if len(c.Holder.Issuer.Names) == 0 {
		return nil, fmt.Errorf("%w: holder issuer name is empty", ErrInvalidMaterial)
	}
	var match *x509.Certificate
	for i, candidate := range candidates {
		if candidate == nil {
			return nil, fmt.Errorf("%w: candidate %d is nil", ErrInvalidMaterial, i)
		}
		if candidate.SerialNumber == nil {
			return nil, fmt.Errorf("%w: candidate %d has no serial number", ErrInvalidMaterial, i)
		}
		if candidate.SerialNumber.Cmp(c.Holder.Serial) != 0 {
			continue
		}
		if !namesEqual(candidate.Issuer, c.Holder.Issuer) {
			continue
		}
		if match != nil {
			return nil, fmt.Errorf("%w: candidates match holder issuer %q with serial %x more than once",
				ErrAmbiguousHolder, c.Holder.Issuer.String(), c.Holder.Serial.Bytes())
		}
		match = candidate
	}
	if match == nil {
		return nil, fmt.Errorf("%w: holder issuer %q, serial %x",
			ErrNoHolderMatch, c.Holder.Issuer.String(), c.Holder.Serial.Bytes())
	}
	return &HolderAssociation{
		Certificate: match,
		Issuer:      c.Holder.Issuer,
		Serial:      new(big.Int).Set(c.Holder.Serial),
	}, nil
}

// Attribution is the result of attributing a platform attribute certificate
// to an endorsement certificate. Signature trust and the holder association
// are expressed independently: both must hold for an Attribution to be
// delivered.
type Attribution struct {
	// SignatureTrusted reports that the attribute certificate's signature
	// verified against the issuer's public key.
	SignatureTrusted bool
	// Holder is the unique association between the attribute certificate's
	// holder and a candidate endorsement certificate.
	Holder *HolderAssociation
}

// Attribute verifies the attribute certificate's signature against issuer
// and associates the holder with exactly one of the candidate endorsement
// certificates.
//
// The two conditions are checked and reported independently: if the
// signature does not verify, the error wraps ErrUntrustedSignature;
// otherwise, if the holder cannot be uniquely associated with a candidate,
// the error is one of the MatchHolder errors. The holder identity is only
// resolved once the signature has been verified, and the attributed platform
// claim is only delivered when both conditions hold. Attribute does not
// modify the attribute certificate, the issuer, or the candidates.
func (c *AttributeCertificate) Attribute(issuer *x509.Certificate, candidates []*x509.Certificate) (*Attribution, error) {
	if issuer == nil {
		return nil, fmt.Errorf("%w: issuer certificate is nil", ErrInvalidMaterial)
	}
	if err := c.CheckSignatureFrom(issuer); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUntrustedSignature, err)
	}
	holder, err := c.MatchHolder(candidates)
	if err != nil {
		return nil, err
	}
	return &Attribution{
		SignatureTrusted: true,
		Holder:           holder,
	}, nil
}

// namesEqual reports whether a and b are the same X.501 distinguished name,
// compared by certificate semantics rather than by encoding: the names are
// equal when their RDN sequences contain equal RDNs in order, where each RDN
// is compared as a set of attribute type and value assertions and string
// values are compared case-insensitively as specified by RFC 5280,
// Section 7.1.
func namesEqual(a, b pkix.Name) bool {
	ardn, brdn := a.ToRDNSequence(), b.ToRDNSequence()
	if len(ardn) != len(brdn) {
		return false
	}
	for i := range ardn {
		if !rdnEqual(ardn[i], brdn[i]) {
			return false
		}
	}
	return true
}

// rdnEqual compares two relative distinguished names as sets of attribute
// type and value assertions.
func rdnEqual(a, b pkix.RelativeDistinguishedNameSET) bool {
	if len(a) != len(b) {
		return false
	}
	matched := make([]bool, len(b))
	for _, atvA := range a {
		found := false
		for j, atvB := range b {
			if matched[j] {
				continue
			}
			if atvEqual(atvA, atvB) {
				matched[j] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// atvEqual compares two attribute type and value assertions: the types must
// be the same OID, and string values are compared case-insensitively while
// other values are compared for deep equality.
func atvEqual(a, b pkix.AttributeTypeAndValue) bool {
	if !a.Type.Equal(b.Type) {
		return false
	}
	aStr, aOK := a.Value.(string)
	bStr, bOK := b.Value.(string)
	if aOK && bOK {
		return strings.EqualFold(aStr, bStr)
	}
	return reflect.DeepEqual(a.Value, b.Value)
}
