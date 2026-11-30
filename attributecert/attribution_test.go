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
	"math/big"
	"testing"
	"time"
)

// attributeTestFixture creates an attribute certificate signer, an EK
// signer, and two EK certificates, with an attribute certificate issued for
// the first EK certificate.
type attributeTestFixture struct {
	acSignerCert *x509.Certificate
	ekSignerCert *x509.Certificate
	ek1          *x509.Certificate
	ek2          *x509.Certificate
	ac           *AttributeCertificate
}

func newAttributeTestFixture(t *testing.T) *attributeTestFixture {
	t.Helper()

	acSignerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Test Attribute Cert Signer",
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	acSignerKey, acSignerCert := createKeyAndCert(t, acSignerTemplate, acSignerTemplate)

	ekSignerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Test EK Signer",
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	ekSignerKey, ekSignerCert := createKeyAndCert(t, ekSignerTemplate, ekSignerTemplate)

	ekTemplate := func(serial int64, cn string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject: pkix.Name{
				CommonName:   cn,
				Organization: []string{"Test Org"},
			},
			NotBefore: time.Now().Add(-time.Hour),
			NotAfter:  time.Now().Add(time.Hour),
		}
	}
	_, ek1 := signCert(t, ekTemplate(2, "Test EK 1"), ekSignerCert, ekSignerKey)
	_, ek2 := signCert(t, ekTemplate(3, "Test EK 2"), ekSignerCert, ekSignerKey)

	acBytes, err := CreateAttributeCertificateFor(ek1, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), acSignerCert, acSignerKey)
	if err != nil {
		t.Fatalf("CreateAttributeCertificateFor() failed: %v", err)
	}
	ac, err := ParseAttributeCertificate(acBytes)
	if err != nil {
		t.Fatalf("ParseAttributeCertificate() failed: %v", err)
	}

	return &attributeTestFixture{
		acSignerCert: acSignerCert,
		ekSignerCert: ekSignerCert,
		ek1:          ek1,
		ek2:          ek2,
		ac:           ac,
	}
}

func TestMatchHolder(t *testing.T) {
	f := newAttributeTestFixture(t)

	// The order of the candidates must not change the conclusion.
	for _, candidates := range [][]*x509.Certificate{
		{f.ek1, f.ek2},
		{f.ek2, f.ek1},
	} {
		assoc, err := f.ac.MatchHolder(candidates)
		if err != nil {
			t.Fatalf("MatchHolder() failed: %v", err)
		}
		if assoc.Certificate != f.ek1 {
			t.Errorf("MatchHolder() associated the wrong certificate, got subject %q, want %q",
				assoc.Certificate.Subject.String(), f.ek1.Subject.String())
		}
		// The association must retain its basis: the holder's issuer name and
		// serial number.
		if !namesEqual(assoc.Issuer, f.ekSignerCert.Subject) {
			t.Errorf("association issuer = %q, want %q", assoc.Issuer.String(), f.ekSignerCert.Subject.String())
		}
		if assoc.Serial.Cmp(f.ek1.SerialNumber) != 0 {
			t.Errorf("association serial = %v, want %v", assoc.Serial, f.ek1.SerialNumber)
		}
	}

	// Mutating the association must not rewrite the parsed attribute
	// certificate.
	assoc, err := f.ac.MatchHolder([]*x509.Certificate{f.ek1})
	if err != nil {
		t.Fatalf("MatchHolder() failed: %v", err)
	}
	assoc.Serial.SetInt64(999)
	if f.ac.Holder.Serial.Cmp(f.ek1.SerialNumber) != 0 {
		t.Errorf("MatchHolder() result aliases the attribute certificate holder serial")
	}
}

func TestMatchHolderErrors(t *testing.T) {
	f := newAttributeTestFixture(t)

	// Two distinct certificates with the same subject name and serial number
	// make the association ambiguous.
	dupTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName:   "Test EK 1",
			Organization: []string{"Test Org"},
		},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(time.Hour),
	}
	ekSignerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Test EK Signer",
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	ekSignerKey, ekSignerCert := createKeyAndCert(t, ekSignerTemplate, ekSignerTemplate)
	_, dup1 := signCert(t, dupTemplate, ekSignerCert, ekSignerKey)
	_, dup2 := signCert(t, dupTemplate, ekSignerCert, ekSignerKey)

	testCases := []struct {
		name       string
		ac         *AttributeCertificate
		candidates []*x509.Certificate
		wantErr    error
	}{
		{
			name:       "no matching candidate",
			ac:         f.ac,
			candidates: []*x509.Certificate{f.ek2},
			wantErr:    ErrNoHolderMatch,
		},
		{
			name:       "no candidates",
			ac:         f.ac,
			candidates: nil,
			wantErr:    ErrNoHolderMatch,
		},
		{
			name:       "ambiguous association",
			ac:         f.ac,
			candidates: []*x509.Certificate{dup1, dup2},
			wantErr:    ErrAmbiguousHolder,
		},
		{
			name:       "nil candidate",
			ac:         f.ac,
			candidates: []*x509.Certificate{f.ek2, nil},
			wantErr:    ErrInvalidMaterial,
		},
		{
			name:       "candidate without serial",
			ac:         f.ac,
			candidates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "Test EK 1"}}},
			wantErr:    ErrInvalidMaterial,
		},
		{
			name: "missing holder serial",
			ac: &AttributeCertificate{Holder: Certholder{
				Issuer: pkix.Name{CommonName: "Test EK Signer"},
			}},
			candidates: []*x509.Certificate{f.ek1},
			wantErr:    ErrInvalidMaterial,
		},
		{
			name: "empty holder issuer",
			ac: &AttributeCertificate{Holder: Certholder{
				Serial: big.NewInt(2),
			}},
			candidates: []*x509.Certificate{f.ek1},
			wantErr:    ErrInvalidMaterial,
		},
		{
			name:       "nil attribute certificate",
			ac:         nil,
			candidates: []*x509.Certificate{f.ek1},
			wantErr:    ErrInvalidMaterial,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assoc, err := tc.ac.MatchHolder(tc.candidates)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("MatchHolder() = %v, want error wrapping %v", err, tc.wantErr)
			}
			if assoc != nil {
				t.Errorf("MatchHolder() returned an association alongside the error: %+v", assoc)
			}
		})
	}
}

func TestNamesEqual(t *testing.T) {
	testCases := []struct {
		name string
		a    pkix.Name
		b    pkix.Name
		want bool
	}{
		{
			name: "identical names",
			a:    pkix.Name{CommonName: "Test EK", Organization: []string{"Test Org"}},
			b:    pkix.Name{CommonName: "Test EK", Organization: []string{"Test Org"}},
			want: true,
		},
		{
			// Distinguished name comparison is case-insensitive for string
			// values (RFC 5280, Section 7.1).
			name: "case difference",
			a:    pkix.Name{CommonName: "Test EK"},
			b:    pkix.Name{CommonName: "test ek"},
			want: true,
		},
		{
			name: "different common name",
			a:    pkix.Name{CommonName: "Test EK 1"},
			b:    pkix.Name{CommonName: "Test EK 2"},
			want: false,
		},
		{
			name: "different attribute count",
			a:    pkix.Name{CommonName: "Test EK"},
			b:    pkix.Name{CommonName: "Test EK", Organization: []string{"Test Org"}},
			want: false,
		},
		{
			name: "empty names",
			a:    pkix.Name{},
			b:    pkix.Name{},
			want: true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := namesEqual(tc.a, tc.b); got != tc.want {
				t.Errorf("namesEqual(%v, %v) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}

	// An RDN is a set: the order of assertions within it is not significant.
	rdnA := pkix.RelativeDistinguishedNameSET{
		{Type: []int{2, 5, 4, 3}, Value: "Test EK"},
		{Type: []int{2, 5, 4, 10}, Value: "Test Org"},
	}
	rdnB := pkix.RelativeDistinguishedNameSET{
		{Type: []int{2, 5, 4, 10}, Value: "Test Org"},
		{Type: []int{2, 5, 4, 3}, Value: "Test EK"},
	}
	if !rdnEqual(rdnA, rdnB) {
		t.Errorf("rdnEqual() = false for RDNs with reordered assertions, want true")
	}
}

func TestAttribute(t *testing.T) {
	f := newAttributeTestFixture(t)

	// Both signature trust and holder match hold: the attributed platform
	// claim is delivered.
	attribution, err := f.ac.Attribute(f.acSignerCert, []*x509.Certificate{f.ek2, f.ek1})
	if err != nil {
		t.Fatalf("Attribute() failed: %v", err)
	}
	if !attribution.SignatureTrusted {
		t.Errorf("Attribute() did not report a trusted signature")
	}
	if attribution.Holder == nil || attribution.Holder.Certificate != f.ek1 {
		t.Errorf("Attribute() did not associate the holder with the EK certificate")
	}

	// An untrusted signature is reported independently of the holder match:
	// even with a matching candidate present, no attribution is delivered.
	wrongIssuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Wrong Signer",
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	_, wrongIssuerCert := createKeyAndCert(t, wrongIssuerTemplate, wrongIssuerTemplate)

	attribution, err = f.ac.Attribute(wrongIssuerCert, []*x509.Certificate{f.ek1})
	if !errors.Is(err, ErrUntrustedSignature) {
		t.Errorf("Attribute() with wrong issuer = %v, want error wrapping ErrUntrustedSignature", err)
	}
	if attribution != nil {
		t.Errorf("Attribute() delivered an attribution despite the untrusted signature: %+v", attribution)
	}

	// A trusted signature with no matching holder is reported independently.
	attribution, err = f.ac.Attribute(f.acSignerCert, []*x509.Certificate{f.ek2})
	if !errors.Is(err, ErrNoHolderMatch) {
		t.Errorf("Attribute() without matching candidate = %v, want error wrapping ErrNoHolderMatch", err)
	}
	if attribution != nil {
		t.Errorf("Attribute() delivered an attribution without a holder match: %+v", attribution)
	}

	// A nil issuer is invalid material.
	if _, err := f.ac.Attribute(nil, []*x509.Certificate{f.ek1}); !errors.Is(err, ErrInvalidMaterial) {
		t.Errorf("Attribute() with nil issuer = %v, want error wrapping ErrInvalidMaterial", err)
	}
}
