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

package attest

import (
	"crypto/sha256"
	"crypto/x509"
	"fmt"

	"github.com/google/go-attestation/attest/internal"
)

// EFIGUID is an EFI_GUID, as defined in section "2.3.1 Data Types" of the UEFI
// specification. The byte ordering matches the canonical on-the-wire layout
// found in UEFI_VARIABLE_DATA: the first three components are stored
// little-endian and the final 8 bytes are stored as-is.
type EFIGUID [16]byte

// String renders the GUID in the canonical xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
// text form, reversing the little-endian layout of the first three components.
func (g EFIGUID) String() string {
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		g[3], g[2], g[1], g[0],
		g[5], g[4],
		g[7], g[6],
		g[8], g[9],
		g[10], g[11], g[12], g[13], g[14], g[15])
}

// UEFI variable names for the standard secure boot trust stores. The names are
// the Unicode names logged in the UEFI_VARIABLE_DATA structure.
const (
	// SecureBootVariablePK is the Platform Key variable.
	SecureBootVariablePK = "PK"
	// SecureBootVariableKEK is the Key Exchange Key variable.
	SecureBootVariableKEK = "KEK"
	// SecureBootVariableDB is the authorized signature database variable.
	SecureBootVariableDB = "db"
	// SecureBootVariableDBX is the forbidden signature database variable.
	SecureBootVariableDBX = "dbx"
)

// BootStage identifies the point in the measured boot sequence at which an
// authorization was used. The separator event in PCR 7 delimits the firmware
// phase from the operating system loader phase.
type BootStage uint8

const (
	// BootStageUnknown indicates that the boot stage could not be determined.
	BootStageUnknown BootStage = iota
	// BootStagePreSeparator indicates that the authorization was used before
	// the PCR 7 separator, while the firmware was still in control.
	BootStagePreSeparator
	// BootStagePostSeparator indicates that the authorization was used after
	// the PCR 7 separator, for example by the operating system loader or shim.
	BootStagePostSeparator
)

func (s BootStage) String() string {
	switch s {
	case BootStagePreSeparator:
		return "pre-separator"
	case BootStagePostSeparator:
		return "post-separator"
	default:
		return "unknown"
	}
}

// TrustStoreLinkStrength describes how strongly an authorization can be linked
// back to a trust material variable (such as db) that was registered in
// firmware.
//
// The link is a separate claim from the measurement of the authorization
// event itself: the event digest proves that the authorization was measured,
// while the link strength describes whether the same trust material can be
// located in a registered trust store.
type TrustStoreLinkStrength uint8

const (
	// TrustStoreLinkUnknown indicates that there is no basis in the event log
	// to link the authorization to any registered trust store. This does not
	// mean that the authorization is invalid: it may be backed by a trust
	// store that is not measured into PCR 7, such as a shim Machine Owner Key
	// (MOK) variable.
	TrustStoreLinkUnknown TrustStoreLinkStrength = iota
	// TrustStoreLinkCertVerified indicates that the exact certificate carried
	// by the authorization event was found, byte-for-byte, in the referenced
	// registered trust store. This is a cryptographic-content match, not a
	// comparison of names or subjects.
	TrustStoreLinkCertVerified
	// TrustStoreLinkHashVerified indicates that a digest of the certificate
	// carried by the authorization event was found as an authorized hash entry
	// in the referenced registered trust store.
	TrustStoreLinkHashVerified
)

func (s TrustStoreLinkStrength) String() string {
	switch s {
	case TrustStoreLinkCertVerified:
		return "certificate verified in trust store"
	case TrustStoreLinkHashVerified:
		return "hash verified in trust store"
	default:
		return "unknown"
	}
}

// TrustStoreLink describes the relationship, if any, between an authorization
// that was actually used during boot and the trust material registered in
// firmware.
type TrustStoreLink struct {
	// Strength describes how the link was established. When no basis exists in
	// the measured log to connect the authorization to a registered trust
	// store, Strength is TrustStoreLinkUnknown and the remaining fields are
	// zero values.
	Strength TrustStoreLinkStrength
	// Variable identifies the EFI variable holding the trust store in which
	// the matching material was found (for example, the db variable). It is
	// only meaningful when Strength is not TrustStoreLinkUnknown.
	Variable UEFIVariable
}

// UEFIVariable identifies a UEFI variable by its vendor GUID and Unicode name.
type UEFIVariable struct {
	// GUID is the variable vendor GUID, corresponding to the VariableName field
	// of the UEFI_VARIABLE_DATA structure.
	GUID EFIGUID
	// Name is the Unicode variable name, such as "db", "dbx", "PK" or "KEK".
	Name string
}

// BootAuthority describes a single authorization that was actually used to
// validate an image during boot, as recorded by an EV_EFI_VARIABLE_AUTHORITY
// event in PCR 7.
//
// A BootAuthority is evidence about what was used, not about what was
// available. The certificates and hashes enumerated elsewhere in
// SecurebootState describe the complete trust stores registered with the
// firmware, most of which may never have been referenced by an authorization
// event. The entries in BootAuthorities are limited to authorizations whose use
// was measured.
type BootAuthority struct {
	// Certificate is the trust material carried by the authorization event,
	// when it encodes an X.509 certificate.
	Certificate *x509.Certificate
	// Stage identifies whether the authorization was used before or after the
	// PCR 7 separator.
	Stage BootStage
	// SourceVariable identifies the EFI variable that the firmware or boot
	// loader associated with this authorization event, as recorded in the
	// measured UEFI_VARIABLE_DATA.
	SourceVariable UEFIVariable
	// TrustStore links the authorization back to a trust material variable
	// registered in firmware, when such a link can be established from the
	// measured log. When the authorization cannot be traced to a registered
	// trust store, TrustStore.Strength is TrustStoreLinkUnknown.
	TrustStore TrustStoreLink
}

// RegisteredVariable describes a UEFI variable whose contents were measured
// into PCR 7 before the separator, and therefore represent trust material
// registered with the firmware.
type RegisteredVariable struct {
	// Variable identifies the EFI variable by its vendor GUID and name.
	Variable UEFIVariable
	// Certificates enumerates the X.509 certificates carried by the variable.
	// Their presence means the material was registered, not that it was used
	// to authorize anything during this boot.
	Certificates []x509.Certificate
	// Hashes enumerates the raw hash entries carried by the variable. Their
	// presence means the material was registered, not that it was used to
	// authorize anything during this boot.
	Hashes [][]byte
}

// registeredTrustMaterial indexes the contents of a measured trust store
// variable for linking authorization events back to their source.
type registeredTrustMaterial struct {
	variable UEFIVariable
	// certificates holds the parsed registered certificates.
	certificates []x509.Certificate
	// hashes holds the raw hash entries registered in the trust store.
	hashes [][]byte
	// certByDER holds the DER encoding of each registered certificate, keyed by
	// the SHA-256 digest of the encoding for constant-time membership checks.
	certByDER map[string]bool
	// hashIndex records the registered raw hash entries for membership checks.
	hashIndex map[string]bool
}

// trustMaterialFromVariable parses the certificates and hashes registered in a
// measured trust store variable and indexes them for later linking.
func trustMaterialFromVariable(v internal.UEFIVariableData) (*registeredTrustMaterial, error) {
	certs, hashes, err := v.SignatureData()
	if err != nil {
		return nil, err
	}
	m := &registeredTrustMaterial{
		variable: UEFIVariable{
			GUID: EFIGUID(v.Header.VariableName.Bytes()),
			Name: v.VarName(),
		},
		certificates: certs,
		hashes:       hashes,
		certByDER:    map[string]bool{},
		hashIndex:    map[string]bool{},
	}
	for i := range certs {
		digest := sha256.Sum256(certs[i].Raw)
		m.certByDER[string(digest[:])] = true
	}
	for _, h := range hashes {
		m.hashIndex[string(h)] = true
	}
	return m, nil
}

// link matches an authorization certificate against a registered trust store.
// An exact, byte-for-byte certificate match is reported as
// TrustStoreLinkCertVerified. A hash entry matching the SHA-256 digest of the
// certificate is reported as TrustStoreLinkHashVerified. Anything else is
// reported as TrustStoreLinkUnknown rather than guessed.
func (m *registeredTrustMaterial) link(cert x509.Certificate) TrustStoreLink {
	unknown := TrustStoreLink{Strength: TrustStoreLinkUnknown}
	if m == nil {
		return unknown
	}
	digest := sha256.Sum256(cert.Raw)
	if m.certByDER[string(digest[:])] {
		return TrustStoreLink{Strength: TrustStoreLinkCertVerified, Variable: m.variable}
	}
	if m.hashIndex[string(digest[:])] {
		return TrustStoreLink{Strength: TrustStoreLinkHashVerified, Variable: m.variable}
	}
	return unknown
}
