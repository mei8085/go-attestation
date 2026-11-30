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
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"testing"
	"unicode/utf16"

	"github.com/google/go-attestation/attest/internal"
	"github.com/google/go-cmp/cmp"
)

// efiGlobalVariable is the EFI_GLOBAL_VARIABLE GUID, in on-the-wire byte order.
var efiGlobalVariable = EFIGUID{0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c}

// efiImageSecurityDatabaseGUID is the EFI_IMAGE_SECURITY_DATABASE_GUID, in
// on-the-wire byte order.
var efiImageSecurityDatabaseGUID = EFIGUID{0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f}

// shimLockGUID is the GUID shim uses for its own authority variables, in
// on-the-wire byte order.
var shimLockGUID = EFIGUID{0x50, 0xab, 0x5d, 0x60, 0x46, 0xe0, 0x00, 0x43, 0xab, 0xb6, 0x3d, 0xd8, 0x10, 0xdd, 0x8b, 0x23}

// certX509SigGUID is the EFI_SIGNATURE_LIST type GUID for X.509 certificates,
// in on-the-wire byte order.
var certX509SigGUID = [16]byte{0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}

// hashSHA256SigGUID is the EFI_SIGNATURE_LIST type GUID for raw SHA-256
// hashes, in on-the-wire byte order.
var hashSHA256SigGUID = [16]byte{0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28}

// testCert holds a generated certificate together with its raw DER encoding.
type testCert struct {
	cert *x509.Certificate
	raw  []byte
}

func mustGenerateCert(t *testing.T, cn string) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key for %q: %v", cn, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating certificate for %q: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing certificate for %q: %v", cn, err)
	}
	return testCert{cert: cert, raw: der}
}

// uefiVariableData builds the UEFI_VARIABLE_DATA payload of an event.
func uefiVariableData(guid EFIGUID, name string, variableData []byte) []byte {
	buf := &bytes.Buffer{}
	buf.Write(guid[:])

	hdr := make([]byte, 16)
	unicode := utf16.Encode([]rune(name))
	binary.LittleEndian.PutUint64(hdr[0:8], uint64(len(unicode)))
	binary.LittleEndian.PutUint64(hdr[8:16], uint64(len(variableData)))
	buf.Write(hdr)
	for _, r := range unicode {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], r)
		buf.Write(b[:])
	}
	buf.Write(variableData)
	return buf.Bytes()
}

// signatureListWithCerts builds EFI_SIGNATURE_LIST data containing the given
// X.509 certificates. Each certificate occupies its own signature list because
// real enrollments cannot assume equal DER lengths; the lists are concatenated
// exactly as firmware logs multiple EFI_SIGNATURE_LIST entries in one variable.
// Each entry is prefixed with a 16 byte SignatureOwner GUID, as the parser
// requires.
func signatureListWithCerts(certs ...testCert) []byte {
	var out []byte
	for _, c := range certs {
		entries := append(make([]byte, 16), c.raw...) // SignatureOwner GUID + DER
		signatureSize := uint32(len(entries))
		listSize := uint32(28 + len(entries))

		buf := &bytes.Buffer{}
		buf.Write(certX509SigGUID[:])
		writeUint32 := func(v uint32) {
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], v)
			buf.Write(b[:])
		}
		writeUint32(listSize)
		writeUint32(0) // SignatureHeaderSize
		writeUint32(signatureSize)
		buf.Write(entries)
		out = append(out, buf.Bytes()...)
	}
	return out
}

// signatureListWithHashes builds an EFI_SIGNATURE_LIST containing raw SHA-256
// hash entries.
func signatureListWithHashes(hashes ...[]byte) []byte {
	var entries []byte
	for _, h := range hashes {
		entries = append(entries, make([]byte, 16)...) // SignatureOwner GUID
		entries = append(entries, h...)
	}
	signatureSize := uint32(16 + len(hashes[0]))
	listSize := uint32(28) + uint32(len(entries))

	buf := &bytes.Buffer{}
	buf.Write(hashSHA256SigGUID[:])
	writeUint32 := func(v uint32) {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], v)
		buf.Write(b[:])
	}
	writeUint32(listSize)
	writeUint32(0) // SignatureHeaderSize
	writeUint32(signatureSize)
	buf.Write(entries)
	return buf.Bytes()
}

// authorityVariableData builds the EFI_SIGNATURE_DATA payload of an
// EV_EFI_VARIABLE_AUTHORITY event: a SignatureOwner GUID followed by the
// certificate DER.
func authorityVariableData(c testCert) []byte {
	out := make([]byte, 16, 16+len(c.raw))
	return append(out, c.raw...)
}

// pcr7Event wraps a UEFI variable payload in a verified PCR 7 Event, with the
// digest computed over the data exactly as the parser's digest check expects.
func pcr7Event(t *testing.T, seq int, typ internal.EventType, data []byte) Event {
	t.Helper()
	digest := sha256.Sum256(data)
	return Event{
		sequence: seq,
		Index:    7,
		Type:     EventType(typ),
		Data:     data,
		Digest:   digest[:],
	}
}

func separatorEvent(seq int) Event {
	data := []byte{0, 0, 0, 0}
	digest := sha256.Sum256(data)
	return Event{
		sequence: seq,
		Index:    7,
		Type:     EventType(internal.Separator),
		Data:     data,
		Digest:   digest[:],
	}
}

// secureBootEnabledEvent builds the one-byte SecureBoot variable event with
// value 1.
func secureBootEnabledEvent(t *testing.T, seq int) Event {
	t.Helper()
	data := uefiVariableData(efiGlobalVariable, "SecureBoot", []byte{1})
	return pcr7Event(t, seq, internal.EFIVariableDriverConfig, data)
}

func dbVariableEvent(t *testing.T, seq int, variableData []byte) Event {
	t.Helper()
	data := uefiVariableData(efiImageSecurityDatabaseGUID, "db", variableData)
	return pcr7Event(t, seq, internal.EFIVariableDriverConfig, data)
}

// buildSecureBootBaseline returns the minimal verified event set required for
// ParseSecurebootState to accept a secure boot enabled log: SecureBoot, PK,
// KEK and db variables followed by a separator. Additional events can be
// inserted between the db event and the separator, or after it.
func buildSecureBootBaseline(t *testing.T, pk, kek, db testCert) []Event {
	t.Helper()
	pkData := uefiVariableData(efiGlobalVariable, "PK", signatureListWithCerts(pk))
	kekData := uefiVariableData(efiGlobalVariable, "KEK", signatureListWithCerts(kek))
	dbData := uefiVariableData(efiImageSecurityDatabaseGUID, "db", signatureListWithCerts(db))
	return []Event{
		secureBootEnabledEvent(t, 0),
		pcr7Event(t, 1, internal.EFIVariableDriverConfig, pkData),
		pcr7Event(t, 2, internal.EFIVariableDriverConfig, kekData),
		pcr7Event(t, 3, internal.EFIVariableDriverConfig, dbData),
		separatorEvent(4),
	}
}

func TestParseSecurebootStateRegisteredVariables(t *testing.T) {
	pk := mustGenerateCert(t, "test PK")
	kek := mustGenerateCert(t, "test KEK")
	dbCert := mustGenerateCert(t, "test db")
	dbHash := sha256.Sum256([]byte("registered image hash"))

	dbList := bytes.Join([][]byte{
		signatureListWithCerts(dbCert),
		signatureListWithHashes(dbHash[:]),
	}, nil)
	forbiddenHash := sha256.Sum256([]byte("forbidden"))

	events := []Event{
		secureBootEnabledEvent(t, 0),
		pcr7Event(t, 1, internal.EFIVariableDriverConfig,
			uefiVariableData(efiGlobalVariable, "PK", signatureListWithCerts(pk))),
		pcr7Event(t, 2, internal.EFIVariableDriverConfig,
			uefiVariableData(efiGlobalVariable, "KEK", signatureListWithCerts(kek))),
		pcr7Event(t, 3, internal.EFIVariableDriverConfig,
			uefiVariableData(efiImageSecurityDatabaseGUID, "db", dbList)),
		pcr7Event(t, 4, internal.EFIVariableDriverConfig,
			uefiVariableData(efiImageSecurityDatabaseGUID, "dbx",
				signatureListWithHashes(forbiddenHash[:]))),
		separatorEvent(5),
		// An authority event is required because secure boot is enabled.
		pcr7Event(t, 6, internal.EFIVariableAuthority,
			uefiVariableData(efiImageSecurityDatabaseGUID, "db", authorityVariableData(dbCert))),
	}

	sbs, err := ParseSecurebootState(events)
	if err != nil {
		t.Fatalf("ParseSecurebootState() failed: %v", err)
	}

	want := []RegisteredVariable{
		{
			Variable:     UEFIVariable{GUID: efiGlobalVariable, Name: "PK"},
			Certificates: []x509.Certificate{*pk.cert},
		},
		{
			Variable:     UEFIVariable{GUID: efiGlobalVariable, Name: "KEK"},
			Certificates: []x509.Certificate{*kek.cert},
		},
		{
			Variable:     UEFIVariable{GUID: efiImageSecurityDatabaseGUID, Name: "db"},
			Certificates: []x509.Certificate{*dbCert.cert},
			Hashes:       [][]byte{dbHash[:]},
		},
		{
			Variable: UEFIVariable{GUID: efiImageSecurityDatabaseGUID, Name: "dbx"},
			Hashes:   [][]byte{forbiddenHash[:]},
		},
	}
	if diff := cmp.Diff(want, sbs.RegisteredVariables, cmp.Comparer(func(a, b x509.Certificate) bool {
		return bytes.Equal(a.Raw, b.Raw)
	})); diff != "" {
		t.Errorf("RegisteredVariables mismatch (-want +got):\n%s", diff)
	}
}

func TestBootAuthorityLinkedToRegisteredCertificate(t *testing.T) {
	dbCert := mustGenerateCert(t, "db authority")
	events := buildSecureBootBaseline(t,
		mustGenerateCert(t, "PK"),
		mustGenerateCert(t, "KEK"),
		dbCert)
	events = append(events,
		pcr7Event(t, 5, internal.EFIVariableAuthority,
			uefiVariableData(efiImageSecurityDatabaseGUID, "db", authorityVariableData(dbCert))))

	sbs, err := ParseSecurebootState(events)
	if err != nil {
		t.Fatalf("ParseSecurebootState() failed: %v", err)
	}
	if len(sbs.BootAuthorities) != 1 {
		t.Fatalf("len(BootAuthorities) = %d, want 1", len(sbs.BootAuthorities))
	}
	ba := sbs.BootAuthorities[0]
	if !bytes.Equal(ba.Certificate.Raw, dbCert.raw) {
		t.Errorf("Certificate = %x, want %x", ba.Certificate.Raw, dbCert.raw)
	}
	if ba.Stage != BootStagePostSeparator {
		t.Errorf("Stage = %v, want %v", ba.Stage, BootStagePostSeparator)
	}
	wantSource := UEFIVariable{GUID: efiImageSecurityDatabaseGUID, Name: "db"}
	if ba.SourceVariable != wantSource {
		t.Errorf("SourceVariable = %+v, want %+v", ba.SourceVariable, wantSource)
	}
	if ba.TrustStore.Strength != TrustStoreLinkCertVerified {
		t.Fatalf("TrustStore.Strength = %v, want %v", ba.TrustStore.Strength, TrustStoreLinkCertVerified)
	}
	if ba.TrustStore.Variable != wantSource {
		t.Errorf("TrustStore.Variable = %+v, want %+v", ba.TrustStore.Variable, wantSource)
	}
	// The legacy flattened slice must keep the same evidence.
	if len(sbs.PostSeparatorAuthority) != 1 || !bytes.Equal(sbs.PostSeparatorAuthority[0].Raw, dbCert.raw) {
		t.Errorf("PostSeparatorAuthority was not preserved: %v", sbs.PostSeparatorAuthority)
	}
}

func TestBootAuthorityLinkedToRegisteredHash(t *testing.T) {
	// The registered trust store authorizes a raw hash, while the authority
	// event carries a certificate. The link must be established on the
	// SHA-256 digest of the certificate and reported with hash strength.
	authCert := mustGenerateCert(t, "hash-authorized image")
	authDigest := sha256.Sum256(authCert.raw)

	dbEvent := dbVariableEvent(t, 3, signatureListWithHashes(authDigest[:]))
	events := []Event{
		secureBootEnabledEvent(t, 0),
		pcr7Event(t, 1, internal.EFIVariableDriverConfig,
			uefiVariableData(efiGlobalVariable, "PK",
				signatureListWithCerts(mustGenerateCert(t, "PK")))),
		pcr7Event(t, 2, internal.EFIVariableDriverConfig,
			uefiVariableData(efiGlobalVariable, "KEK",
				signatureListWithCerts(mustGenerateCert(t, "KEK")))),
		dbEvent,
		separatorEvent(4),
		pcr7Event(t, 5, internal.EFIVariableAuthority,
			uefiVariableData(efiImageSecurityDatabaseGUID, "db", authorityVariableData(authCert))),
	}

	sbs, err := ParseSecurebootState(events)
	if err != nil {
		t.Fatalf("ParseSecurebootState() failed: %v", err)
	}
	if len(sbs.BootAuthorities) != 1 {
		t.Fatalf("len(BootAuthorities) = %d, want 1", len(sbs.BootAuthorities))
	}
	ba := sbs.BootAuthorities[0]
	if ba.TrustStore.Strength != TrustStoreLinkHashVerified {
		t.Errorf("TrustStore.Strength = %v, want %v", ba.TrustStore.Strength, TrustStoreLinkHashVerified)
	}
	wantSource := UEFIVariable{GUID: efiImageSecurityDatabaseGUID, Name: "db"}
	if ba.TrustStore.Variable != wantSource {
		t.Errorf("TrustStore.Variable = %+v, want %+v", ba.TrustStore.Variable, wantSource)
	}
}

func TestBootAuthorityUnknownLinkForUnregisteredVariable(t *testing.T) {
	dbCert := mustGenerateCert(t, "db cert")
	shimCert := mustGenerateCert(t, "shim MOK cert")
	events := buildSecureBootBaseline(t,
		mustGenerateCert(t, "PK"),
		mustGenerateCert(t, "KEK"),
		dbCert)
	// A shim authority names a variable under the shim lock GUID that was never
	// measured as a registered trust store. The link must remain unknown even
	// though the event itself is digest-verified.
	events = append(events,
		pcr7Event(t, 5, internal.EFIVariableAuthority,
			uefiVariableData(efiImageSecurityDatabaseGUID, "db", authorityVariableData(dbCert))),
		pcr7Event(t, 6, internal.EFIVariableAuthority,
			uefiVariableData(shimLockGUID, "Shim", authorityVariableData(shimCert))))

	sbs, err := ParseSecurebootState(events)
	if err != nil {
		t.Fatalf("ParseSecurebootState() failed: %v", err)
	}
	if len(sbs.BootAuthorities) != 2 {
		t.Fatalf("len(BootAuthorities) = %d, want 2", len(sbs.BootAuthorities))
	}

	linked := sbs.BootAuthorities[0]
	if linked.TrustStore.Strength != TrustStoreLinkCertVerified {
		t.Errorf("db authority strength = %v, want %v", linked.TrustStore.Strength, TrustStoreLinkCertVerified)
	}
	unknown := sbs.BootAuthorities[1]
	wantSource := UEFIVariable{GUID: shimLockGUID, Name: "Shim"}
	if unknown.SourceVariable != wantSource {
		t.Errorf("shim SourceVariable = %+v, want %+v", unknown.SourceVariable, wantSource)
	}
	if unknown.TrustStore.Strength != TrustStoreLinkUnknown {
		t.Errorf("shim TrustStore.Strength = %v, want %v", unknown.TrustStore.Strength, TrustStoreLinkUnknown)
	}
	if unknown.TrustStore.Variable != (UEFIVariable{}) {
		t.Errorf("unknown link should carry no variable, got %+v", unknown.TrustStore.Variable)
	}
	// An unknown link must not be confused with absence of measured use: the
	// shim certificate still appears in the flattened authority evidence.
	if len(sbs.PostSeparatorAuthority) != 2 {
		t.Errorf("len(PostSeparatorAuthority) = %d, want 2", len(sbs.PostSeparatorAuthority))
	}
}

func TestBootAuthorityUnknownLinkWhenCertificateNotInStore(t *testing.T) {
	dbCert := mustGenerateCert(t, "db cert")
	otherCert := mustGenerateCert(t, "cert not in any store")
	events := buildSecureBootBaseline(t,
		mustGenerateCert(t, "PK"),
		mustGenerateCert(t, "KEK"),
		dbCert)
	// The event names db, but its certificate is not present in the measured db.
	events = append(events,
		pcr7Event(t, 5, internal.EFIVariableAuthority,
			uefiVariableData(efiImageSecurityDatabaseGUID, "db", authorityVariableData(otherCert))))

	sbs, err := ParseSecurebootState(events)
	if err != nil {
		t.Fatalf("ParseSecurebootState() failed: %v", err)
	}
	ba := sbs.BootAuthorities[0]
	if ba.TrustStore.Strength != TrustStoreLinkUnknown {
		t.Errorf("TrustStore.Strength = %v, want %v", ba.TrustStore.Strength, TrustStoreLinkUnknown)
	}
	if ba.SourceVariable.Name != "db" {
		t.Errorf("SourceVariable.Name = %q, want db", ba.SourceVariable.Name)
	}
}

func TestBootAuthorityPreSeparatorStage(t *testing.T) {
	dbCert := mustGenerateCert(t, "db cert")
	events := buildSecureBootBaseline(t,
		mustGenerateCert(t, "PK"),
		mustGenerateCert(t, "KEK"),
		dbCert)
	// Insert an authority event before the separator by rebuilding the slice.
	preSeparator := pcr7Event(t, 4, internal.EFIVariableAuthority,
		uefiVariableData(efiImageSecurityDatabaseGUID, "db", authorityVariableData(dbCert)))
	events = append(events[:4], append([]Event{preSeparator, separatorEvent(5)}, events[5:]...)...)

	sbs, err := ParseSecurebootState(events)
	if err != nil {
		t.Fatalf("ParseSecurebootState() failed: %v", err)
	}
	var stages []BootStage
	for _, ba := range sbs.BootAuthorities {
		stages = append(stages, ba.Stage)
	}
	wantStages := []BootStage{BootStagePreSeparator}
	if diff := cmp.Diff(wantStages, stages); diff != "" {
		t.Errorf("stages mismatch (-want +got):\n%s", diff)
	}
	if len(sbs.PreSeparatorAuthority) != 1 {
		t.Errorf("len(PreSeparatorAuthority) = %d, want 1", len(sbs.PreSeparatorAuthority))
	}
}

// TestBootAuthorityTamperedDigestStillRejected ensures the structured
// authorization output does not weaken the existing rejection rules: an
// authority event whose digest does not match its data must fail parsing even
// though the surrounding log is otherwise well-formed.
func TestBootAuthorityTamperedDigestStillRejected(t *testing.T) {
	dbCert := mustGenerateCert(t, "db cert")
	events := buildSecureBootBaseline(t,
		mustGenerateCert(t, "PK"),
		mustGenerateCert(t, "KEK"),
		dbCert)
	good := pcr7Event(t, 5, internal.EFIVariableAuthority,
		uefiVariableData(efiImageSecurityDatabaseGUID, "db", authorityVariableData(dbCert)))
	// Corrupt the digest while leaving the data intact: digest verification
	// must reject the event rather than emit an authority for it.
	bad := good
	bad.Digest = bytes.Clone(good.Digest)
	bad.Digest[0] ^= 0xff
	events = append(events, bad)

	if _, err := ParseSecurebootState(events); err == nil {
		t.Fatal("ParseSecurebootState() accepted an authority event with a mismatched digest")
	}
}

func TestEFIGUIDStringCanonicalForm(t *testing.T) {
	g := EFIGUID{0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c}
	if got, want := g.String(), "8be4df61-93ca-11d2-aa0d-00e098032b8c"; got != want {
		t.Errorf("EFIGUID.String() = %q, want %q", got, want)
	}
}

func TestBootStageAndLinkStrengthStrings(t *testing.T) {
	if got := BootStageUnknown.String(); got != "unknown" {
		t.Errorf("BootStageUnknown.String() = %q", got)
	}
	if got := TrustStoreLinkUnknown.String(); got != "unknown" {
		t.Errorf("TrustStoreLinkUnknown.String() = %q", got)
	}
	if got := TrustStoreLinkCertVerified.String(); got != "certificate verified in trust store" {
		t.Errorf("TrustStoreLinkCertVerified.String() = %q", got)
	}
	if got := TrustStoreLinkHashVerified.String(); got != "hash verified in trust store" {
		t.Errorf("TrustStoreLinkHashVerified.String() = %q", got)
	}
}

func TestBootAuthoritiesFromRealLogs(t *testing.T) {
	t.Run("windows shielded VM", func(t *testing.T) {
		sbs := mustParseWindowsShieldedVM(t)
		// PK, KEK, db and dbx are registered trust stores; SecureBoot is a
		// one-byte status flag, not trust material.
		if len(sbs.RegisteredVariables) != 4 {
			t.Errorf("len(RegisteredVariables) = %d, want 4 (PK/KEK/db/dbx)", len(sbs.RegisteredVariables))
		}
		if len(sbs.BootAuthorities) != 1 {
			t.Fatalf("len(BootAuthorities) = %d, want 1", len(sbs.BootAuthorities))
		}
		ba := sbs.BootAuthorities[0]
		if ba.Stage != BootStagePostSeparator {
			t.Errorf("Stage = %v, want post-separator", ba.Stage)
		}
		if ba.SourceVariable.Name != "db" || ba.SourceVariable.GUID != efiImageSecurityDatabaseGUID {
			t.Errorf("SourceVariable = %+v, want db under image security database GUID", ba.SourceVariable)
		}
		if ba.TrustStore.Strength != TrustStoreLinkCertVerified {
			t.Errorf("TrustStore.Strength = %v, want %v", ba.TrustStore.Strength, TrustStoreLinkCertVerified)
		}
	})

	t.Run("bug 157 shim log", func(t *testing.T) {
		raw, err := readTestData("sb_cert_eventlog")
		if err != nil {
			t.Fatalf("reading test data: %v", err)
		}
		elr, err := ParseEventLog(raw)
		if err != nil {
			t.Fatalf("parsing event log: %v", err)
		}
		events, err := elr.Verify(bug157PCRs(t))
		if err != nil {
			t.Fatalf("verifying event log: %v", err)
		}
		sbs, err := ParseSecurebootState(events)
		if err != nil {
			t.Fatalf("ParseSecurebootState() failed: %v", err)
		}
		// One db-backed authority plus two shim authorities, matching the three
		// certificates already reported via PostSeparatorAuthority.
		if len(sbs.BootAuthorities) != 3 {
			t.Fatalf("len(BootAuthorities) = %d, want 3", len(sbs.BootAuthorities))
		}
		if sbs.BootAuthorities[0].TrustStore.Strength != TrustStoreLinkCertVerified {
			t.Errorf("db authority strength = %v, want %v",
				sbs.BootAuthorities[0].TrustStore.Strength, TrustStoreLinkCertVerified)
		}
		for i := 1; i < 3; i++ {
			ba := sbs.BootAuthorities[i]
			if ba.SourceVariable.Name != "Shim" || ba.SourceVariable.GUID != shimLockGUID {
				t.Errorf("authority %d SourceVariable = %+v, want Shim under shim lock GUID", i, ba.SourceVariable)
			}
			if ba.TrustStore.Strength != TrustStoreLinkUnknown {
				t.Errorf("shim authority %d strength = %v, want unknown", i, ba.TrustStore.Strength)
			}
		}
	})

	t.Run("option rom log", func(t *testing.T) {
		raw, err := readTestData("option_rom_eventlog")
		if err != nil {
			t.Fatalf("reading test data: %v", err)
		}
		elr, err := ParseEventLog(raw)
		if err != nil {
			t.Fatalf("parsing event log: %v", err)
		}
		// The option ROM test log does not fully replay against its recorded
		// PCR bank; the existing TestSecureBootOptionRom treats the replay
		// failure as non-fatal and parses the events anyway. Mirror that
		// behavior, replaying the SHA-1 digests out of band so the parser's
		// own digest checks still have data to work with.
		events, verifyErr := elr.Verify(optionRomPCRs(t))
		if verifyErr != nil {
			t.Logf("event log replay failed as expected for this fixture: %v", verifyErr)
			events = elr.Events(HashSHA1)
		}
		sbs, err := ParseSecurebootState(events)
		if err != nil {
			t.Fatalf("ParseSecurebootState() failed: %v", err)
		}
		if len(sbs.BootAuthorities) != 2 {
			t.Fatalf("len(BootAuthorities) = %d, want 2", len(sbs.BootAuthorities))
		}
		for i, ba := range sbs.BootAuthorities {
			if ba.TrustStore.Strength != TrustStoreLinkCertVerified {
				t.Errorf("authority %d strength = %v, want %v", i, ba.TrustStore.Strength, TrustStoreLinkCertVerified)
			}
			if ba.SourceVariable.Name != "db" {
				t.Errorf("authority %d source = %q, want db", i, ba.SourceVariable.Name)
			}
		}
		// Driver source hints remain hints and are separate from authorization
		// conclusions.
		if len(sbs.DriverLoadSourceHints) != 1 || sbs.DriverLoadSourceHints[0] != PciMmioSource {
			t.Errorf("DriverLoadSourceHints = %v, want one %v", sbs.DriverLoadSourceHints, PciMmioSource)
		}
	})
}

// TestBootAuthoritiesDoNotDescribeFullTrustStore ensures the structured
// authorities only describe material whose use was measured, rather than
// repeating every registered key.
func TestBootAuthoritiesDoNotDescribeFullTrustStore(t *testing.T) {
	dbCerts := []testCert{
		mustGenerateCert(t, "db cert 1"),
		mustGenerateCert(t, "db cert 2"),
		mustGenerateCert(t, "db cert 3"),
	}
	events := []Event{
		secureBootEnabledEvent(t, 0),
		pcr7Event(t, 1, internal.EFIVariableDriverConfig,
			uefiVariableData(efiGlobalVariable, "PK",
				signatureListWithCerts(mustGenerateCert(t, "PK")))),
		pcr7Event(t, 2, internal.EFIVariableDriverConfig,
			uefiVariableData(efiGlobalVariable, "KEK",
				signatureListWithCerts(mustGenerateCert(t, "KEK")))),
		pcr7Event(t, 3, internal.EFIVariableDriverConfig,
			uefiVariableData(efiImageSecurityDatabaseGUID, "db", signatureListWithCerts(dbCerts...))),
		separatorEvent(4),
		// Only the first db cert is actually used.
		pcr7Event(t, 5, internal.EFIVariableAuthority,
			uefiVariableData(efiImageSecurityDatabaseGUID, "db", authorityVariableData(dbCerts[0]))),
	}

	sbs, err := ParseSecurebootState(events)
	if err != nil {
		t.Fatalf("ParseSecurebootState() failed: %v", err)
	}
	if len(sbs.BootAuthorities) != 1 {
		t.Fatalf("len(BootAuthorities) = %d, want 1: the unused registered certificates must not appear", len(sbs.BootAuthorities))
	}
	if !bytes.Equal(sbs.BootAuthorities[0].Certificate.Raw, dbCerts[0].raw) {
		t.Errorf("BootAuthorities[0] does not identify the certificate whose use was measured")
	}
	// Meanwhile the registered variable still describes all three.
	var dbVar *RegisteredVariable
	for i := range sbs.RegisteredVariables {
		if sbs.RegisteredVariables[i].Variable.Name == "db" {
			dbVar = &sbs.RegisteredVariables[i]
		}
	}
	if dbVar == nil {
		t.Fatal("db registered variable missing")
	}
	if len(dbVar.Certificates) != 3 {
		t.Errorf("registered db cert count = %d, want 3", len(dbVar.Certificates))
	}
}
