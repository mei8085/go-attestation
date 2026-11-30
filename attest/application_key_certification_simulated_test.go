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

//go:build !localtest && cgo && !gofuzz && !windows
// +build !localtest,cgo,!gofuzz,!windows

// NOTE: simulator requires cgo, hence the build tag. The simulator does not
// build on Windows.

package attest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

// akVerifyMaterial extracts from an AK the public contract a verifier relies
// on: the AK's TPM public area, its Go public key and the hash of its name
// algorithm. The certification signature must verify under this key, and the
// name digest embedded in the attestation must derive from the same key.
func akVerifyMaterial(t *testing.T, ak *AK) (tpm2.Public, crypto.PublicKey, crypto.Hash) {
	t.Helper()
	akPub, err := tpm2.DecodePublic(ak.AttestationParameters().Public)
	if err != nil {
		t.Fatalf("DecodePublic(AK) failed: %v", err)
	}
	akPK, err := akPub.Key()
	if err != nil {
		t.Fatalf("akPub.Key() failed: %v", err)
	}
	akHash, err := akPub.NameAlg.Hash()
	if err != nil {
		t.Fatalf("cannot access AK's hash function: %v", err)
	}
	return akPub, akPK, akHash
}

// assertSignatureVerifies independently recomputes the check performed by
// CertificationParameters.Verify so the test does not rely solely on the code
// under test to prove the attestation signature belongs to the evidence.
func assertSignatureVerifies(t *testing.T, p CertificationParameters, akPK crypto.PublicKey, hash crypto.Hash) {
	t.Helper()
	if !hash.Available() {
		t.Fatalf("hash %v is unavailable", hash)
	}
	h := hash.New()
	h.Write(p.CreateAttestation)
	digest := h.Sum(nil)

	sig, err := tpm2.DecodeSignature(bytes.NewBuffer(p.CreateSignature))
	if err != nil {
		t.Fatalf("DecodeSignature() failed: %v", err)
	}
	switch pk := akPK.(type) {
	case *rsa.PublicKey:
		if sig.RSA == nil {
			t.Fatalf("AK is RSA but signature is not RSA")
		}
		if err := rsa.VerifyPKCS1v15(pk, hash, digest, sig.RSA.Signature); err != nil {
			t.Fatalf("attestation signature does not verify under the AK public key: %v", err)
		}
	case *ecdsa.PublicKey:
		if sig.ECC == nil {
			t.Fatalf("AK is ECC but signature is not ECC")
		}
		if !ecdsa.Verify(pk, digest, sig.ECC.R, sig.ECC.S) {
			t.Fatal("attestation signature does not verify under the AK public key")
		}
	default:
		t.Fatalf("unsupported AK public key type: %T", akPK)
	}
}

// TestSimApplicationKeyCertificationBinding proves that a successful
// certification binds together the application public key, the object name
// carried inside the TPMS_ATTEST structure and the attestation key that signs
// it. Both RSA and ECC attestation keys over both RSA and ECC application keys
// must produce evidence verifying against the caller-supplied attestation
// context, while swapping any single piece for another key's material must be
// rejected even though that other key's own certification is valid.
func TestSimApplicationKeyCertificationBinding(t *testing.T) {
	for _, akAlg := range []Algorithm{RSA, ECDSA} {
		for _, appAlg := range []Algorithm{RSA, ECDSA} {
			name := "AK-" + string(akAlg) + "/App-" + string(appAlg)
			t.Run(name, func(t *testing.T) {
				// Each subtest gets a fresh simulator: simulator transient
				// object slots are scarce, so one shared TPM would run out of
				// object contexts across the matrix of keys.
				sim, tpm := setupSimulatedTPM(t)
				defer sim.Close()

				ak, err := tpm.NewAK(&AKConfig{Algorithm: akAlg})
				if err != nil {
					t.Fatalf("NewAK(%v) failed: %v", akAlg, err)
				}
				defer ak.Close(tpm)
				akPub, akPK, akHash := akVerifyMaterial(t, ak)

				// A second, independent AK on the same TPM. Evidence signed by
				// this AK is valid in its own right but must not validate the
				// first application key's evidence. Only its public material is
				// needed, so flush it again immediately: simulator transient
				// object slots are scarce.
				otherAK, err := tpm.NewAK(&AKConfig{Algorithm: akAlg})
				if err != nil {
					t.Fatalf("second NewAK(%v) failed: %v", akAlg, err)
				}
				_, otherAKPK, otherAKHash := akVerifyMaterial(t, otherAK)
				if err := otherAK.Close(tpm); err != nil {
					t.Fatalf("otherAK.Close() failed: %v", err)
				}

				nonce := []byte("caller-specified attestation context")
				appCfg := &KeyConfig{Algorithm: appAlg, QualifyingData: nonce}
				if appAlg == RSA {
					appCfg.Size = 2048
				} else {
					appCfg.Size = 256
				}
				appKey, err := tpm.NewKey(ak, appCfg)
				if err != nil {
					t.Fatalf("NewKey(%v) failed: %v", appAlg, err)
				}
				p := appKey.CertificationParameters()
				if err := appKey.Close(); err != nil {
					t.Fatalf("appKey.Close() failed: %v", err)
				}

				// A second application key, whose own certification will verify
				// successfully. Its fields must never be accepted as part of
				// the first key's evidence. The certification bytes are copied
				// out, so the object can be flushed right away.
				otherApp, err := tpm.NewKey(ak, appCfg)
				if err != nil {
					t.Fatalf("second NewKey(%v) failed: %v", appAlg, err)
				}
				otherParams := otherApp.CertificationParameters()
				if err := otherApp.Close(); err != nil {
					t.Fatalf("otherApp.Close() failed: %v", err)
				}

				// 1. The certified public area is the application key's public
				// key and exposes the documented public key attribute contract
				// of an application (non-restricted, TPM-resident) key.
				certifiedPub, err := tpm2.DecodePublic(p.Public)
				if err != nil {
					t.Fatalf("DecodePublic(certified) failed: %v", err)
				}
				reencoded, err := certifiedPub.Encode()
				if err != nil {
					t.Fatalf("certifiedPub.Encode() failed: %v", err)
				}
				if !bytes.Equal(reencoded, p.Public) {
					t.Error("certification Public area does not round-trip through tpm2.DecodePublic/Encode")
				}
				if got, want := certifiedPub.Type, map[Algorithm]tpm2.Algorithm{RSA: tpm2.AlgRSA, ECDSA: tpm2.AlgECC}[appAlg]; got != want {
					t.Errorf("certified public type = %v, want %v", got, want)
				}
				if certifiedPub.Attributes&tpm2.FlagRestricted != 0 {
					t.Error("application key must not be restricted")
				}
				if certifiedPub.Attributes&tpm2.FlagFixedTPM == 0 {
					t.Error("application key must be fixed to the TPM")
				}
				if certifiedPub.Attributes&tpm2.FlagFixedParent == 0 {
					t.Error("application key must have a fixed parent")
				}
				if certifiedPub.Attributes&tpm2.FlagSensitiveDataOrigin == 0 {
					t.Fatal("application key must be TPM-generated")
				}
				certifiedPK, err := certifiedPub.Key()
				if err != nil {
					t.Fatalf("certifiedPub.Key() failed: %v", err)
				}
				if !cmp.Equal(certifiedPK, appKey.Public()) {
					t.Errorf("certified public key = %v, want the application key's public key %v", certifiedPK, appKey.Public())
				}

				// 2. The attestation is a TPM Certify attestation whose object
				// name is the name computed from the certified public area, and
				// whose qualifying data is the caller-specified context.
				att, err := tpm2.DecodeAttestationData(p.CreateAttestation)
				if err != nil {
					t.Fatalf("DecodeAttestationData() failed: %v", err)
				}
				if att.Type != tpm2.TagAttestCertify {
					t.Errorf("attestation type = %x, want TagAttestCertify", att.Type)
				}
				if att.Magic != generatedMagic {
					t.Errorf("attestation magic = %x, want TPM_GENERATED_VALUE %x", att.Magic, generatedMagic)
				}
				if !bytes.Equal(att.ExtraData, nonce) {
					t.Errorf("attestation qualifying data = %q, want %q", att.ExtraData, nonce)
				}
				if att.AttestedCertifyInfo == nil {
					t.Fatal("attestation has no AttestedCertifyInfo")
				}
				wantName, err := certifiedPub.Name()
				if err != nil {
					t.Fatalf("certifiedPub.Name() failed: %v", err)
				}
				match, err := att.AttestedCertifyInfo.Name.MatchesPublic(certifiedPub)
				if err != nil {
					t.Fatalf("MatchesPublic() failed: %v", err)
				}
				if !match {
					t.Error("attested object name does not match the certified application public key")
				}
				if att.AttestedCertifyInfo.Name.Digest == nil || !bytes.Equal(att.AttestedCertifyInfo.Name.Digest.Value, wantName.Digest.Value) {
					t.Error("attested object name digest differs from the application key name")
				}

				// 3. The signature over the attestation really was produced by
				// the AK whose public key the verifier holds.
				assertSignatureVerifies(t, p, akPK, akHash)

				// 4. The whole binding validates through the public API with the
				// caller's qualifying data pinned.
				if err := p.Verify(VerifyOpts{Public: akPK, Hash: akHash, QualifyingData: nonce}); err != nil {
					t.Fatalf("p.Verify() with the matching AK and qualifying data failed: %v", err)
				}
				// Unpinned qualifying data must still verify, as documented.
				if err := p.Verify(VerifyOpts{Public: akPK, Hash: akHash}); err != nil {
					t.Fatalf("p.Verify() without qualifying data failed: %v", err)
				}
				// A different caller context must not be accepted.
				if err := p.Verify(VerifyOpts{Public: akPK, Hash: akHash, QualifyingData: []byte("other context")}); err == nil {
					t.Error("p.Verify() accepted foreign qualifying data")
				}

				// 5. Each piece of evidence stands on its own: no field may be
				// swapped for another key's equally-valid material.
				for _, tc := range []struct {
					name string
					evil CertificationParameters
					opts VerifyOpts
				}{
					{
						name: "public area from another application key",
						evil: CertificationParameters{
							Public:            otherParams.Public,
							CreateAttestation: p.CreateAttestation,
							CreateSignature:   p.CreateSignature,
						},
						opts: VerifyOpts{Public: akPK, Hash: akHash, QualifyingData: nonce},
					},
					{
						name: "attestation from another application key",
						evil: CertificationParameters{
							Public:            p.Public,
							CreateAttestation: otherParams.CreateAttestation,
							CreateSignature:   p.CreateSignature,
						},
						opts: VerifyOpts{Public: akPK, Hash: akHash, QualifyingData: nonce},
					},
					{
						name: "signature from another application key's certification",
						evil: CertificationParameters{
							Public:            p.Public,
							CreateAttestation: p.CreateAttestation,
							CreateSignature:   otherParams.CreateSignature,
						},
						opts: VerifyOpts{Public: akPK, Hash: akHash, QualifyingData: nonce},
					},
					{
						name: "verified under a different attestation key",
						evil: p,
						opts: VerifyOpts{Public: otherAKPK, Hash: otherAKHash, QualifyingData: nonce},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						if err := tc.evil.Verify(tc.opts); err == nil {
							t.Errorf("Verify() accepted mixed evidence, want error")
						}
					})
				}

				// The other application key's untouched evidence remains valid,
				// showing rejection came from the broken binding rather than a
				// blanket failure or shared mutable state.
				if err := otherParams.Verify(VerifyOpts{Public: akPK, Hash: akHash, QualifyingData: nonce}); err != nil {
					t.Fatalf("the second key's own certification no longer verifies: %v", err)
				}
				// And the AK public area itself is distinct from the certified
				// application public area.
				if cmp.Equal(akPub, certifiedPub) {
					t.Error("AK public area and application key public area are identical")
				}
			})
		}
	}
}

// TestSimApplicationKeyCertificationRejectsWrongPurposeObject ensures objects
// whose attributes do not match the application key purpose cannot pass
// certification verification, even when the TPM itself signs the attestation
// and the signature verifies correctly under a valid AK. A restricted signing
// key (such as another AK) is unsuitable for signing arbitrary application
// data, so its certification must be refused.
func TestSimApplicationKeyCertificationRejectsWrongPurposeObject(t *testing.T) {
	sim, tpm := setupSimulatedTPM(t)
	defer sim.Close()
	wt, ok := tpm.tpm.(*wrappedTPM20)
	if !ok {
		t.Fatalf("tpm.tpm is %T, want *wrappedTPM20", tpm.tpm)
	}

	for _, tc := range []struct {
		name     string
		template tpm2.Public
	}{
		{
			name: "restricted RSA signing key",
			template: tpm2.Public{
				Type:          tpm2.AlgRSA,
				NameAlg:       tpm2.AlgSHA256,
				Attributes:    tpm2.FlagSignerDefault | tpm2.FlagNoDA,
				RSAParameters: &tpm2.RSAParams{Sign: &tpm2.SigScheme{Alg: tpm2.AlgRSASSA, Hash: tpm2.AlgSHA256}, KeyBits: 2048},
			},
		},
		{
			name: "restricted ECC signing key",
			template: tpm2.Public{
				Type:       tpm2.AlgECC,
				NameAlg:    tpm2.AlgSHA256,
				Attributes: tpm2.FlagSignerDefault | tpm2.FlagNoDA,
				ECCParameters: &tpm2.ECCParams{
					Sign:    &tpm2.SigScheme{Alg: tpm2.AlgECDSA, Hash: tpm2.AlgSHA256},
					CurveID: tpm2.CurveNISTP256,
					Point:   tpm2.ECPoint{XRaw: make([]byte, 32), YRaw: make([]byte, 32)},
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ak, err := tpm.NewAK(nil)
			if err != nil {
				t.Fatalf("NewAK() failed: %v", err)
			}
			defer ak.Close(tpm)
			akHnd, err := akHandle(ak)
			if err != nil {
				t.Fatalf("akHandle() failed: %v", err)
			}
			_, akPK, akHash := akVerifyMaterial(t, ak)

			srk, _, err := wt.getStorageRootKeyHandle(defaultParentConfig)
			if err != nil {
				t.Fatalf("getStorageRootKeyHandle() failed: %v", err)
			}
			blob, pub, _, _, _, err := tpm2.CreateKey(wt.rwc, srk, tpm2.PCRSelection{}, "", "", tc.template)
			if err != nil {
				t.Fatalf("tpm2.CreateKey() failed: %v", err)
			}
			hnd, _, err := tpm2.Load(wt.rwc, srk, "", pub, blob)
			if err != nil {
				t.Fatalf("tpm2.Load() failed: %v", err)
			}
			defer tpm2.FlushContext(wt.rwc, hnd)

			scheme, err := sigSchemeFromAlgorithm(RSA)
			if err != nil {
				t.Fatalf("sigSchemeFromAlgorithm() failed: %v", err)
			}
			// The TPM happily certifies the restricted object; the attestation
			// itself is genuine and signature-valid.
			att, sig, err := tpm2.CertifyEx(wt.rwc, "", "", hnd, akHnd, nil, scheme)
			if err != nil {
				t.Fatalf("tpm2.CertifyEx() failed: %v", err)
			}
			p := &CertificationParameters{
				Public:            pub,
				CreateAttestation: att,
				CreateSignature:   sig,
			}

			// Sanity: the signature is real and the attested name matches the
			// restricted object, so rejection is attributable to the object's
			// purpose rather than malformed evidence.
			restrictedPub, err := tpm2.DecodePublic(pub)
			if err != nil {
				t.Fatalf("DecodePublic() failed: %v", err)
			}
			if restrictedPub.Attributes&tpm2.FlagRestricted == 0 {
				t.Fatal("test object was not restricted")
			}
			attData, err := tpm2.DecodeAttestationData(att)
			if err != nil {
				t.Fatalf("DecodeAttestationData() failed: %v", err)
			}
			match, err := attData.AttestedCertifyInfo.Name.MatchesPublic(restrictedPub)
			if err != nil {
				t.Fatalf("MatchesPublic() failed: %v", err)
			}
			if !match {
				t.Fatal("attested name does not match the restricted object")
			}
			assertSignatureVerifies(t, *p, akPK, akHash)

			err = p.Verify(VerifyOpts{Public: akPK, Hash: akHash})
			if err == nil {
				t.Fatal("Verify() accepted a restricted object as an application key")
			}
		})
	}
}

// akHandle returns the TPM handle backing an AK created on a TPM 2.0 device.
func akHandle(ak *AK) (tpmutil.Handle, error) {
	wk, ok := ak.ak.(*wrappedKey20)
	if !ok {
		return 0, fmt.Errorf("AK is backed by %T, want *wrappedKey20", ak.ak)
	}
	return wk.hnd, nil
}
