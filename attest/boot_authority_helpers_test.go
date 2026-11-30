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
	"crypto"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

func readTestData(name string) ([]byte, error) {
	return os.ReadFile("testdata/" + name)
}

func b64Decode(t *testing.T, in string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(in)
	if err != nil {
		t.Fatalf("decoding %q: %v", in, err)
	}
	return b
}

func mustCryptoHash(t *testing.T, alg HashAlg) crypto.Hash {
	t.Helper()
	h, err := alg.cryptoHash()
	if err != nil {
		t.Fatalf("resolving crypto hash for %v: %v", alg, err)
	}
	return h
}

func mustParseWindowsShieldedVM(t *testing.T) *SecurebootState {
	t.Helper()
	data, err := os.ReadFile("testdata/windows_gcp_shielded_vm.json")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	var dump Dump
	if err := json.Unmarshal(data, &dump); err != nil {
		t.Fatalf("parsing test data: %v", err)
	}
	el, err := ParseEventLog(dump.Log.Raw)
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
	events, err := el.Verify(dump.Log.PCRs)
	if err != nil {
		t.Fatalf("validating event log: %v", err)
	}
	sbs, err := ParseSecurebootState(events)
	if err != nil {
		t.Fatalf("ParseSecurebootState() failed: %v", err)
	}
	return sbs
}

// bug157PCRs returns the PCR values recorded for the sb_cert_eventlog test
// log. The values mirror TestSecureBootBug157.
func bug157PCRs(t *testing.T) []PCR {
	sha1 := mustCryptoHash(t, HashSHA1)
	sha256 := mustCryptoHash(t, HashSHA256)
	ff20 := bytesRepeat(0xff, 20)
	ff32 := bytesRepeat(0xff, 32)
	pcrs := []PCR{
		{Index: 0, Digest: []byte("Q\xc3#\xde\f\fiOF\x01\xcd\xd0+\xebX\xff\x13b\x9ft"), DigestAlg: sha1},
		{Index: 1, Digest: make([]byte, 20), DigestAlg: sha1},
		{Index: 2, Digest: make([]byte, 20), DigestAlg: sha1},
		{Index: 3, Digest: make([]byte, 20), DigestAlg: sha1},
		{Index: 4, Digest: []byte("\xb7q\x00\x8d\x17<\x02+\xc1oKM\x1a\x7f\x8b\x99\xed\x88\xee\xb1"), DigestAlg: sha1},
		{Index: 5, Digest: []byte("\xd79j\xc6\xe8\x87\xda\"ޠ;@\x95/p\xb8\xdbҩ\x96"), DigestAlg: sha1},
		{Index: 6, Digest: make([]byte, 20), DigestAlg: sha1},
		{Index: 7, Digest: []byte("E\xa8b\x1d4\xa5}\xf2\xb2\xe7\xf1L\x92\xb9\x9a\xc8\xde}X\x05"), DigestAlg: sha1},
		{Index: 8, Digest: make([]byte, 20), DigestAlg: sha1},
		{Index: 9, Digest: make([]byte, 20), DigestAlg: sha1},
		{Index: 10, Digest: []byte("\x82\x84\x10>\x06\xd4\x01\"\xbcd\xa0䡉\x1a\xf9\xec\xd4\\\xf6"), DigestAlg: sha1},
		{Index: 11, Digest: make([]byte, 20), DigestAlg: sha1},
		{Index: 12, Digest: make([]byte, 20), DigestAlg: sha1},
		{Index: 13, Digest: make([]byte, 20), DigestAlg: sha1},
		{Index: 14, Digest: make([]byte, 20), DigestAlg: sha1},
		{Index: 15, Digest: make([]byte, 20), DigestAlg: sha1},
		{Index: 16, Digest: make([]byte, 20), DigestAlg: sha1},
		{Index: 17, Digest: ff20, DigestAlg: sha1},
		{Index: 18, Digest: ff20, DigestAlg: sha1},
		{Index: 19, Digest: ff20, DigestAlg: sha1},
		{Index: 20, Digest: ff20, DigestAlg: sha1},
		{Index: 21, Digest: ff20, DigestAlg: sha1},
		{Index: 22, Digest: ff20, DigestAlg: sha1},
		{Index: 23, Digest: make([]byte, 20), DigestAlg: sha1},

		{Index: 0, Digest: []byte("\xfc\xec\xb5j\xcc08b\xb3\x0e\xb3Bę\v\xebP\xb5ૉr$I\xc2٧?7\xb0\x19\xfe"), DigestAlg: sha256},
		{Index: 1, Digest: make([]byte, 32), DigestAlg: sha256},
		{Index: 2, Digest: make([]byte, 32), DigestAlg: sha256},
		{Index: 3, Digest: make([]byte, 32), DigestAlg: sha256},
		{Index: 4, Digest: []byte("\xa9)h\x80oy_\xa3D5\xd9\xf1\x18\x13hL\xa1\xe7\x05`w\xf7\x00\xbaI\xf2o\x99b\xf8m\x89"), DigestAlg: sha256},
		{Index: 5, Digest: []byte("̆\x18\xb7y2\xb4\xef\xda\x12\xccX\xba\xd9>\xcdѕ\x9d\xea)\xe5\xabyE%\xa6\x19\xf5\xba\xab\xee"), DigestAlg: sha256},
		{Index: 6, Digest: make([]byte, 32), DigestAlg: sha256},
		{Index: 7, Digest: []byte("Q\xb3\x04\x88\xc9\xe6%]\x82+\xdc\x1b ٩,2\xbd\xe6\xc3\xe7\xbc\x02\xbc\xdd2\x82^\xb5\xef\x06\x9a"), DigestAlg: sha256},
		{Index: 8, Digest: make([]byte, 32), DigestAlg: sha256},
		{Index: 9, Digest: make([]byte, 32), DigestAlg: sha256},
		{Index: 10, Digest: []byte("\xc3l\x9a\xb1\x10\x9b\xa0\x8a?dX!\x18\xf8G\x1a]i[\xc9#\xa0\xa2\xbd\x04]\xb1K9OB9"), DigestAlg: sha256},
		{Index: 11, Digest: make([]byte, 32), DigestAlg: sha256},
		{Index: 12, Digest: make([]byte, 32), DigestAlg: sha256},
		{Index: 13, Digest: make([]byte, 32), DigestAlg: sha256},
		{Index: 14, Digest: make([]byte, 32), DigestAlg: sha256},
		{Index: 15, Digest: make([]byte, 32), DigestAlg: sha256},
		{Index: 16, Digest: make([]byte, 32), DigestAlg: sha256},
		{Index: 17, Digest: ff32, DigestAlg: sha256},
		{Index: 18, Digest: ff32, DigestAlg: sha256},
		{Index: 19, Digest: ff32, DigestAlg: sha256},
		{Index: 20, Digest: ff32, DigestAlg: sha256},
		{Index: 21, Digest: ff32, DigestAlg: sha256},
		{Index: 22, Digest: ff32, DigestAlg: sha256},
		{Index: 23, Digest: make([]byte, 32), DigestAlg: sha256},
	}
	return pcrs
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// optionRomPCRs returns the PCR values for the option_rom_eventlog test log.
func optionRomPCRs(t *testing.T) []PCR {
	sha1 := mustCryptoHash(t, HashSHA1)
	return []PCR{
		{Index: 0, Digest: b64Decode(t, "AVGK7ch6DvUF0nJh74NYCefaAIY="), DigestAlg: sha1},
		{Index: 1, Digest: b64Decode(t, "vr/0wIpmd0c6tgTO3vuC+FDN6IM="), DigestAlg: sha1},
		{Index: 2, Digest: b64Decode(t, "NmoxoMB1No8OEIVzM+ou1uigD9M="), DigestAlg: sha1},
		{Index: 3, Digest: b64Decode(t, "sqg7Dr8vg3Qpmlsr38MeqVWtcjY="), DigestAlg: sha1},
		{Index: 4, Digest: b64Decode(t, "OfOIw5WekEaUcm9MAVttzq4GgKE="), DigestAlg: sha1},
		{Index: 5, Digest: b64Decode(t, "cjoFIM9/KXhUh0G9FUFwayRGRZ4="), DigestAlg: sha1},
		{Index: 6, Digest: b64Decode(t, "sqg7Dr8vg3Qpmlsr38MeqVWtcjY="), DigestAlg: sha1},
		{Index: 7, Digest: b64Decode(t, "IN59+6a838ytrX4+sJnJHU2Xxa0="), DigestAlg: sha1},
	}
}
