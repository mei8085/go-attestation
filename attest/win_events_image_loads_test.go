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
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/google/go-attestation/attest/internal"
	"github.com/google/go-cmp/cmp"
)

// The tests in this file build SIPA Loaded Module Aggregation events directly
// and feed them to ParseWinEvents. They treat each LMA record as a distinct
// load measurement, which is the unit Windows measures: two records that carry
// the same authenticode hash are still two measurements, and their fields must
// not be merged.

// lmaField is one sub-event of an LMA aggregation.
type lmaField struct {
	typ     windowsEvent
	payload []byte
}

func leUint64(v uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return b
}

func leUint32(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

func utf16Payload(s string) []byte {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:], v)
	}
	return b
}

func imageBaseField(base uint64) lmaField {
	return lmaField{typ: imageBase, payload: leUint64(base)}
}

func hashField(hash []byte) lmaField {
	return lmaField{typ: authenticodeHash, payload: hash}
}

func pathField(path string) lmaField {
	return lmaField{typ: filePath, payload: utf16Payload(path)}
}

func imageSizeField(size uint64) lmaField {
	return lmaField{typ: imageSize, payload: leUint64(size)}
}

func hashAlgField(alg WinCSPAlg) lmaField {
	return lmaField{typ: hashAlgorithmID, payload: leUint32(uint32(alg))}
}

func validatedField(validated bool) lmaField {
	var b byte
	if validated {
		b = 1
	}
	return lmaField{typ: imageValidated, payload: []byte{b}}
}

func issuerField(issuer string) lmaField {
	return lmaField{typ: authorityIssuer, payload: utf16Payload(issuer)}
}

func publisherField(publisher string) lmaField {
	return lmaField{typ: authorityPublisher, payload: utf16Payload(publisher)}
}

func serialField(serial []byte) lmaField {
	return lmaField{typ: authoritySerial, payload: serial}
}

func sha1Field(sha1 []byte) lmaField {
	return lmaField{typ: authoritySHA1Thumbprint, payload: sha1}
}

// lmaEvent builds a tagged SIPA event containing one LMA aggregation made of
// the given fields.
func lmaEvent(t *testing.T, index int, fields ...lmaField) Event {
	t.Helper()
	return sipaContainerEvent(t, index, lmaSIPAEvent(t, fields...))
}

// sipaContainerEvent wraps raw SIPA sub-event bytes in a container tagged
// event and computes the digest of the resulting event data.
func sipaContainerEvent(t *testing.T, index int, inner []byte) Event {
	t.Helper()
	data := make([]byte, 8+len(inner))
	binary.LittleEndian.PutUint32(data[0:4], uint32(sipaContainer))
	binary.LittleEndian.PutUint32(data[4:8], uint32(len(inner)))
	copy(data[8:], inner)
	digest := sha256.Sum256(data)
	return Event{
		Index:  index,
		Type:   EventType(0x00000006), // EV_EVENT_TAG
		Data:   data,
		Digest: digest[:],
	}
}

func hashN(b byte) []byte {
	h := make([]byte, 32)
	for i := range h {
		h[i] = b
	}
	return h
}

// TestParseWinEventsImageLoadsDistinguishesLoads checks that two LMA records
// sharing an authenticode hash produce two ordered per-load records whose
// fields stay with the record that measured them.
func TestParseWinEventsImageLoadsDistinguishesLoads(t *testing.T) {
	shared := hashN(0xab)
	firstPath := `\Windows\System32\drivers\shared.sys`
	secondPath := `\Windows\System32\drivers\shared2.sys`

	events := []Event{
		lmaEvent(t, 12, hashField(shared), imageBaseField(0x1000)),
		lmaEvent(t, 13,
			pathField(firstPath),
			imageSizeField(4096),
			hashField(shared),
			hashAlgField(WinAlgSHA256),
			validatedField(true),
			issuerField("Issuer One"),
			publisherField("Publisher One"),
			serialField([]byte{0x01, 0x02}),
			sha1Field(hashN(0x01)[:20]),
		),
		lmaEvent(t, 12, hashField(shared), imageBaseField(0x2000)),
		lmaEvent(t, 13,
			pathField(secondPath),
			imageSizeField(8192),
			hashField(shared),
			hashAlgField(WinAlgSHA256),
			validatedField(false),
			issuerField("Issuer Two"),
			publisherField("Publisher Two"),
			serialField([]byte{0x03, 0x04}),
			sha1Field(hashN(0x02)[:20]),
		),
	}

	win, err := ParseWinEvents(events)
	if err != nil {
		t.Fatalf("ParseWinEvents() failed: %v", err)
	}

	if got, want := len(win.ImageLoads), 4; got != want {
		t.Fatalf("len(ImageLoads) = %d, want %d records", got, want)
	}

	// Records must be delivered in log order, and each must keep only the
	// fields its own aggregation measured.
	type projection struct {
		Path      string
		Base      uint64
		HasBase   bool
		Size      uint64
		Validated bool
		Issuer    string
		Publisher string
		Serial    []byte
		Measured  string
	}
	got := make([]projection, len(win.ImageLoads))
	for i, l := range win.ImageLoads {
		got[i] = projection{
			Path:      l.FilePath,
			Base:      l.ImageBase,
			HasBase:   l.Has(WinImageLoadImageBase),
			Size:      l.ImageSize,
			Validated: l.ImageValidated,
			Issuer:    l.AuthorityIssuer,
			Publisher: l.AuthorityPublisher,
			Serial:    l.AuthoritySerial,
			Measured:  l.Measured.String(),
		}
	}
	want := []projection{
		{
			Base:     0x1000,
			HasBase:  true,
			Measured: "image base|authenticode hash",
		},
		{
			Path:      firstPath,
			Size:      4096,
			Validated: true,
			Issuer:    "Issuer One",
			Publisher: "Publisher One",
			Serial:    []byte{0x01, 0x02},
			Measured:  "file path|image size|authenticode hash|hash algorithm|image validated|authority issuer|authority publisher|authority serial|authority SHA1 thumbprint",
		},
		{
			Base:     0x2000,
			HasBase:  true,
			Measured: "image base|authenticode hash",
		},
		{
			Path:      secondPath,
			Size:      8192,
			Validated: false,
			Issuer:    "Issuer Two",
			Publisher: "Publisher Two",
			Serial:    []byte{0x03, 0x04},
			Measured:  "file path|image size|authenticode hash|hash algorithm|image validated|authority issuer|authority publisher|authority serial|authority SHA1 thumbprint",
		},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ImageLoads fields (-want +got):\n%s", diff)
	}

	// Every record references the same digest, which is exactly the reason
	// digest-keyed aggregation is ambiguous.
	for i, l := range win.ImageLoads {
		if !bytes.Equal(l.AuthenticodeHash, shared) {
			t.Errorf("ImageLoads[%d].AuthenticodeHash = %x, want %x", i, l.AuthenticodeHash, shared)
		}
	}

	// The legacy aggregate remains available and still collects every
	// measured address under the shared digest.
	key := "abababababababababababababababababababababababababababababababab"
	agg, ok := win.LoadedModules[key]
	if !ok {
		t.Fatalf("LoadedModules missing aggregate for %s", key)
	}
	if diff := cmp.Diff([]uint64{0x2000, 0x1000}, agg.ImageBase); diff != "" {
		t.Errorf("LoadedModules[%s].ImageBase (-want +got):\n%s", key, diff)
	}
	if agg.FilePath != secondPath {
		t.Errorf("LoadedModules[%s].FilePath = %q, want the latest record %q", key, agg.FilePath, secondPath)
	}
}

// TestParseWinEventsImageLoadsIncompleteEvidence checks that a record which
// lacks a field is reported as incomplete and does not borrow the value from a
// different record with the same digest.
func TestParseWinEventsImageLoadsIncompleteEvidence(t *testing.T) {
	shared := hashN(0xcd)

	events := []Event{
		// Complete on its own: path, address and digest measured together.
		lmaEvent(t, 12,
			pathField(`\Windows\System32\complete.sys`),
			imageBaseField(0x3000),
			hashField(shared),
		),
		// Incomplete: no path, so it cannot be tied to a file name.
		lmaEvent(t, 12,
			imageBaseField(0x4000),
			hashField(shared),
		),
		// Incomplete: no address.
		lmaEvent(t, 13,
			pathField(`\Windows\System32\noaddress.sys`),
			hashField(shared),
		),
		// Incomplete: no digest.
		lmaEvent(t, 13,
			pathField(`\Windows\System32\nohash.sys`),
			imageBaseField(0x5000),
		),
	}

	win, err := ParseWinEvents(events)
	if err != nil {
		t.Fatalf("ParseWinEvents() failed: %v", err)
	}
	if got, want := len(win.ImageLoads), 4; got != want {
		t.Fatalf("len(ImageLoads) = %d, want %d", got, want)
	}

	complete := []bool{
		win.ImageLoads[0].Complete(),
		win.ImageLoads[1].Complete(),
		win.ImageLoads[2].Complete(),
		win.ImageLoads[3].Complete(),
	}
	if diff := cmp.Diff([]bool{true, false, false, false}, complete); diff != "" {
		t.Errorf("Complete() per record (-want +got):\n%s", diff)
	}

	// The record without a path must not adopt another record's path, and its
	// address must be reported as measured while the path is reported absent.
	l := win.ImageLoads[1]
	if l.FilePath != "" || l.Has(WinImageLoadFilePath) {
		t.Errorf("record without a path reports FilePath=%q, hasPath=%v", l.FilePath, l.Has(WinImageLoadFilePath))
	}
	if !l.Has(WinImageLoadImageBase) || l.ImageBase != 0x4000 {
		t.Errorf("record reports ImageBase=%#x, hasBase=%v", l.ImageBase, l.Has(WinImageLoadImageBase))
	}

	// The record without an address must not adopt another record's address.
	l = win.ImageLoads[2]
	if l.Has(WinImageLoadImageBase) {
		t.Errorf("record without an address reports hasBase=true, ImageBase=%#x", l.ImageBase)
	}
	if l.FilePath != `\Windows\System32\noaddress.sys` {
		t.Errorf("record path = %q", l.FilePath)
	}

	// The record without a digest reports no digest at all.
	l = win.ImageLoads[3]
	if l.Has(WinImageLoadAuthenticodeHash) || l.AuthenticodeHash != nil {
		t.Errorf("record without a digest reports hash=%x", l.AuthenticodeHash)
	}
}

// TestParseWinEventsImageLoadsOrderAcrossEvents checks that records from
// several tagged events, from both PCR 12 and PCR 13, and from a single tagged
// event holding more than one aggregation, are reported in boot log order with
// the PCR each was measured into.
func TestParseWinEventsImageLoadsOrderAcrossEvents(t *testing.T) {
	events := []Event{
		lmaEvent(t, 12, hashField(hashN(0x01)), imageBaseField(0x100)),
		lmaEvent(t, 13, hashField(hashN(0x02)), pathField(`a.sys`)),
		sipaContainerEventMulti(t, 12,
			lmaSIPAEvent(t, hashField(hashN(0x03))),
			lmaSIPAEvent(t, hashField(hashN(0x04))),
		),
		lmaEvent(t, 13, hashField(hashN(0x05)), pathField(`e.sys`)),
	}

	win, err := ParseWinEvents(events)
	if err != nil {
		t.Fatalf("ParseWinEvents() failed: %v", err)
	}
	var order [][]byte
	var pcrs []int
	for _, l := range win.ImageLoads {
		order = append(order, l.AuthenticodeHash)
		pcrs = append(pcrs, l.PCRIndex)
	}
	want := [][]byte{hashN(0x01), hashN(0x02), hashN(0x03), hashN(0x04), hashN(0x05)}
	if diff := cmp.Diff(want, order); diff != "" {
		t.Errorf("ImageLoads order (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]int{12, 13, 12, 12, 13}, pcrs); diff != "" {
		t.Errorf("ImageLoads PCRIndex (-want +got):\n%s", diff)
	}
}

// sipaContainerEventMulti wraps already-serialized SIPA sub-events in a single
// container tagged event.
func sipaContainerEventMulti(t *testing.T, index int, subEvents ...[]byte) Event {
	t.Helper()
	return sipaContainerEvent(t, index, bytes.Join(subEvents, nil))
}

// lmaSIPAEvent serializes one LMA aggregation from the given fields.
func lmaSIPAEvent(t *testing.T, fields ...lmaField) []byte {
	t.Helper()
	var inner bytes.Buffer
	for _, f := range fields {
		binary.Write(&inner, binary.LittleEndian, microsoftEventHeader{Type: f.typ, Size: uint32(len(f.payload))})
		inner.Write(f.payload)
	}
	out := make([]byte, 8+inner.Len())
	binary.LittleEndian.PutUint32(out[0:4], uint32(loadedModuleAggregation))
	binary.LittleEndian.PutUint32(out[4:8], uint32(inner.Len()))
	copy(out[8:], inner.Bytes())
	return out
}

// TestParseWinEventsImageLoadsStableAgainstInputAndLaterParsing checks that
// parsing does not modify the input events, and that records already handed
// back are not changed by parsing a further log or by the caller reusing the
// input buffers.
func TestParseWinEventsImageLoadsStableAgainstInputAndLaterParsing(t *testing.T) {
	shared := hashN(0xef)
	events := []Event{
		lmaEvent(t, 12, hashField(append([]byte(nil), shared...)), imageBaseField(0x1000)),
		lmaEvent(t, 13, pathField(`stable.sys`), hashField(shared)),
	}

	// Snapshot the raw input bytes before parsing.
	before := make([][]byte, len(events))
	for i, e := range events {
		before[i] = append([]byte(nil), e.Data...)
	}

	first, err := ParseWinEvents(events)
	if err != nil {
		t.Fatalf("ParseWinEvents() failed: %v", err)
	}
	if len(first.ImageLoads) != 2 {
		t.Fatalf("len(ImageLoads) = %d, want 2", len(first.ImageLoads))
	}

	// Parsing must leave the input events untouched.
	for i, e := range events {
		if !bytes.Equal(e.Data, before[i]) {
			t.Errorf("event %d data was modified by parsing", i)
		}
	}

	// Snapshot the delivered records.
	firstHashes := make([][]byte, len(first.ImageLoads))
	firstBases := make([]uint64, len(first.ImageLoads))
	firstPaths := make([]string, len(first.ImageLoads))
	for i, l := range first.ImageLoads {
		firstHashes[i] = append([]byte(nil), l.AuthenticodeHash...)
		firstBases[i] = l.ImageBase
		firstPaths[i] = l.FilePath
	}
	aggBefore := append([]uint64(nil), first.LoadedModules[hexOf(shared)].ImageBase...)

	// Overwriting the input buffers after parsing must not change the
	// delivered records: the result holds its own copies.
	for i := range events {
		for j := range events[i].Data {
			events[i].Data[j] ^= 0xff
		}
	}

	// Parse a second, unrelated log. It must not disturb the first result.
	secondEvents := []Event{
		lmaEvent(t, 12, hashField(hashN(0x11)), imageBaseField(0x9000)),
	}
	if _, err := ParseWinEvents(secondEvents); err != nil {
		t.Fatalf("second ParseWinEvents() failed: %v", err)
	}

	for i, l := range first.ImageLoads {
		if !bytes.Equal(l.AuthenticodeHash, firstHashes[i]) {
			t.Errorf("ImageLoads[%d].AuthenticodeHash changed after later parsing: %x != %x", i, l.AuthenticodeHash, firstHashes[i])
		}
		if l.ImageBase != firstBases[i] || l.FilePath != firstPaths[i] {
			t.Errorf("ImageLoads[%d] changed after later parsing: base %#x->%#x path %q->%q", i, firstBases[i], l.ImageBase, firstPaths[i], l.FilePath)
		}
	}

	if diff := cmp.Diff(aggBefore, first.LoadedModules[hexOf(shared)].ImageBase); diff != "" {
		t.Errorf("LoadedModules images changed after later parsing (-want +got):\n%s", diff)
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, v := range b {
		out = append(out, digits[v>>4], digits[v&0xf])
	}
	return string(out)
}

// TestParseWinEventsImageLoadsDuplicateFields checks that a single aggregation
// which repeats a field is rejected, even when the repeated value is zero.
func TestParseWinEventsImageLoadsDuplicateFields(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields []lmaField
	}{
		{"duplicate image base", []lmaField{imageBaseField(0x1000), imageBaseField(0x2000)}},
		{"duplicate zero image base", []lmaField{imageBaseField(0), imageBaseField(0)}},
		{"duplicate path", []lmaField{pathField(`a.sys`), pathField(`b.sys`)}},
		{"duplicate hash", []lmaField{hashField(hashN(1)), hashField(hashN(2))}},
		{"duplicate image size", []lmaField{imageSizeField(1), imageSizeField(2)}},
		{"duplicate hash algorithm", []lmaField{hashAlgField(WinAlgSHA256), hashAlgField(WinAlgSHA1)}},
		{"duplicate image validated", []lmaField{validatedField(true), validatedField(false)}},
		{"duplicate authority issuer", []lmaField{issuerField("a"), issuerField("b")}},
		{"duplicate authority publisher", []lmaField{publisherField("a"), publisherField("b")}},
		{"duplicate authority serial", []lmaField{serialField([]byte{1}), serialField([]byte{2})}},
		{"duplicate authority SHA1", []lmaField{sha1Field(hashN(1)[:20]), sha1Field(hashN(2)[:20])}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseWinEvents([]Event{lmaEvent(t, 12, tc.fields...)})
			if err == nil {
				t.Error("ParseWinEvents() succeeded, want error for duplicate field in one LMA aggregation")
			}
		})
	}
}

// TestParseWinEventsImageLoadsIgnoresNonLoads checks that a log with no LMA
// events reports an empty load list, which is distinct from an incomplete
// record.
func TestParseWinEventsImageLoadsIgnoresNonLoads(t *testing.T) {
	events := []Event{
		sipaContainerEvent(t, 12, mustSIPA(t, bootCounter, leUint64(1))),
	}
	win, err := ParseWinEvents(events)
	if err != nil {
		t.Fatalf("ParseWinEvents() failed: %v", err)
	}
	if len(win.ImageLoads) != 0 {
		t.Errorf("ImageLoads = %v, want no records", win.ImageLoads)
	}
}

func mustSIPA(t *testing.T, typ windowsEvent, payload []byte) []byte {
	t.Helper()
	b := make([]byte, 8+len(payload))
	binary.LittleEndian.PutUint32(b[0:4], uint32(typ))
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(payload)))
	copy(b[8:], payload)
	return b
}

// TestParseWinEventsImageLoadsCapturedLog checks the per-load manifest against
// a captured Windows boot log. It independently walks the tagged events to
// find every LMA aggregation, in log order, and verifies that ImageLoads holds
// exactly one record per aggregation with the same fields.
func TestParseWinEventsImageLoadsCapturedLog(t *testing.T) {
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

	win, err := ParseWinEvents(events)
	if err != nil {
		t.Fatalf("ParseWinEvents() failed: %v", err)
	}

	want := capturedImageLoads(t, events)
	if len(win.ImageLoads) != len(want) {
		t.Fatalf("len(ImageLoads) = %d, want %d (one per LMA aggregation)", len(win.ImageLoads), len(want))
	}
	for i := range want {
		got := win.ImageLoads[i]
		w := want[i]
		if got.FilePath != w.path {
			t.Errorf("ImageLoads[%d].FilePath = %q, want %q", i, got.FilePath, w.path)
		}
		if got.Has(WinImageLoadFilePath) != w.hasPath {
			t.Errorf("ImageLoads[%d] hasPath = %v, want %v", i, got.Has(WinImageLoadFilePath), w.hasPath)
		}
		if got.ImageBase != w.base || got.Has(WinImageLoadImageBase) != w.hasBase {
			t.Errorf("ImageLoads[%d] base = %#x (measured=%v), want %#x (measured=%v)", i, got.ImageBase, got.Has(WinImageLoadImageBase), w.base, w.hasBase)
		}
		if !bytes.Equal(got.AuthenticodeHash, w.hash) {
			t.Errorf("ImageLoads[%d].AuthenticodeHash = %x, want %x", i, got.AuthenticodeHash, w.hash)
		}
		if got.PCRIndex != w.pcr {
			t.Errorf("ImageLoads[%d].PCRIndex = %d, want %d", i, got.PCRIndex, w.pcr)
		}
		// A record without a path must report an empty path, never one
		// borrowed from a record with the same digest.
		if !w.hasPath && got.FilePath != "" {
			t.Errorf("ImageLoads[%d] has no path but reports %q", i, got.FilePath)
		}
	}
}

type capturedLoad struct {
	pcr     int
	path    string
	hasPath bool
	base    uint64
	hasBase bool
	hash    []byte
}

// capturedImageLoads independently decodes the LMA aggregations in the
// verified event sequence, so the test does not depend on the parser under
// test to say how many loads there are.
func capturedImageLoads(t *testing.T, events []Event) []capturedLoad {
	t.Helper()
	var out []capturedLoad
	for _, e := range events {
		if e.Index != 12 && e.Index != 13 {
			continue
		}
		et, err := internal.UntrustedParseEventType(uint32(e.Type))
		if err != nil || et != internal.EventTag {
			continue
		}
		tagged, err := internal.ParseTaggedEventData(e.Data)
		if err != nil {
			t.Fatalf("ParseTaggedEventData(event %d): %v", e.sequence, err)
		}
		if windowsEvent(tagged.ID)&sipaTypeMask != sipaContainer {
			continue
		}
		buf := tagged.Data
		for len(buf) > 0 {
			if len(buf) < 8 {
				t.Fatalf("event %d: truncated SIPA header", e.sequence)
			}
			typ := windowsEvent(binary.LittleEndian.Uint32(buf[0:4]))
			size := binary.LittleEndian.Uint32(buf[4:8])
			buf = buf[8:]
			if uint64(size) > uint64(len(buf)) {
				t.Fatalf("event %d: SIPA sub-event larger than remaining data", e.sequence)
			}
			payload := buf[:size]
			buf = buf[size:]
			if typ != loadedModuleAggregation {
				continue
			}
			rec := decodeCapturedLMA(t, e.sequence, payload)
			rec.pcr = e.Index
			out = append(out, rec)
		}
	}
	return out
}

func decodeCapturedLMA(t *testing.T, sequence int, payload []byte) capturedLoad {
	t.Helper()
	var l capturedLoad
	for len(payload) > 0 {
		if len(payload) < 8 {
			t.Fatalf("event %d: truncated LMA sub-event", sequence)
		}
		typ := windowsEvent(binary.LittleEndian.Uint32(payload[0:4]))
		size := binary.LittleEndian.Uint32(payload[4:8])
		payload = payload[8:]
		if uint64(size) > uint64(len(payload)) {
			t.Fatalf("event %d: LMA sub-event larger than remaining data", sequence)
		}
		field := payload[:size]
		payload = payload[size:]
		switch typ {
		case imageBase:
			if size != 8 {
				t.Fatalf("event %d: image base payload %d bytes, want 8", sequence, size)
			}
			l.base = binary.LittleEndian.Uint64(field)
			l.hasBase = true
		case filePath:
			u := make([]uint16, len(field)/2)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(field[i*2:])
			}
			l.path = strings.TrimSuffix(string(utf16.Decode(u)), "\x00")
			l.hasPath = true
		case authenticodeHash:
			l.hash = append([]byte(nil), field...)
		}
	}
	return l
}
