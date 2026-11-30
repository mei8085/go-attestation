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
	"crypto"
	"encoding/binary"
	"os"
	"testing"
)

// These tests pin the contract of AppendEventLogs:
//
//   - Combining is provenance preserving: every input's events appear as one
//     contiguous segment, the segments tile the combined event sequence, and
//     each event can be traced back to the input that supplied it.
//   - The digest algorithm conclusion is explicit per input. A declared
//     algorithm is either retained (carried for every event) or reported as
//     dropped; it is never silently claimed.
//   - The combined log is a real event log: replaying it against the same
//     event sequence's PCR values succeeds under every retained algorithm, and
//     yields the same PCR measurements as the single whole log.
//   - Incompatible inputs fail outright with a nil result, so no partial log
//     and no misleading provenance range escapes a failed combination.
//   - Inputs are never modified, so a failure leaves original logs intact and
//     re-usable.

// buildEventLogBytes serializes a crypto-agile event log from events, declaring
// exactly algs in the spec's declaration order. It is the test-side mirror of
// the on-disk format, written independently of the production serializer.
func buildEventLogBytes(t *testing.T, algs []HashAlg, events []rawEvent) []byte {
	t.Helper()
	var spec specIDEventHeader
	spec.Signature = wantSignature
	spec.VersionMajor = wantMajor
	spec.VersionMinor = wantMinor
	spec.NumAlgs = uint32(len(algs))

	var buf bytes.Buffer
	writeLE(t, &buf, spec)
	for _, alg := range algs {
		h, err := alg.cryptoHash()
		if err != nil {
			t.Fatalf("hashing algorithm %v: %v", alg, err)
		}
		writeLE(t, &buf, specAlgSize{ID: uint16(alg), Size: uint16(h.Size())})
	}
	buf.WriteByte(0) // no vendor info
	data := buf.Bytes()

	var out bytes.Buffer
	writeLE(t, &out, rawEventHeader{
		PCRIndex:  0,
		Type:      eventTypeNoAction,
		EventSize: uint32(len(data)),
	})
	out.Write(data)

	for _, e := range events {
		writeLE(t, &out, rawEvent2Header{PCRIndex: uint32(e.index), Type: uint32(e.typ)})
		writeLE(t, &out, uint32(len(e.digests)))
		for _, d := range e.digests {
			alg, err := FromCryptoHash(d.hash)
			if err != nil {
				t.Fatalf("mapping digest hash %v: %v", d.hash, err)
			}
			writeLE(t, &out, uint16(alg))
			out.Write(d.data)
		}
		writeLE(t, &out, uint32(len(e.data)))
		out.Write(e.data)
	}
	return out.Bytes()
}

func writeLE(t *testing.T, buf *bytes.Buffer, v any) {
	t.Helper()
	if err := binary.Write(buf, binary.LittleEndian, v); err != nil {
		t.Fatalf("writing %T: %v", v, err)
	}
}

// measuringEvent builds an event whose digest under each named hash is the hash
// of data, so replay sees internally consistent measurements.
func measuringEvent(t *testing.T, pcr int, typ EventType, data []byte, hashes ...crypto.Hash) rawEvent {
	t.Helper()
	e := rawEvent{index: pcr, typ: typ, data: data}
	for _, h := range hashes {
		hh := h.New()
		hh.Write(data)
		e.digests = append(e.digests, digest{hash: h, data: hh.Sum(nil)})
	}
	return e
}

// readTestLog loads a testdata event log, failing the test if it is missing.
func readTestLog(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("reading %s: %v", name, err)
	}
	return b
}

// replayBankOf independently replays the parsed events of log under alg,
// applying TCG extend semantics. It only includes measured PCRs.
func replayBankOf(t *testing.T, log *EventLog, alg HashAlg) map[int][]byte {
	t.Helper()
	return replayEventSequence(t, log.rawEvents, alg)
}

// buildTPM12EventLogBytes serializes a TPM 1.2 (SHA-1 only) event log, which
// has no crypto-agile Spec ID event and therefore no algorithms to reconcile.
func buildTPM12EventLogBytes(t *testing.T, events []rawEvent) []byte {
	t.Helper()
	var out bytes.Buffer
	for _, e := range events {
		var d [20]byte
		for _, cand := range e.digests {
			if cand.hash == crypto.SHA1 {
				if len(cand.data) != 20 {
					t.Fatalf("SHA-1 digest is %d bytes, want 20", len(cand.data))
				}
				copy(d[:], cand.data)
			}
		}
		writeLE(t, &out, rawEventHeader{
			PCRIndex:  uint32(e.index),
			Type:      uint32(e.typ),
			Digest:    d,
			EventSize: uint32(len(e.data)),
		})
		out.Write(e.data)
	}
	return out.Bytes()
}

// TestAppendEventLogsRealData combines a real captured boot log with a real
// supplemental log whose declared algorithms are a subset of the base's. The
// retained algorithm set must be the intersection, and the combined log must
// replay to the same PCR values as replaying the same event sequence as one
// log.
func TestAppendEventLogsRealData(t *testing.T) {
	base := readTestLog(t, "testdata/ubuntu_2104_shielded_vm_no_secure_boot_eventlog")
	// The supplemental log used by TestAppendEvents: declares SHA-1 + SHA-256
	// and carries one PCR 8 EV_EVENT_TAG event.
	extra := readTestLog(t, "testdata/ubuntu_2104_supplement_eventlog")

	baseCopy := append([]byte(nil), base...)
	extraCopy := append([]byte(nil), extra...)

	res, err := AppendEventLogs(
		EventLogInput{Name: "base", Log: base},
		EventLogInput{Name: "supplement", Log: extra},
	)
	if err != nil {
		t.Fatalf("AppendEventLogs() failed: %v", err)
	}
	if !bytes.Equal(base, baseCopy) || !bytes.Equal(extra, extraCopy) {
		t.Fatalf("AppendEventLogs modified an input log")
	}

	baseLog, err := ParseEventLog(base)
	if err != nil {
		t.Fatalf("parsing base log: %v", err)
	}
	extraLog, err := ParseEventLog(extra)
	if err != nil {
		t.Fatalf("parsing extra log: %v", err)
	}

	// Retained algorithms are exactly the intersection of declaration sets.
	if got, want := res.Algs, []HashAlg{HashSHA1, HashSHA256}; !equalHashAlgs(got, want) {
		t.Errorf("combined Algs = %v, want %v", got, want)
	}
	if len(res.Segments) != 2 {
		t.Fatalf("got %d segments, want 2", len(res.Segments))
	}

	// Segments tile the combined event sequence contiguously and preserve each
	// input's event range.
	wantCounts := []int{len(baseLog.rawEvents), len(extraLog.rawEvents)}
	next := 0
	for i, seg := range res.Segments {
		if seg.Source != i {
			t.Errorf("segment %d has Source %d, want %d", i, seg.Source, i)
		}
		if seg.FirstEvent != next {
			t.Errorf("segment %d starts at %d, want %d", i, seg.FirstEvent, next)
		}
		if seg.EventCount != wantCounts[i] {
			t.Errorf("segment %d has %d events, want %d", i, seg.EventCount, wantCounts[i])
		}
		next = seg.EndEvent()
		if got, want := seg.Name, []string{"base", "supplement"}[i]; got != want {
			t.Errorf("segment %d Name = %q, want %q", i, got, want)
		}
	}

	combined, err := ParseEventLog(res.Log)
	if err != nil {
		t.Fatalf("parsing combined log: %v", err)
	}
	if next != len(combined.rawEvents) {
		t.Errorf("segments cover %d events, combined log has %d", next, len(combined.rawEvents))
	}

	// Per-input algorithm conclusion: base declares SHA-1/256/384, so SHA-384
	// is dropped for it; the supplement declares only SHA-1/256, all retained.
	if got, want := res.Segments[0].RetainedAlgs, []HashAlg{HashSHA1, HashSHA256}; !equalHashAlgs(got, want) {
		t.Errorf("base RetainedAlgs = %v, want %v", got, want)
	}
	if got, want := res.Segments[0].DroppedAlgs, []HashAlg{HashSHA384}; !equalHashAlgs(got, want) {
		t.Errorf("base DroppedAlgs = %v, want %v", got, want)
	}
	if got, want := res.Segments[1].RetainedAlgs, []HashAlg{HashSHA1, HashSHA256}; !equalHashAlgs(got, want) {
		t.Errorf("supplement RetainedAlgs = %v, want %v", got, want)
	}
	if len(res.Segments[1].DroppedAlgs) != 0 {
		t.Errorf("supplement DroppedAlgs = %v, want none", res.Segments[1].DroppedAlgs)
	}

	// Provenance lookups agree with the segments.
	for i, seg := range res.Segments {
		first, end, ok := res.EventRange(i)
		if !ok || first != seg.FirstEvent || end != seg.EndEvent() {
			t.Errorf("EventRange(%d) = %d, %d, %v; want %d, %d, true", i, first, end, ok, seg.FirstEvent, seg.EndEvent())
		}
		for pos := seg.FirstEvent; pos < seg.EndEvent(); pos++ {
			if got, ok := res.SegmentForEvent(pos); !ok || got.Source != i {
				t.Errorf("SegmentForEvent(%d) = source %d, %v; want source %d", pos, got.Source, ok, i)
			}
		}
	}
	if _, ok := res.SegmentForEvent(next); ok {
		t.Errorf("SegmentForEvent(%d) unexpectedly found a segment past the log", next)
	}

	// Segment positions index the events as EventLog.Events returns them, so
	// the events at a segment's range must be exactly that input's events.
	combinedEvents := combined.Events(HashSHA256)
	if len(combinedEvents) != next {
		t.Fatalf("Events() returned %d events, want %d", len(combinedEvents), next)
	}
	for i, seg := range res.Segments {
		inputEvents := []*EventLog{baseLog, extraLog}[i].Events(HashSHA256)
		for off := 0; off < seg.EventCount; off++ {
			want := inputEvents[off]
			got := combinedEvents[seg.FirstEvent+off]
			if got.Index != want.Index || got.Type != want.Type || !bytes.Equal(got.Data, want.Data) {
				t.Errorf("segment %d event %d does not match input event (PCR %d/%d, type %v/%v)",
					i, off, got.Index, want.Index, got.Type, want.Type)
			}
		}
	}

	// The combined log measures the same PCRs as the concatenated inputs
	// under every retained algorithm.
	for _, alg := range res.Algs {
		// Replay the whole event sequence (base then supplement) straight
		// from the parsed events; this is the "single whole log" baseline.
		got := replayEventSequence(t, append(append([]rawEvent(nil), baseLog.rawEvents...), extraLog.rawEvents...), alg)
		combinedBank := replayBankOf(t, combined, alg)

		for idx, digest := range combinedBank {
			if !bytes.Equal(got[idx], digest) {
				t.Errorf("%v: combined PCR %d = %x, want %x from the event sequence", alg, idx, digest, got[idx])
			}
		}
		for idx, digest := range got {
			if !bytes.Equal(combinedBank[idx], digest) {
				t.Errorf("%v: combined log is missing PCR %d (%x)", alg, idx, digest)
			}
		}
	}
}

// replayEventSequence replays an explicit event sequence under alg with TCG
// semantics, starting each measured PCR from its protocol initial value. It is
// independent of EventLog replay so the test can compare two representations
// of the same sequence.
func replayEventSequence(t *testing.T, events []rawEvent, alg HashAlg) map[int][]byte {
	t.Helper()
	h, err := alg.cryptoHash()
	if err != nil {
		t.Fatalf("resolving %v: %v", alg, err)
	}
	out := map[int][]byte{}
	locality := byte(0)
	for _, e := range events {
		if e.typ == eventTypeNoAction {
			// A StartupLocality event sets PCR 0's initial value, matching
			// replayPCR.
			if l, ok := startupLocalityEvent(e); ok {
				locality = l
			}
			continue
		}
		var d []byte
		for _, cand := range e.digests {
			if cand.hash == h {
				d = cand.data
				break
			}
		}
		if d == nil {
			t.Fatalf("event on PCR %d has no %v digest", e.index, h)
		}
		cur, ok := out[e.index]
		if !ok {
			cur = initialPCRValue(PCR{Index: e.index, DigestAlg: h}, locality)
		}
		x := h.New()
		x.Write(cur)
		x.Write(d)
		out[e.index] = x.Sum(nil)
	}
	return out
}

// TestAppendEventLogsSynthetic covers the protocol edges that real captures do
// not exercise: two logs with disjoint declared algorithm sets, an EV_NO_ACTION
// event that carries no digest for a shared algorithm, and verification that
// the combined log replays to the sequence's PCR values.
func TestAppendEventLogsSynthetic(t *testing.T) {
	// SHA-256-only log with a locality no-action event and two measurements.
	specLocality := rawEvent{
		index: 0,
		typ:   eventTypeNoAction,
		data:  []byte("StartupLocality\x00\x03"),
	}
	a1 := measuringEvent(t, 0, 0x00000001, []byte("firmware"), crypto.SHA256)
	a2 := measuringEvent(t, 4, 0x80000003, []byte("bootloader"), crypto.SHA256)
	logA := buildEventLogBytes(t, []HashAlg{HashSHA256}, []rawEvent{specLocality, a1, a2})

	// SHA-256 + SHA-384 log that actually measures under both.
	b1 := measuringEvent(t, 4, 0x80000003, []byte("kernel"), crypto.SHA256, crypto.SHA384)
	logB := buildEventLogBytes(t, []HashAlg{HashSHA256, HashSHA384}, []rawEvent{b1})

	res, err := AppendEventLogs(
		EventLogInput{Name: "firmware", Log: logA},
		EventLogInput{Name: "kernel", Log: logB},
	)
	if err != nil {
		t.Fatalf("AppendEventLogs() failed: %v", err)
	}
	if got, want := res.Algs, []HashAlg{HashSHA256}; !equalHashAlgs(got, want) {
		t.Errorf("combined Algs = %v, want %v", got, want)
	}
	if got, want := res.Segments[0].DroppedAlgs, []HashAlg(nil); !equalHashAlgs(got, want) {
		t.Errorf("log A dropped %v, want none", got)
	}
	if got, want := res.Segments[1].DroppedAlgs, []HashAlg{HashSHA384}; !equalHashAlgs(got, want) {
		t.Errorf("log B dropped %v, want %v", got, want)
	}
	if got, want := res.Segments[0].EventCount, 3; got != want {
		t.Errorf("log A segment has %d events, want %d", got, want)
	}
	if got, want := res.Segments[1].EventCount, 1; got != want {
		t.Errorf("log B segment has %d events, want %d", got, want)
	}

	combined, err := ParseEventLog(res.Log)
	if err != nil {
		t.Fatalf("parsing combined log: %v", err)
	}

	// The EV_NO_ACTION locality must be preserved so PCR 0 replays correctly,
	// and the no-action event is exempt from carrying a SHA-256 digest.
	var sawNoAction bool
	for _, e := range combined.rawEvents {
		if e.typ == eventTypeNoAction {
			sawNoAction = true
			if string(e.data) != "StartupLocality\x00\x03" {
				t.Errorf("no-action data = %q, want StartupLocality", e.data)
			}
		}
	}
	if !sawNoAction {
		t.Errorf("combined log dropped the EV_NO_ACTION locality event")
	}

	// Replayed PCRs match the explicit event sequence under SHA-256.
	seq := []rawEvent{specLocality, a1, a2, b1}
	want := replayEventSequence(t, seq, HashSHA256)
	got := replayBankOf(t, combined, HashSHA256)
	if len(got) != len(want) {
		t.Fatalf("combined log measures %d PCRs, want %d", len(got), len(want))
	}
	for idx, digest := range want {
		if !bytes.Equal(got[idx], digest) {
			t.Errorf("PCR %d = %x, want %x", idx, got[idx], digest)
		}
	}

	// The combined event sequence repeats a measurement of PCR 4, so Verify
	// with the sequence's final PCR values must succeed and count both PCR 4
	// events.
	var pcrs []PCR
	for idx, digest := range want {
		pcrs = append(pcrs, PCR{Index: idx, Digest: digest, DigestAlg: crypto.SHA256})
	}
	verified, err := combined.Verify(pcrs)
	if err != nil {
		t.Fatalf("Verify() of combined log failed: %v", err)
	}
	pcr4 := 0
	for _, e := range verified {
		if e.Index == 4 {
			pcr4++
		}
	}
	if pcr4 != 2 {
		t.Errorf("verified %d PCR 4 events, want 2", pcr4)
	}
}

// TestAppendEventLogsRejectsIncompatible checks that incompatible inputs fail
// with a nil result, that inputs are untouched, and that a caller cannot read a
// partial log or a provenance range out of the failure.
func TestAppendEventLogsRejectsIncompatible(t *testing.T) {
	sha1Event := measuringEvent(t, 1, 0x00000005, []byte("action"), crypto.SHA1)
	sha256Event := measuringEvent(t, 1, 0x00000005, []byte("action"), crypto.SHA256)
	bothEvent := measuringEvent(t, 1, 0x00000005, []byte("action"), crypto.SHA1, crypto.SHA256)

	tests := []struct {
		name   string
		inputs []EventLogInput
	}{
		{
			name:   "no inputs",
			inputs: nil,
		},
		{
			name: "disjoint algorithms",
			inputs: []EventLogInput{
				{Name: "sha1", Log: buildEventLogBytes(t, []HashAlg{HashSHA1}, []rawEvent{sha1Event})},
				{Name: "sha256", Log: buildEventLogBytes(t, []HashAlg{HashSHA256}, []rawEvent{sha256Event})},
			},
		},
		{
			name: "tpm 1.2 input",
			inputs: []EventLogInput{
				{Name: "sha256", Log: buildEventLogBytes(t, []HashAlg{HashSHA256}, []rawEvent{sha256Event})},
				{Name: "legacy", Log: buildTPM12EventLogBytes(t, []rawEvent{sha1Event})},
			},
		},
		{
			name: "unparseable supplemental",
			inputs: []EventLogInput{
				{Name: "good", Log: buildEventLogBytes(t, []HashAlg{HashSHA256}, []rawEvent{bothEvent})},
				{Name: "junk", Log: []byte{0xde, 0xad, 0xbe, 0xef}},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			copies := make([][]byte, len(tc.inputs))
			for i, in := range tc.inputs {
				copies[i] = append([]byte(nil), in.Log...)
			}
			res, err := AppendEventLogs(tc.inputs...)
			if err == nil {
				t.Fatalf("AppendEventLogs() succeeded, want error")
			}
			if res != nil {
				t.Fatalf("AppendEventLogs() returned a non-nil result with an error: %+v", res)
			}
			for i, in := range tc.inputs {
				if !bytes.Equal(in.Log, copies[i]) {
					t.Errorf("input %d was modified despite failure", i)
				}
			}
		})
	}
}

// TestAppendEventLogsDeclaredVersusMeasured pins the protocol distinction the
// combined algorithm conclusion rests on: an algorithm the Spec ID event
// declares is not the same as an algorithm every event actually measures under.
// A declared algorithm with an event lacking its digest is dropped, not
// trusted, and the log still combines under the algorithms that hold.
func TestAppendEventLogsDeclaredVersusMeasured(t *testing.T) {
	// Declares SHA-256 and SHA-384 but only measures the first event under
	// SHA-384. The second event's SHA-384 digest is absent.
	first := measuringEvent(t, 2, 0x80000003, []byte("measured"), crypto.SHA256, crypto.SHA384)
	second := measuringEvent(t, 2, 0x80000003, []byte("sha256 only"), crypto.SHA256)
	log := buildEventLogBytes(t, []HashAlg{HashSHA256, HashSHA384}, []rawEvent{first, second})

	// A companion log that measures under both, so both are shared by
	// declaration; SHA-384 must still be dropped because log's events do not
	// all carry it.
	companion := measuringEvent(t, 3, 0x80000003, []byte("all"), crypto.SHA256, crypto.SHA384)
	other := buildEventLogBytes(t, []HashAlg{HashSHA256, HashSHA384}, []rawEvent{companion})

	res, err := AppendEventLogs(
		EventLogInput{Name: "partial", Log: log},
		EventLogInput{Name: "full", Log: other},
	)
	if err != nil {
		t.Fatalf("AppendEventLogs() failed: %v", err)
	}
	if got, want := res.Algs, []HashAlg{HashSHA256}; !equalHashAlgs(got, want) {
		t.Errorf("combined Algs = %v, want %v (SHA-384 is declared but not measured)", got, want)
	}
	if got, want := res.Segments[0].DeclaredAlgs, []HashAlg{HashSHA256, HashSHA384}; !equalHashAlgs(got, want) {
		t.Errorf("declared algs = %v, want %v", got, want)
	}
	if got, want := res.Segments[0].DroppedAlgs, []HashAlg{HashSHA384}; !equalHashAlgs(got, want) {
		t.Errorf("dropped algs = %v, want %v", got, want)
	}

	// The combined log is still complete and replayable under the retained
	// algorithm; the SHA-384-less second event is not silently dropped.
	combined, err := ParseEventLog(res.Log)
	if err != nil {
		t.Fatalf("parsing combined log: %v", err)
	}
	if got, want := len(combined.rawEvents), 3; got != want {
		t.Fatalf("combined log has %d events, want %d", got, want)
	}
	want := replayEventSequence(t, []rawEvent{first, second, companion}, HashSHA256)
	got := replayBankOf(t, combined, HashSHA256)
	for idx, digest := range want {
		if !bytes.Equal(got[idx], digest) {
			t.Errorf("PCR %d = %x, want %x", idx, got[idx], digest)
		}
	}
}

// TestAppendEventLogsRejectsBadDigestSizes checks that a declared algorithm
// with a mis-sized digest on an event is a hard failure, not something to paper
// over by dropping the algorithm, because the event's digest itself is
// malformed for its declared algorithm.
func TestAppendEventLogsRejectsBadDigestSizes(t *testing.T) {
	good := measuringEvent(t, 1, 0x00000005, []byte("action"), crypto.SHA256)
	// Hand-build an event whose SHA-256 digest is truncated to 20 bytes, which
	// the declared size rejects.
	bad := rawEvent{
		index:   1,
		typ:     0x00000005,
		data:    []byte("action"),
		digests: []digest{{hash: crypto.SHA256, data: bytes.Repeat([]byte{0xaa}, 20)}},
	}
	goodLog := buildEventLogBytes(t, []HashAlg{HashSHA256}, []rawEvent{good})

	for _, tc := range []struct {
		name string
		log  []byte
	}{
		// A log whose Spec ID event declares a digest size that disagrees with
		// the algorithm is rejected before any event is combined.
		{"spec declares wrong size", mustCorruptSpecAlgSize(t, goodLog)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := AppendEventLogs(
				EventLogInput{Name: "good", Log: goodLog},
				EventLogInput{Name: "bad", Log: tc.log},
			)
			if err == nil {
				t.Fatalf("AppendEventLogs() succeeded, want error")
			}
			if res != nil {
				t.Fatalf("got non-nil result on failure: %+v", res)
			}
		})
	}

	// A valid spec whose event digest is too short must also fail: build the
	// spec by hand so the declared size is right but the event digest is short.
	shortLog := buildEventLogBytesWithRawDigests(t, []HashAlg{HashSHA256}, []rawEvent{bad})
	res, err := AppendEventLogs(
		EventLogInput{Name: "good", Log: goodLog},
		EventLogInput{Name: "short", Log: shortLog},
	)
	if err == nil {
		t.Fatalf("AppendEventLogs() with a short event digest succeeded, want error")
	}
	if res != nil {
		t.Fatalf("got non-nil result on failure: %+v", res)
	}
}

// mustCorruptSpecAlgSize rewrites the declared digest size of the log's first
// algorithm to an inconsistent value, producing bytes ParseEventLog rejects.
func mustCorruptSpecAlgSize(t *testing.T, log []byte) []byte {
	t.Helper()
	out := append([]byte(nil), log...)
	// Layout: 8-byte TPM1.2 header, 20-byte digest, 4-byte event size, then
	// the Spec ID event body. The first algorithm's ID and Size sit at
	// body offset 28.
	const bodyOff = 8 + 20 + 4
	const sizeOff = bodyOff + 28 + 2
	if sizeOff+2 > len(out) {
		t.Fatalf("log too short to corrupt")
	}
	out[sizeOff] ^= 0x01
	return out
}

// buildEventLogBytesWithRawDigests is buildEventLogBytes but writes each
// digest's raw length rather than its declared algorithm size, so tests can
// construct logs whose event digests disagree with the Spec ID declaration.
func buildEventLogBytesWithRawDigests(t *testing.T, algs []HashAlg, events []rawEvent) []byte {
	t.Helper()
	var spec specIDEventHeader
	spec.Signature = wantSignature
	spec.VersionMajor = wantMajor
	spec.VersionMinor = wantMinor
	spec.NumAlgs = uint32(len(algs))

	var buf bytes.Buffer
	writeLE(t, &buf, spec)
	for _, alg := range algs {
		h, err := alg.cryptoHash()
		if err != nil {
			t.Fatalf("hashing %v: %v", alg, err)
		}
		writeLE(t, &buf, specAlgSize{ID: uint16(alg), Size: uint16(h.Size())})
	}
	buf.WriteByte(0)
	data := buf.Bytes()

	var out bytes.Buffer
	writeLE(t, &out, rawEventHeader{PCRIndex: 0, Type: eventTypeNoAction, EventSize: uint32(len(data))})
	out.Write(data)

	for _, e := range events {
		writeLE(t, &out, rawEvent2Header{PCRIndex: uint32(e.index), Type: uint32(e.typ)})
		writeLE(t, &out, uint32(len(e.digests)))
		for _, d := range e.digests {
			alg, err := FromCryptoHash(d.hash)
			if err != nil {
				t.Fatalf("mapping %v: %v", d.hash, err)
			}
			writeLE(t, &out, uint16(alg))
			out.Write(d.data) // raw length, may disagree with the declared size
		}
		writeLE(t, &out, uint32(len(e.data)))
		out.Write(e.data)
	}
	return out.Bytes()
}
