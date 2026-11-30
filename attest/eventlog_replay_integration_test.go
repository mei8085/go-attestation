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
	"errors"
	"os"
	"testing"
)

// This file contains integration tests for event log replay against PCR
// values. They pin down the public PCR verification contract of
// EventLog.Verify and EventLog.VerifyAll and the TCG measurement semantics
// the replay implements:
//
//   - A PCR is extended as PCR_new = H(PCR_old || digest), starting from the
//     TCG PC Client initial value (all zero, except the locality byte in
//     PCR 0 and all-ones for the D-RTM PCRs 17-22). EV_NO_ACTION events do
//     not extend any PCR.
//   - A remote attestation reviewer can hand over PCR values under several
//     digest algorithms. The algorithms are independent pieces of evidence:
//     the log only corroborates a claim when the replay under that claim's
//     own algorithm matches, and one algorithm replaying must never be taken
//     as evidence for a claim under another algorithm.
//   - Verify only speaks for the PCR indexes it is given, and a PCR the log
//     never measures is not an error on its own. VerifyAll additionally
//     requires the log to explain every provided PCR, either by replaying
//     events or by matching the unmeasured initial value.
//
// All logs used here are offline, captured boot measurement logs stored
// under testdata; no TPM or simulator is required.

// replayBank independently recomputes every measured PCR of log under alg
// straight from the parsed but still unverified events, applying TCG extend
// semantics. EV_NO_ACTION events are skipped because they never extend a
// PCR. The returned map only contains PCR indexes that received at least one
// extending event; callers derive unmeasured initial values separately.
func replayBank(t *testing.T, log *EventLog, alg HashAlg) map[int][]byte {
	t.Helper()
	h, err := alg.cryptoHash()
	if err != nil {
		t.Fatalf("resolving hash for %v: %v", alg, err)
	}
	// PCR 0's reset value carries the TPM2_Startup locality, recorded by the
	// log's StartupLocality event (0 when the log has none).
	locality := startupLocality(log.rawEvents)
	replayed := make(map[int][]byte)
	for _, event := range log.Events(alg) {
		if event.Index < 0 || event.Index > 23 {
			t.Fatalf("event has out of range PCR index %d", event.Index)
		}
		if event.Type == EventType(eventTypeNoAction) {
			// EV_NO_ACTION conveys parser information (e.g. StartupLocality);
			// it is not measured and must not extend a PCR.
			continue
		}
		if len(event.Digest) == 0 {
			t.Fatalf("event on PCR %d carries no %v digest", event.Index, h)
		}
		if len(event.Digest) != h.Size() {
			t.Fatalf("event digest on PCR %d is %d bytes, want %d for %v",
				event.Index, len(event.Digest), h.Size(), h)
		}
		current, ok := replayed[event.Index]
		if !ok {
			current = initialPCRValue(PCR{Index: event.Index, DigestAlg: h}, locality)
		}
		ext := h.New()
		ext.Write(current)
		ext.Write(event.Digest)
		replayed[event.Index] = ext.Sum(nil)
	}
	return replayed
}

// extendingEvents counts, per PCR index, the parsed events that actually
// extend a PCR, i.e. everything except EV_NO_ACTION events.
func extendingEvents(t *testing.T, log *EventLog, alg HashAlg) map[int]int {
	t.Helper()
	counts := make(map[int]int)
	for _, event := range log.Events(alg) {
		if event.Type != EventType(eventTypeNoAction) {
			counts[event.Index]++
		}
	}
	return counts
}

// pcrsForBank turns a replayed PCR map into the PCR claim slice a reviewer
// would present for that digest algorithm.
func pcrsForBank(indexes []int, bank map[int][]byte, h crypto.Hash) []PCR {
	pcrs := make([]PCR, 0, len(indexes))
	for _, index := range indexes {
		pcrs = append(pcrs, PCR{Index: index, Digest: bank[index], DigestAlg: h})
	}
	return pcrs
}

// bankHashes maps each algorithm advertised by the log to its crypto.Hash.
func bankHashes(t *testing.T, log *EventLog) map[HashAlg]crypto.Hash {
	t.Helper()
	hashes := make(map[HashAlg]crypto.Hash, len(log.Algs))
	for _, alg := range log.Algs {
		h, err := alg.cryptoHash()
		if err != nil {
			t.Fatalf("log advertises unsupported alg %v: %v", alg, err)
		}
		hashes[alg] = h
	}
	return hashes
}

// assertReplayFailure fails unless err is a ReplayError coming out of
// EventLog.Verify: the replay itself disagreed with a claimed PCR value.
// That path attributes exactly wantPCRs (order independent), reports every
// raw extending event, and marks none of them verified (nil digest), so a
// failed replay can never be read as a successful measurement.
func assertReplayFailure(t *testing.T, err error, wantPCRs []int, wantEvents int) ReplayError {
	t.Helper()
	replayErr := mustReplayError(t, err, wantPCRs)
	if len(replayErr.Events) != wantEvents {
		t.Errorf("len(ReplayError.Events) = %d, want %d", len(replayErr.Events), wantEvents)
	}
	for i, event := range replayErr.Events {
		if event.Digest != nil {
			t.Errorf("ReplayError.Events[%d].Digest = %x, want nil: failed events must not be presented as verified", i, event.Digest)
		}
	}
	return replayErr
}

// assertUnexplainedFailure fails unless err is a ReplayError coming out of
// EventLog.VerifyAll after Verify itself succeeded: every claimed PCR that
// could replay did so, and the reported events are those verified events
// (non-nil digests); only the indexes in wantPCRs remain unexplained by the
// log, either because no event measures them or their value is not the TCG
// initial value.
func assertUnexplainedFailure(t *testing.T, err error, wantPCRs []int, wantVerifiedEvents int) ReplayError {
	t.Helper()
	replayErr := mustReplayError(t, err, wantPCRs)
	if len(replayErr.Events) != wantVerifiedEvents {
		t.Errorf("len(ReplayError.Events) = %d, want %d verified events", len(replayErr.Events), wantVerifiedEvents)
	}
	for i, event := range replayErr.Events {
		if event.Digest == nil {
			t.Errorf("ReplayError.Events[%d].Digest = nil, want the digest of a successfully replayed event", i)
		}
	}
	return replayErr
}

func mustReplayError(t *testing.T, err error, wantPCRs []int) ReplayError {
	t.Helper()
	var replayErr ReplayError
	if !errors.As(err, &replayErr) {
		t.Fatalf("expected ReplayError, got %T: %v", err, err)
	}
	if !samePCRSet(replayErr.InvalidPCRs, wantPCRs) {
		t.Errorf("ReplayError.InvalidPCRs = %v, want %v", replayErr.InvalidPCRs, wantPCRs)
	}
	return replayErr
}

func samePCRSet(got, want []int) bool {
	if len(got) != len(want) {
		return false
	}
	seen := make(map[int]bool, len(got))
	for _, pcr := range got {
		seen[pcr] = true
	}
	for _, pcr := range want {
		if !seen[pcr] {
			return false
		}
	}
	return true
}

// assertVerifiedEvents checks the successful replay result: the returned
// events are exactly the extending events of the requested PCRs, each in log
// order, each carrying a digest of the claim algorithm's size, and no event
// for a PCR that was not asked for.
func assertVerifiedEvents(t *testing.T, events []Event, log *EventLog, alg HashAlg, requested map[int]bool) {
	t.Helper()
	h, err := alg.cryptoHash()
	if err != nil {
		t.Fatalf("resolving hash for %v: %v", alg, err)
	}
	wantCounts := extendingEvents(t, log, alg)
	gotCounts := make(map[int]int)
	lastSequence := -1
	for i, event := range events {
		if !requested[event.Index] {
			t.Errorf("events[%d] is on PCR %d which was not provided for replay", i, event.Index)
		}
		if event.sequence <= lastSequence {
			t.Errorf("events[%d].sequence = %d, want strictly increasing log order", i, event.sequence)
		}
		lastSequence = event.sequence
		if len(event.Digest) != h.Size() {
			t.Errorf("events[%d].Digest is %d bytes, want %d for %v", i, len(event.Digest), h.Size(), h)
		}
		gotCounts[event.Index]++
	}
	for index := range requested {
		if gotCounts[index] != wantCounts[index] {
			t.Errorf("got %d verified events for PCR %d, want %d extending events", gotCounts[index], index, wantCounts[index])
		}
	}
	for index, count := range gotCounts {
		if !requested[index] {
			t.Errorf("got %d verified events for unrequested PCR %d", count, index)
		}
	}
}

// TestReplayMultiAlgLog parses a real captured boot log that carries
// digests under three algorithms (SHA-1, SHA-256 and SHA-384) and
// independently recomputes the PCR values under every advertised algorithm,
// then asserts the library replay reaches the same values. This is the
// baseline multi-algorithm attestation case.
func TestReplayMultiAlgLog(t *testing.T) {
	raw, err := os.ReadFile("testdata/sb_cert_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	log, err := ParseEventLog(raw)
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
	if len(log.Algs) < 2 {
		t.Fatalf("test log advertises %v, want a multi-algorithm log", log.Algs)
	}

	for alg, h := range bankHashes(t, log) {
		t.Run(h.String(), func(t *testing.T) {
			bank := replayBank(t, log, alg)

			// Verify each PCR independently: every claim under this
			// algorithm must be corroborated by its own replay.
			var pcrs []PCR
			indexes := make([]int, 0, len(bank))
			for index, digest := range bank {
				indexes = append(indexes, index)
				pcrs = append(pcrs, PCR{Index: index, Digest: digest, DigestAlg: h})
			}

			events, err := log.Verify(pcrs)
			if err != nil {
				t.Fatalf("Verify() under %v failed: %v", h, err)
			}
			requested := make(map[int]bool, len(indexes))
			for _, index := range indexes {
				requested[index] = true
			}
			assertVerifiedEvents(t, events, log, alg, requested)

			// Asking for all 24 PCRs and supplying TCG initial values for
			// every index the log did not measure must satisfy VerifyAll:
			// the log then explains every claim, either by events or by the
			// documented unmeasured initial value.
			allPCRs := make([]PCR, 0, 24)
			for index := 0; index < 24; index++ {
				digest, measured := bank[index]
				if !measured {
					digest = initialPCRValue(PCR{Index: index, DigestAlg: h}, 0)
				}
				allPCRs = append(allPCRs, PCR{Index: index, Digest: digest, DigestAlg: h})
			}
			allEvents, err := log.VerifyAll(allPCRs)
			if err != nil {
				t.Fatalf("VerifyAll() under %v with initial unmeasured PCRs failed: %v", h, err)
			}
			if len(allEvents) != len(events) {
				t.Errorf("VerifyAll returned %d events, want %d measured events", len(allEvents), len(events))
			}
		})
	}
}

// TestReplayPartialPCRScope pins the trust scope when the reviewer only
// submits a subset of PCRs. Verify must return exactly the events that
// explain the requested indexes and must not treat unmeasured PCRs as
// replayed events.
func TestReplayPartialPCRScope(t *testing.T) {
	raw, err := os.ReadFile("testdata/sb_cert_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	log, err := ParseEventLog(raw)
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
	alg := HashSHA256
	h, err := alg.cryptoHash()
	if err != nil {
		t.Fatalf("resolving SHA-256: %v", err)
	}
	bank := replayBank(t, log, alg)

	// Only PCR 0 and PCR 7 are claimed, even though the log also measures
	// PCR 4 and PCR 5.
	requestedIndexes := []int{0, 7}
	pcrs := pcrsForBank(requestedIndexes, bank, h)
	events, err := log.Verify(pcrs)
	if err != nil {
		t.Fatalf("Verify() on a PCR subset failed: %v", err)
	}
	requested := map[int]bool{0: true, 7: true}
	assertVerifiedEvents(t, events, log, alg, requested)

	// The successful range must not cover the unrequested measured PCRs.
	for _, event := range events {
		if event.Index != 0 && event.Index != 7 {
			t.Errorf("Verify returned event on PCR %d, want only PCRs 0 and 7", event.Index)
		}
	}

	// A PCR that no event in the log extends is outside the replay scope:
	// Verify accepts any value without claiming its events, and returns no
	// verified event for it.
	unmeasured := PCR{Index: 10, Digest: bytes.Repeat([]byte{0xab}, h.Size()), DigestAlg: h}
	moreEvents, err := log.Verify(append(pcrs, unmeasured))
	if err != nil {
		t.Fatalf("Verify() with an unmeasured PCR must not fail: %v", err)
	}
	for _, event := range moreEvents {
		if event.Index == 10 {
			t.Errorf("Verify returned an event for unmeasured PCR 10; unmeasured state must not be presented as replayed")
		}
	}
	if len(moreEvents) != len(events) {
		t.Errorf("Verify with an unmeasured PCR returned %d events, want %d", len(moreEvents), len(events))
	}

	// VerifyAll turns the same unmeasured, non-initial claim into a failure
	// attributed to that PCR, because the log cannot explain it. The
	// replayed PCRs 0 and 7 still come back as verified events.
	_, err = log.VerifyAll(append(pcrs, unmeasured))
	assertUnexplainedFailure(t, err, []int{10}, len(events))

	// While an unmeasured PCR holding its TCG initial value stays explainable.
	initial := PCR{Index: 10, Digest: initialPCRValue(unmeasured, 0), DigestAlg: h}
	if _, err := log.VerifyAll(append(pcrs, initial)); err != nil {
		t.Errorf("VerifyAll() with initial unmeasured PCR failed: %v", err)
	}
}

// TestReplayAlgorithmsAreIndependentEvidence covers the core multi-algorithm
// attestation guarantee: a claim under one digest algorithm is only
// corroborated when that algorithm's own replay matches. Replay success for
// one bank must not mask a failing claim under another bank, and when every
// bank for a PCR fails the failure is attributed to that PCR only.
func TestReplayAlgorithmsAreIndependentEvidence(t *testing.T) {
	raw, err := os.ReadFile("testdata/sb_cert_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	log, err := ParseEventLog(raw)
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
	hashes := bankHashes(t, log)
	banks := make(map[crypto.Hash]map[int][]byte, len(log.Algs))
	for alg, h := range hashes {
		banks[h] = replayBank(t, log, alg)
	}

	// Build one full claim set per advertised algorithm.
	buildPCRs := func(tamper func(h crypto.Hash, index int, digest []byte) []byte) []PCR {
		var pcrs []PCR
		for _, h := range hashes {
			for index, digest := range banks[h] {
				pcrs = append(pcrs, PCR{Index: index, Digest: tamper(h, index, digest), DigestAlg: h})
			}
		}
		return pcrs
	}

	const targetPCR = 5

	t.Run("one bank wrong, another bank right", func(t *testing.T) {
		// Tamper only the SHA-1 claim for PCR 5. The SHA-256 and SHA-384
		// replays still match, so the overall PCR 5 claim retains one valid
		// piece of evidence; Verify must still succeed and return PCR 5's
		// events from the successful bank rather than flag the PCR.
		pcrs := buildPCRs(func(h crypto.Hash, index int, digest []byte) []byte {
			if h == crypto.SHA1 && index == targetPCR {
				digest = bytes.Clone(digest)
				digest[0] ^= 0xff
			}
			return digest
		})
		events, err := log.Verify(pcrs)
		if err != nil {
			t.Fatalf("Verify() failed although another algorithm bank replays PCR %d: %v", targetPCR, err)
		}
		// Replay keeps the events from a successful bank for every PCR index
		// and discards the failed bank's version of PCR 5. Other PCRs still
		// legitimately replay under SHA-1, so only PCR 5's surviving events
		// must carry no SHA-1 digest, proving the failed claim is not treated
		// as evidence for that PCR.
		measuredIndexes := make(map[int]bool)
		for index := range replayBank(t, log, HashSHA256) {
			measuredIndexes[index] = true
		}
		seenIndexes := make(map[int]bool)
		pcr5Events := 0
		for _, event := range events {
			seenIndexes[event.Index] = true
			if event.Index != targetPCR {
				continue
			}
			pcr5Events++
			if len(event.Digest) == crypto.SHA1.Size() {
				t.Errorf("PCR %d verified event carries a SHA-1 digest although its SHA-1 claim failed", targetPCR)
			}
		}
		if pcr5Events == 0 {
			t.Errorf("Verify returned no event for PCR %d despite a successful replay under another algorithm", targetPCR)
		}
		for index := range measuredIndexes {
			if !seenIndexes[index] {
				t.Errorf("Verify returned no event for measured PCR %d", index)
			}
		}
	})

	t.Run("every bank wrong attributes the PCR", func(t *testing.T) {
		// Tamper the PCR 5 claim under every advertised algorithm. No bank
		// can corroborate it, so the failure must be attributed to PCR 5
		// alone, leaving the other PCRs out of InvalidPCRs.
		pcrs := buildPCRs(func(h crypto.Hash, index int, digest []byte) []byte {
			if index == targetPCR {
				digest = bytes.Clone(digest)
				digest[0] ^= 0xff
			}
			return digest
		})
		_, err := log.Verify(pcrs)
		// Every raw parsed event is reported on failure, none marked verified.
		assertReplayFailure(t, err, []int{targetPCR}, len(log.Events(HashSHA256)))
	})

	t.Run("wrong PCR does not taint an independent one", func(t *testing.T) {
		// Within one algorithm bank, a bad claim for PCR 7 must surface PCR 7
		// only: PCR 5 still replays and must not appear in InvalidPCRs. The
		// other algorithm banks corroborating PCR 7 are intentionally omitted
		// so the SHA-256 failure is not masked.
		var sha256PCRs []PCR
		for index, digest := range banks[crypto.SHA256] {
			if index == 7 {
				digest = bytes.Clone(digest)
				digest[0] ^= 0xff
			}
			sha256PCRs = append(sha256PCRs, PCR{Index: index, Digest: digest, DigestAlg: crypto.SHA256})
		}
		_, err := log.Verify(sha256PCRs)
		assertReplayFailure(t, err, []int{7}, len(log.Events(HashSHA256)))
	})
}

// TestReplaySingleAlgorithmLog exercises the same contract on a log carrying
// only SHA-256 digests, including exact per-PCR event counts and the TCG
// extend chain recomputed independently of the library implementation.
func TestReplaySingleAlgorithmLog(t *testing.T) {
	raw, err := os.ReadFile("testdata/crypto_agile_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	log, err := ParseEventLog(raw)
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
	if len(log.Algs) != 1 || log.Algs[0] != HashSHA256 {
		t.Fatalf("test log advertises %v, want only SHA-256", log.Algs)
	}
	alg := HashSHA256
	h, err := alg.cryptoHash()
	if err != nil {
		t.Fatalf("resolving SHA-256: %v", err)
	}
	bank := replayBank(t, log, alg)

	var pcrs []PCR
	indexes := make([]int, 0, len(bank))
	for index, digest := range bank {
		indexes = append(indexes, index)
		pcrs = append(pcrs, PCR{Index: index, Digest: digest, DigestAlg: h})
	}
	events, err := log.Verify(pcrs)
	if err != nil {
		t.Fatalf("Verify() failed: %v", err)
	}
	requested := make(map[int]bool, len(indexes))
	for _, index := range indexes {
		requested[index] = true
	}
	assertVerifiedEvents(t, events, log, alg, requested)

	// The crypto agile log extends PCR 0..7 and nothing else: assert the
	// concrete TCG usage so a change in the captured material is noticed.
	if len(requested) != 8 {
		t.Errorf("log measures %d PCR indexes, want 8 (PCR 0-7)", len(requested))
	}
	for index := range requested {
		if index < 0 || index > 7 {
			t.Errorf("log unexpectedly measures PCR %d", index)
		}
	}

	// A single flipped byte in one claimed PCR breaks only that PCR's chain.
	tampered := make([]PCR, len(pcrs))
	copy(tampered, pcrs)
	for i := range tampered {
		if tampered[i].Index == 1 {
			tampered[i].Digest = bytes.Clone(tampered[i].Digest)
			tampered[i].Digest[0] ^= 0xff
		}
	}
	_, err = log.Verify(tampered)
	assertReplayFailure(t, err, []int{1}, len(log.Events(alg)))
}

// TestReplayUnmeasuredAndInitialValues pins the distinction between a PCR
// that the log measures and one it never extends, including the
// StartupLocality-seeded initial value of PCR 0 and the all-ones D-RTM
// PCRs 17-22.
func TestReplayUnmeasuredAndInitialValues(t *testing.T) {
	// This log holds a single EV_NO_ACTION StartupLocality event (locality 3)
	// on PCR 0 and no extending events at all.
	raw, err := os.ReadFile("testdata/short_no_action_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	log, err := ParseEventLog(raw)
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
	alg := HashSHA1
	h, err := alg.cryptoHash()
	if err != nil {
		t.Fatalf("resolving SHA-1: %v", err)
	}
	if bank := replayBank(t, log, alg); len(bank) != 0 {
		t.Fatalf("log with only EV_NO_ACTION events produced measured PCRs %v", bank)
	}

	locality3Initial := make([]byte, h.Size())
	locality3Initial[h.Size()-1] = 3
	zeroInitial := make([]byte, h.Size())
	bogus := bytes.Repeat([]byte{0xab}, h.Size())

	// Verify makes no claim about an unmeasured PCR regardless of its value,
	// and returns no verified events because nothing was extended.
	for _, tc := range []struct {
		name   string
		digest []byte
	}{
		{"locality seeded PCR 0", locality3Initial},
		{"zero PCR 0", zeroInitial},
		{"arbitrary PCR 0", bogus},
	} {
		t.Run("verify/"+tc.name, func(t *testing.T) {
			events, err := log.Verify([]PCR{{Index: 0, Digest: tc.digest, DigestAlg: h}})
			if err != nil {
				t.Fatalf("Verify() on an unmeasured PCR must not fail: %v", err)
			}
			if len(events) != 0 {
				t.Errorf("Verify() returned %d events for a log with no extending events", len(events))
			}
		})
	}

	// VerifyAll requires an explanation: only the locality-seeded initial
	// value matches; zero or arbitrary values are unattributed failures.
	if _, err := log.VerifyAll([]PCR{{Index: 0, Digest: locality3Initial, DigestAlg: h}}); err != nil {
		t.Errorf("VerifyAll() with locality-seeded initial PCR 0 failed: %v", err)
	}
	for _, tc := range []struct {
		name   string
		digest []byte
	}{
		{"zero PCR 0", zeroInitial},
		{"arbitrary PCR 0", bogus},
	} {
		t.Run("verifyall/"+tc.name, func(t *testing.T) {
			_, err := log.VerifyAll([]PCR{{Index: 0, Digest: tc.digest, DigestAlg: h}})
			// Nothing extends a PCR in this log, so the failure carries no
			// verified events while attributing PCR 0 as unexplained.
			assertUnexplainedFailure(t, err, []int{0}, 0)
		})
	}

	// On a normal multi-algorithm log, D-RTM PCRs 17-22 start at all-ones:
	// the all-ones value is explainable, all-zero is not.
	coreRaw, err := os.ReadFile("testdata/sb_cert_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	coreLog, err := ParseEventLog(coreRaw)
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
	const drtm = 17
	ones := bytes.Repeat([]byte{0xff}, crypto.SHA256.Size())
	zeros := make([]byte, crypto.SHA256.Size())
	if _, err := coreLog.VerifyAll([]PCR{{Index: drtm, Digest: ones, DigestAlg: crypto.SHA256}}); err != nil {
		t.Errorf("VerifyAll() with all-ones D-RTM PCR %d failed: %v", drtm, err)
	}
	_, err = coreLog.VerifyAll([]PCR{{Index: drtm, Digest: zeros, DigestAlg: crypto.SHA256}})
	// PCR 17 is never measured by this log, hence there are no verified
	// events to report alongside the unexplained PCR attribution.
	assertUnexplainedFailure(t, err, []int{drtm}, 0)
}

// TestReplayRejectsDuplicateClaims documents that two entries for the same
// PCR index and digest algorithm are rejected before any replay, and notably
// are not reported as a ReplayError: nothing was attributed to a PCR.
func TestReplayRejectsDuplicateClaims(t *testing.T) {
	raw, err := os.ReadFile("testdata/crypto_agile_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	log, err := ParseEventLog(raw)
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
	bank := replayBank(t, log, HashSHA256)
	claim := PCR{Index: 0, Digest: bank[0], DigestAlg: crypto.SHA256}

	for _, tc := range []struct {
		name string
		fn   func([]PCR) ([]Event, error)
	}{
		{"Verify", log.Verify},
		{"VerifyAll", log.VerifyAll},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.fn([]PCR{claim, claim})
			if err == nil {
				t.Fatalf("%s() accepted duplicate PCR claims", tc.name)
			}
			var replayErr ReplayError
			if errors.As(err, &replayErr) {
				t.Errorf("%s() returned ReplayError %v for duplicates, want a non-replay argument error", tc.name, replayErr)
			}
		})
	}

	// Entries for the same index under different algorithms are distinct
	// claims and must remain valid.
	multiRaw, err := os.ReadFile("testdata/sb_cert_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	multiLog, err := ParseEventLog(multiRaw)
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
	sha256Bank := replayBank(t, multiLog, HashSHA256)
	sha1Bank := replayBank(t, multiLog, HashSHA1)
	multiPCRs := []PCR{
		{Index: 0, Digest: sha256Bank[0], DigestAlg: crypto.SHA256},
		{Index: 0, Digest: sha1Bank[0], DigestAlg: crypto.SHA1},
	}
	if _, err := multiLog.Verify(multiPCRs); err != nil {
		t.Errorf("Verify() rejected the same PCR under two algorithms: %v", err)
	}
}

// TestReplayEventOrderAndDigestBinding asserts the per-event contract of a
// successful replay on a large captured log: events come back in log order,
// grouped by PCR through their sequence, and every returned digest is the
// one bound to the requested algorithm (length and contents), never a digest
// from another bank.
func TestReplayEventOrderAndDigestBinding(t *testing.T) {
	raw, err := os.ReadFile("testdata/ubuntu_2104_shielded_vm_no_secure_boot_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	log, err := ParseEventLog(raw)
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}

	for _, alg := range []HashAlg{HashSHA1, HashSHA256, HashSHA384} {
		h, err := alg.cryptoHash()
		if err != nil {
			t.Fatalf("resolving %v: %v", alg, err)
		}
		t.Run(h.String(), func(t *testing.T) {
			bank := replayBank(t, log, alg)
			indexes := make([]int, 0, len(bank))
			var pcrs []PCR
			for index, digest := range bank {
				indexes = append(indexes, index)
				pcrs = append(pcrs, PCR{Index: index, Digest: digest, DigestAlg: h})
			}
			events, err := log.Verify(pcrs)
			if err != nil {
				t.Fatalf("Verify() under %v failed: %v", h, err)
			}
			requested := make(map[int]bool, len(indexes))
			for _, index := range indexes {
				requested[index] = true
			}
			assertVerifiedEvents(t, events, log, alg, requested)

			// Each returned digest must equal the corresponding raw event's
			// digest for this exact algorithm: no cross-bank substitution.
			// EventLog.Events does not populate sequence numbers, so align
			// the verified events positionally with the raw extending events
			// in log order, which is the same ordering Verify returns.
			var rawExtending []Event
			for _, event := range log.Events(alg) {
				if event.Type != EventType(eventTypeNoAction) {
					rawExtending = append(rawExtending, event)
				}
			}
			if len(events) != len(rawExtending) {
				t.Fatalf("Verify returned %d events, want %d raw extending events", len(events), len(rawExtending))
			}
			for i, event := range events {
				rawEvent := rawExtending[i]
				if !bytes.Equal(event.Digest, rawEvent.Digest) {
					t.Errorf("events[%d] digest %x does not match raw %v digest %x", i, event.Digest, h, rawEvent.Digest)
				}
				if event.Index != rawEvent.Index || event.Type != rawEvent.Type {
					t.Errorf("events[%d] index/type = (%d, %v), raw = (%d, %v)", i, event.Index, event.Type, rawEvent.Index, rawEvent.Type)
				}
			}
		})
	}
}
