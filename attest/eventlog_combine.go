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
	"encoding/binary"
	"errors"
	"fmt"
)

// EventLogInput is one raw TCG event log supplied to AppendEventLogs. The
// optional name is carried into the returned provenance so a reviewer can
// attribute each event to the evidence bundle it came from.
type EventLogInput struct {
	// Name identifies the input log in the returned provenance. It may be
	// empty.
	Name string
	// Log holds the raw TCG event log bytes, such as the TPM measurement log
	// captured for one boot session. AppendEventLogs never modifies it.
	Log []byte
}

// EventLogSegment describes the contiguous run of events that one input log
// contributed to a combined log, together with the digest algorithm
// compatibility conclusion for that input.
//
// Events are located by their zero-based position in the combined log's event
// sequence, which is the order reported by EventLog.Events and
// EventLog.Verify. A reviewer can therefore trace any combined event back to
// the input log that supplied it, and can quote the exact event range of each
// input in a report.
//
// Note that positions are in the log's own event sequence (excluding the Spec
// ID event). Event.sequence numbers them from 1, because the Spec ID event is
// counted there; segment.FirstEvent+1 is the Event.sequence of the segment's
// first event.
type EventLogSegment struct {
	// Source is the zero-based index of the input log in the call that
	// produced the combined log: 0 is the base log and i is the i-th
	// supplemental log.
	Source int
	// Name is the input's EventLogInput.Name, or the empty string.
	Name string
	// FirstEvent is the position of the segment's first event in the
	// combined log's event sequence.
	FirstEvent int
	// EventCount is the number of events the input contributed.
	EventCount int

	// DeclaredAlgs are the digest algorithms the input's Spec ID event
	// declares, in declaration order.
	DeclaredAlgs []HashAlg
	// RetainedAlgs are the declared algorithms that the combined log
	// carries for this input's events. They are the algorithms every input
	// both declares and actually measures each of its events under.
	RetainedAlgs []HashAlg
	// DroppedAlgs are the declared algorithms the combined log does not
	// carry for this input, either because another input does not declare
	// them or because some event does not measure under them.
	DroppedAlgs []HashAlg
}

// EndEvent returns the exclusive end of the segment's event range in the
// combined log's event sequence.
func (s EventLogSegment) EndEvent() int {
	return s.FirstEvent + s.EventCount
}

// CombinedEventLog is the result of AppendEventLogs.
//
// The combined Log is a complete TCG event log in its own right: parsing it
// yields the same events, in the same order, as concatenating the inputs'
// events. In particular, replaying the combined log against a set of PCRs
// reaches the same measurements, under the same retained digest algorithms,
// as replaying that same event sequence from a single log.
type CombinedEventLog struct {
	// Log is the combined raw TCG event log. It is nil if and only if the
	// combination failed.
	Log []byte
	// Algs is the set of digest algorithms declared by the combined log's
	// Spec ID event, in declaration order. It is the intersection of the
	// inputs' declared algorithms that every input measures under.
	Algs []HashAlg
	// Segments locates each input's events in the combined log, in input
	// order.
	Segments []EventLogSegment
}

// EventRange returns the combined-log event range [FirstEvent, EndEvent) that
// the input with the given index contributed.
func (c *CombinedEventLog) EventRange(source int) (first, end int, ok bool) {
	for _, s := range c.Segments {
		if s.Source == source {
			return s.FirstEvent, s.EndEvent(), true
		}
	}
	return 0, 0, false
}

// SegmentForEvent returns the segment that contributed the event at the given
// zero-based position in the combined log's event sequence.
func (c *CombinedEventLog) SegmentForEvent(pos int) (EventLogSegment, bool) {
	for _, s := range c.Segments {
		if pos >= s.FirstEvent && pos < s.EndEvent() {
			return s, true
		}
	}
	return EventLogSegment{}, false
}

// AppendEventLogs combines TPM 2.0 event logs into a single event log and
// reports where each input's events ended up.
//
// Inputs are combined in order: the base is first, and each supplemental log
// is appended after it. The result is a self-contained crypto-agile event log
// whose Spec ID event declares the digest algorithms that every input both
// declares and measures each of its events under. An event's digest under a
// retained algorithm is carried through byte for byte, so replaying the
// combined log produces the same PCR values as replaying the same event
// sequence. Declared algorithms that are not shared are reported per segment
// in DroppedAlgs; they are not silently claimed.
//
// The combined Spec ID event keeps the base log's platform class, UintnSize
// and vendor info, since those describe the platform rather than the digest
// set. Digests for algorithms the combined log does not declare are removed
// from every event.
//
// AppendEventLogs fails, rather than returning a partial result, when:
//   - an input does not parse as a TCG event log;
//   - an input is a TPM 1.2 (SHA-1 only) log, which has no crypto-agile Spec
//     ID event to extend;
//   - the base log's vendor info exceeds the 255 bytes its length field can
//     express, so it could not be restated faithfully;
//   - an event repeats an algorithm or carries a digest of the wrong size;
//   - a measuring event has no digest under any algorithm the inputs share,
//     leaving it unmeasurable; or
//   - the combined log does not reproduce the inputs' event sequence.
//
// On failure the returned CombinedEventLog is nil: there is no partial log and
// no provenance range that a caller could mistake for a successful
// combination. The input byte slices are never modified, so original logs stay
// intact and usable.
func AppendEventLogs(inputs ...EventLogInput) (*CombinedEventLog, error) {
	if len(inputs) == 0 {
		return nil, errors.New("no event logs to combine")
	}

	// Parse every input and compute the digest algorithm conclusion before
	// emitting anything, so a bad later input cannot leave a partial result.
	logs := make([]*EventLog, len(inputs))
	for i, in := range inputs {
		log, err := ParseEventLog(in.Log)
		if err != nil {
			return nil, fmt.Errorf("log %d (%q): %v", i, in.Name, err)
		}
		if log.specIDEvent == nil {
			return nil, fmt.Errorf("log %d (%q): a TPM 1.2 event log has no crypto-agile Spec ID event and cannot be combined", i, in.Name)
		}
		logs[i] = log
	}

	baseSpec := logs[0].specIDEvent
	// The Spec ID event stores the vendor info length in one byte. A base log
	// carrying longer vendor info cannot be re-serialized faithfully, so it is
	// rejected rather than silently truncated.
	if len(baseSpec.vendorInfo) > 255 {
		return nil, fmt.Errorf("base log vendor info is %d bytes, cannot exceed 255", len(baseSpec.vendorInfo))
	}
	if err := checkInputsWellFormed(logs); err != nil {
		return nil, err
	}
	retained := retainedAlgs(logs)
	if len(retained) == 0 {
		return nil, fmt.Errorf("input logs share no digest algorithm that every event measures under; base log declares %v", specIDAlgs(baseSpec))
	}
	combinedSpec := &specIDEvent{
		platformClass: baseSpec.platformClass,
		uintnSize:     baseSpec.uintnSize,
		algs:          retained,
		vendorInfo:    baseSpec.vendorInfo,
	}

	// Serialize the combined log. The Spec ID event is written first and is
	// not part of any segment, matching how ParseEventLog treats it.
	var out bytes.Buffer
	if err := writeSpecIDEvent(&out, combinedSpec); err != nil {
		return nil, err
	}

	res := &CombinedEventLog{Algs: specIDAlgs(combinedSpec)}
	var want []rawEvent
	next := 0
	for i, log := range logs {
		segment := EventLogSegment{
			Source:       i,
			Name:         inputs[i].Name,
			FirstEvent:   next,
			EventCount:   len(log.rawEvents),
			DeclaredAlgs: specIDAlgs(log.specIDEvent),
		}
		segment.RetainedAlgs, segment.DroppedAlgs = splitAlgs(log.specIDEvent.algs, retained)

		for _, e := range log.rawEvents {
			written, err := writeRawEvent2(&out, combinedSpec, e)
			if err != nil {
				return nil, fmt.Errorf("log %d (%q): %v", i, inputs[i].Name, err)
			}
			want = append(want, written)
		}
		next += len(log.rawEvents)
		res.Segments = append(res.Segments, segment)
	}

	// Verify the emitted bytes before returning them: the combined log must
	// parse, expose exactly the expected event sequence, and declare exactly
	// the algorithms in the result.
	combined, err := ParseEventLog(out.Bytes())
	if err != nil {
		return nil, fmt.Errorf("combined log does not parse: %v", err)
	}
	if err := checkCombinedMatches(combined, want); err != nil {
		return nil, err
	}
	if !equalHashAlgs(combined.Algs, res.Algs) {
		return nil, fmt.Errorf("combined log declares algorithms %v, want %v", combined.Algs, res.Algs)
	}

	res.Log = out.Bytes()
	return res, nil
}

// retainedAlgs returns the algorithms that every input declares and that every
// input actually measures each of its measuring events under, in the base log's
// declaration order. Declaring an algorithm is a claim; only an event that
// carries that algorithm's digest can be replayed under it, so the combined
// log carries only algorithms that hold for every input.
//
// EV_NO_ACTION events do not extend a PCR, so they are exempt from the digest
// requirement, matching the TCG protocol meaning of the event type.
func retainedAlgs(logs []*EventLog) []specAlgSize {
	declaredByAll := map[uint16]int{}
	base := logs[0].specIDEvent
	for _, log := range logs {
		for _, alg := range log.specIDEvent.algs {
			declaredByAll[alg.ID]++
		}
	}

	var retained []specAlgSize
	for _, alg := range base.algs {
		if declaredByAll[alg.ID] != len(logs) {
			continue
		}
		ok := true
		for _, log := range logs {
			// A declared algorithm that an event simply does not carry is a
			// compatibility limit; drop it from the combined conclusion.
			if !algMeasuredByAll(log, alg) {
				ok = false
				break
			}
		}
		if ok {
			retained = append(retained, alg)
		}
	}
	return retained
}

// checkInputsWellFormed rejects inputs whose declared algorithms are used
// inconsistently by their events: an event may not repeat an algorithm, and
// every digest must have the declared size for its algorithm. This applies to
// every declared algorithm, including ones that will not be shared, so a
// malformed input can never be laundered into a successful combination.
func checkInputsWellFormed(logs []*EventLog) error {
	for i, log := range logs {
		for _, alg := range log.specIDEvent.algs {
			if err := checkAlgWellFormed(log, alg); err != nil {
				return fmt.Errorf("log %d: %v", i, err)
			}
		}
	}
	return nil
}

// checkAlgWellFormed rejects events that repeat an algorithm or carry a digest
// whose length disagrees with the declared digest size. No valid event may do
// either, regardless of which algorithms end up shared.
func checkAlgWellFormed(log *EventLog, alg specAlgSize) error {
	for n, e := range log.rawEvents {
		seen := false
		for _, d := range e.digests {
			h, err := FromCryptoHash(d.hash)
			if err != nil {
				return fmt.Errorf("event %d: %v", n, err)
			}
			if uint16(h) != alg.ID {
				continue
			}
			if seen {
				return fmt.Errorf("event %d: duplicate digest for algorithm 0x%04x", n, alg.ID)
			}
			if uint32(len(d.data)) != uint32(alg.Size) {
				return fmt.Errorf("event %d: algorithm 0x%04x digest is %d bytes, want %d", n, alg.ID, len(d.data), alg.Size)
			}
			seen = true
		}
	}
	return nil
}

// algMeasuredByAll reports whether every measuring event in log carries a
// digest for alg. EV_NO_ACTION events do not extend a PCR, so they are exempt.
func algMeasuredByAll(log *EventLog, alg specAlgSize) bool {
	for _, e := range log.rawEvents {
		if e.typ == eventTypeNoAction {
			continue
		}
		found := false
		for _, d := range e.digests {
			h, err := FromCryptoHash(d.hash)
			if err != nil {
				return false
			}
			if uint16(h) == alg.ID {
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

// splitAlgs partitions declared into the algorithms present in retained and
// those absent from it, preserving order.
func splitAlgs(declared, retained []specAlgSize) (kept, dropped []HashAlg) {
	for _, d := range declared {
		present := false
		for _, r := range retained {
			if r.ID == d.ID {
				present = true
				break
			}
		}
		if present {
			kept = append(kept, HashAlg(d.ID))
		} else {
			dropped = append(dropped, HashAlg(d.ID))
		}
	}
	return kept, dropped
}

// specIDAlgs returns the algorithms a specIDEvent declares, in order.
func specIDAlgs(specID *specIDEvent) []HashAlg {
	algs := make([]HashAlg, 0, len(specID.algs))
	for _, alg := range specID.algs {
		algs = append(algs, HashAlg(alg.ID))
	}
	return algs
}

func equalHashAlgs(a, b []HashAlg) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func specIDAlgSize(specID *specIDEvent, id uint16) uint16 {
	for _, alg := range specID.algs {
		if alg.ID == id {
			return alg.Size
		}
	}
	return 0
}

// checkCombinedMatches reports whether a parsed combined log contains exactly
// the expected events, in order, with identical digests.
func checkCombinedMatches(got *EventLog, want []rawEvent) error {
	if len(got.rawEvents) != len(want) {
		return fmt.Errorf("combined log has %d events, want %d", len(got.rawEvents), len(want))
	}
	for i := range want {
		g, w := got.rawEvents[i], want[i]
		if g.index != w.index || g.typ != w.typ || !bytes.Equal(g.data, w.data) {
			return fmt.Errorf("combined event %d differs from input event: got PCR %d type %v, want PCR %d type %v", i, g.index, g.typ, w.index, w.typ)
		}
		if len(g.digests) != len(w.digests) {
			return fmt.Errorf("combined event %d has %d digests, want %d", i, len(g.digests), len(w.digests))
		}
		for j := range w.digests {
			if g.digests[j].hash != w.digests[j].hash || !bytes.Equal(g.digests[j].data, w.digests[j].data) {
				return fmt.Errorf("combined event %d digest %d differs from input", i, j)
			}
		}
	}
	return nil
}

// writeSpecIDEvent serializes a crypto-agile Spec ID event as the log's first
// (TPM 1.2-format) event, matching how parseSpecIDEvent reads it back.
func writeSpecIDEvent(out *bytes.Buffer, specID *specIDEvent) error {
	header := specIDEventHeader{
		Signature:     wantSignature,
		PlatformClass: specID.platformClass,
		VersionMinor:  wantMinor,
		VersionMajor:  wantMajor,
		Errata:        wantErrata,
		UintnSize:     specID.uintnSize,
		NumAlgs:       uint32(len(specID.algs)),
	}
	var data bytes.Buffer
	if err := binary.Write(&data, binary.LittleEndian, &header); err != nil {
		return fmt.Errorf("writing spec id header: %v", err)
	}
	for _, alg := range specID.algs {
		if err := binary.Write(&data, binary.LittleEndian, &alg); err != nil {
			return fmt.Errorf("writing spec id algorithm: %v", err)
		}
	}
	if err := data.WriteByte(uint8(len(specID.vendorInfo))); err != nil {
		return fmt.Errorf("writing spec id vendor info size: %v", err)
	}
	if _, err := data.Write(specID.vendorInfo); err != nil {
		return fmt.Errorf("writing spec id vendor info: %v", err)
	}

	prefix := rawEventHeader{
		PCRIndex:  0,
		Type:      eventTypeNoAction,
		EventSize: uint32(data.Len()),
	}
	if err := binary.Write(out, binary.LittleEndian, &prefix); err != nil {
		return fmt.Errorf("writing spec id event header: %v", err)
	}
	_, err := out.Write(data.Bytes())
	return err
}

// writeRawEvent2 serializes one crypto-agile event, keeping only the digests
// for the algorithms the combined log declares, and returns the event as it
// will be read back.
func writeRawEvent2(out *bytes.Buffer, specID *specIDEvent, e rawEvent) (rawEvent, error) {
	written := rawEvent{index: e.index, typ: e.typ, data: e.data}
	for _, d := range e.digests {
		alg, err := FromCryptoHash(d.hash)
		if err != nil {
			return rawEvent{}, fmt.Errorf("unhandled hash function %v", d.hash)
		}
		if specIDAlgSize(specID, uint16(alg)) == 0 {
			continue
		}
		written.digests = append(written.digests, digest{hash: d.hash, data: d.data})
	}

	// A measuring event must still measure under the combined log, otherwise
	// the combined log would silently drop a PCR extension.
	if e.typ != eventTypeNoAction && len(written.digests) == 0 {
		return rawEvent{}, fmt.Errorf("event on PCR %d has no digest under the combined algorithms", e.index)
	}

	if err := binary.Write(out, binary.LittleEndian, rawEvent2Header{
		PCRIndex: uint32(e.index),
		Type:     uint32(e.typ),
	}); err != nil {
		return rawEvent{}, fmt.Errorf("writing event header: %v", err)
	}
	if err := binary.Write(out, binary.LittleEndian, uint32(len(written.digests))); err != nil {
		return rawEvent{}, fmt.Errorf("writing digest count: %v", err)
	}
	for _, d := range written.digests {
		alg, err := FromCryptoHash(d.hash)
		if err != nil {
			return rawEvent{}, fmt.Errorf("unhandled hash function %v", d.hash)
		}
		if err := binary.Write(out, binary.LittleEndian, uint16(alg)); err != nil {
			return rawEvent{}, fmt.Errorf("writing digest algorithm: %v", err)
		}
		if _, err := out.Write(d.data); err != nil {
			return rawEvent{}, fmt.Errorf("writing digest: %v", err)
		}
	}
	if err := binary.Write(out, binary.LittleEndian, uint32(len(e.data))); err != nil {
		return rawEvent{}, fmt.Errorf("writing event data size: %v", err)
	}
	if _, err := out.Write(e.data); err != nil {
		return rawEvent{}, fmt.Errorf("writing event data: %v", err)
	}
	return written, nil
}
