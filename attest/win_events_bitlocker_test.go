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
	"crypto/sha256"
	"encoding/binary"
	"io"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-tpm/legacy/tpm2"
)

// The BitLocker tests below build complete TPM 2.0 crypto-agile event logs and
// run them through the same path a caller uses: ParseEventLog, Verify, and
// finally ParseWinEvents. This exercises the Windows measurement encoding and
// the PCR 12/13 attribution rules together with the public report, rather than
// hand-building Event values.

const windowsEventTagType = uint32(0x00000006) // EV_EVENT_TAG

// windowsLogEvent is a single entry to serialize into a crypto-agile log.
type windowsLogEvent struct {
	index int
	typ   uint32
	data  []byte
}

func writeLE(t *testing.T, w io.Writer, v any) {
	t.Helper()
	if err := binary.Write(w, binary.LittleEndian, v); err != nil {
		t.Fatalf("binary.Write(%T): %v", v, err)
	}
}

// windowsSpecIDEventData serializes a TCG_EfiSpecIDEventStruct advertising a
// single SHA256 digest bank.
func windowsSpecIDEventData(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	b.WriteString("Spec ID Event03\x00")
	writeLE(t, &b, uint32(0)) // platform class
	b.WriteByte(0)            // version minor
	b.WriteByte(2)            // version major
	b.WriteByte(0)            // errata
	b.WriteByte(8)            // uintn size
	writeLE(t, &b, uint32(1)) // number of algorithms
	writeLE(t, &b, uint16(tpm2.AlgSHA256))
	writeLE(t, &b, uint16(sha256.Size))
	b.WriteByte(0) // vendor info size
	return b.Bytes()
}

// buildWindowsEventLog serializes the events as a TPM 2.0 crypto-agile log,
// giving every event a digest that verifiably matches its data, and returns the
// log bytes together with the replayed PCR values for the indices it uses.
func buildWindowsEventLog(t *testing.T, events []windowsLogEvent) ([]byte, []PCR) {
	t.Helper()
	var buf bytes.Buffer

	// The first entry is always the Specification ID event, which is encoded in
	// the legacy SHA1 header format before the parser switches formats.
	spec := windowsSpecIDEventData(t)
	writeLE(t, &buf, uint32(0))
	writeLE(t, &buf, uint32(0x00000003)) // EV_NO_ACTION
	buf.Write(make([]byte, sha1DigestSize))
	writeLE(t, &buf, uint32(len(spec)))
	buf.Write(spec)

	replayed := map[int][]byte{}
	for _, e := range events {
		digest := sha256.Sum256(e.data)
		writeLE(t, &buf, uint32(e.index))
		writeLE(t, &buf, uint32(e.typ))
		writeLE(t, &buf, uint32(1)) // number of digests
		writeLE(t, &buf, uint16(tpm2.AlgSHA256))
		buf.Write(digest[:])
		writeLE(t, &buf, uint32(len(e.data)))
		buf.Write(e.data)

		prior := replayed[e.index]
		if prior == nil {
			prior = make([]byte, sha256.Size)
		}
		h := sha256.New()
		h.Write(prior)
		h.Write(digest[:])
		replayed[e.index] = h.Sum(nil)
	}

	var pcrs []PCR
	for _, index := range []int{12, 13} {
		digest, ok := replayed[index]
		if !ok {
			continue
		}
		pcrs = append(pcrs, PCR{Index: index, Digest: digest, DigestAlg: crypto.SHA256})
	}
	return buf.Bytes(), pcrs
}

const sha1DigestSize = 20

// windowsSIPAEvent serializes a single SIPA sub-event: a Microsoft event header
// followed by its payload.
func windowsSIPAEvent(typ windowsEvent, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	binary.LittleEndian.PutUint32(b[0:4], uint32(typ))
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(payload)))
	copy(b[8:], payload)
	return b
}

// windowsTruncatedSIPAEvent serializes a SIPA sub-event whose declared payload
// size exceeds the bytes actually present.
func windowsTruncatedSIPAEvent(typ windowsEvent, declared uint32, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	binary.LittleEndian.PutUint32(b[0:4], uint32(typ))
	binary.LittleEndian.PutUint32(b[4:8], declared)
	copy(b[8:], payload)
	return b
}

// windowsTaggedSIPAEvent wraps SIPA sub-events in an EV_EVENT_TAG entry. The tag
// ID carries the SIPA container class bit, matching how Windows records SIPA
// data in the measurement log.
func windowsTaggedSIPAEvent(index int, subEvents ...[]byte) windowsLogEvent {
	body := bytes.Join(subEvents, nil)
	data := make([]byte, 8+len(body))
	binary.LittleEndian.PutUint32(data[0:4], uint32(trustBoundary))
	binary.LittleEndian.PutUint32(data[4:8], uint32(len(body)))
	copy(data[8:], body)
	return windowsLogEvent{index: index, typ: windowsEventTagType, data: data}
}

// bitlockerPayload encodes status in width little-endian bytes, as Windows does
// for the fixed-width BitLocker unlock status field.
func bitlockerPayload(status BitlockerStatus, width int) []byte {
	var raw [8]byte
	binary.LittleEndian.PutUint64(raw[:], uint64(status))
	return raw[:width]
}

// bitlockerUnlockAggregate builds one tagged event containing a single
// BitLocker unlock record encoded at the given width.
func bitlockerUnlockAggregate(t *testing.T, index int, status BitlockerStatus, width int) windowsLogEvent {
	t.Helper()
	return windowsTaggedSIPAEvent(index,
		windowsSIPAEvent(bitlockerUnlock, bitlockerPayload(status, width)))
}

// parseWindowsLogBitlocker drives a log through parsing, replay, and the public
// Windows event report.
func parseWindowsLogBitlocker(t *testing.T, events []windowsLogEvent) (*WinEvents, error) {
	t.Helper()
	raw, pcrs := buildWindowsEventLog(t, events)
	el, err := ParseEventLog(raw)
	if err != nil {
		t.Fatalf("ParseEventLog() failed: %v", err)
	}
	verified, err := el.Verify(pcrs)
	if err != nil {
		t.Fatalf("Verify() failed: %v", err)
	}
	return ParseWinEvents(verified)
}

// TestParseWinEventsBitlockerUnlockRecords checks that unlocked-disk records
// distributed over PCR 12/13 and several SIPA aggregates are reported once per
// observed unlock, in boot order, with PCR 12 as the authoritative source.
func TestParseWinEventsBitlockerUnlockRecords(t *testing.T) {
	const (
		tpm    = BitlockerStatusTPM
		pin    = BitlockerStatusPin
		ext    = BitlockerStatusExternal
		cached = BitlockerStatusCached
		media  = BitlockerStatusMedia
	)

	for _, tc := range []struct {
		name   string
		events []windowsLogEvent
		want   []BitlockerStatus
	}{
		{
			name:   "single PCR12 record",
			events: []windowsLogEvent{bitlockerUnlockAggregate(t, 12, tpm, 4)},
			want:   []BitlockerStatus{tpm},
		},
		{
			name: "PCR13 copy of the same measurement is not a second unlock",
			events: []windowsLogEvent{
				bitlockerUnlockAggregate(t, 12, tpm, 4),
				bitlockerUnlockAggregate(t, 13, tpm, 4),
			},
			want: []BitlockerStatus{tpm},
		},
		{
			name: "PCR13 does not override the PCR12 record",
			events: []windowsLogEvent{
				bitlockerUnlockAggregate(t, 12, tpm, 4),
				bitlockerUnlockAggregate(t, 13, tpm|pin, 4),
			},
			want: []BitlockerStatus{tpm},
		},
		{
			name: "PCR13 seen before PCR12 still does not contribute",
			events: []windowsLogEvent{
				bitlockerUnlockAggregate(t, 13, pin, 4),
				bitlockerUnlockAggregate(t, 12, tpm, 4),
			},
			want: []BitlockerStatus{tpm},
		},
		{
			name: "extra PCR13 aggregate adds no unlock",
			events: []windowsLogEvent{
				bitlockerUnlockAggregate(t, 12, tpm, 4),
				bitlockerUnlockAggregate(t, 13, tpm, 4),
				bitlockerUnlockAggregate(t, 13, pin, 4),
			},
			want: []BitlockerStatus{tpm},
		},
		{
			name: "aggregates are reported in boot order",
			events: []windowsLogEvent{
				bitlockerUnlockAggregate(t, 12, ext, 4),
				bitlockerUnlockAggregate(t, 13, ext, 4),
				bitlockerUnlockAggregate(t, 12, tpm|pin, 4),
				bitlockerUnlockAggregate(t, 13, tpm|pin, 4),
			},
			want: []BitlockerStatus{ext, tpm | pin},
		},
		{
			name: "multiple records within one aggregate keep their order",
			events: []windowsLogEvent{
				windowsTaggedSIPAEvent(12,
					windowsSIPAEvent(bitlockerUnlock, bitlockerPayload(cached, 4)),
					windowsSIPAEvent(bitlockerUnlock, bitlockerPayload(media, 4)),
					windowsSIPAEvent(bitlockerUnlock, bitlockerPayload(tpm, 4))),
			},
			want: []BitlockerStatus{cached, media, tpm},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			win, err := parseWindowsLogBitlocker(t, tc.events)
			if err != nil {
				t.Fatalf("ParseWinEvents() failed: %v", err)
			}
			if diff := cmp.Diff(tc.want, win.BitlockerUnlocks); diff != "" {
				t.Errorf("BitlockerUnlocks (-want +got):\n%s", diff)
			}
		})
	}
}

// TestParseWinEventsBitlockerUnlockWidths checks that every legal payload width
// (1-8 bytes) is interpreted as a little-endian integer, including values whose
// high bit is set.
func TestParseWinEventsBitlockerUnlockWidths(t *testing.T) {
	t.Run("same value at every width", func(t *testing.T) {
		const status = BitlockerStatus(0x94) // high bit plus TPM and PIN bits
		var events []windowsLogEvent
		var want []BitlockerStatus
		for width := 1; width <= maxBitlockerUnlockSize; width++ {
			events = append(events, bitlockerUnlockAggregate(t, 12, status, width))
			want = append(want, status)
		}
		win, err := parseWindowsLogBitlocker(t, events)
		if err != nil {
			t.Fatalf("ParseWinEvents() failed: %v", err)
		}
		if diff := cmp.Diff(want, win.BitlockerUnlocks); diff != "" {
			t.Errorf("BitlockerUnlocks (-want +got):\n%s", diff)
		}
	})

	t.Run("each width decodes its own value", func(t *testing.T) {
		statuses := []BitlockerStatus{
			BitlockerStatusTPM,
			BitlockerStatusPin,
			BitlockerStatusExternal,
			BitlockerStatusRecovery,
			BitlockerStatus(0x80),
			BitlockerStatus(0x84),
			BitlockerStatus(0xc4),
			BitlockerStatus(0x14),
		}
		var events []windowsLogEvent
		for i, status := range statuses {
			events = append(events, bitlockerUnlockAggregate(t, 12, status, i+1))
		}
		win, err := parseWindowsLogBitlocker(t, events)
		if err != nil {
			t.Fatalf("ParseWinEvents() failed: %v", err)
		}
		if diff := cmp.Diff(statuses, win.BitlockerUnlocks); diff != "" {
			t.Errorf("BitlockerUnlocks (-want +got):\n%s", diff)
		}
	})
}

// TestParseWinEventsBitlockerCorruption checks that malformed BitLocker records
// are reported as errors, which is distinct from a log holding no unlock
// evidence at all.
func TestParseWinEventsBitlockerCorruption(t *testing.T) {
	t.Run("no unlock evidence is not an error", func(t *testing.T) {
		events := []windowsLogEvent{
			windowsTaggedSIPAEvent(12,
				windowsSIPAEvent(bootCounter, make([]byte, 8))),
		}
		win, err := parseWindowsLogBitlocker(t, events)
		if err != nil {
			t.Fatalf("ParseWinEvents() failed: %v", err)
		}
		if len(win.BitlockerUnlocks) != 0 {
			t.Errorf("BitlockerUnlocks = %v, want no records", win.BitlockerUnlocks)
		}
	})

	for _, tc := range []struct {
		name   string
		events []windowsLogEvent
	}{
		{
			name: "empty payload",
			events: []windowsLogEvent{
				windowsTaggedSIPAEvent(12, windowsSIPAEvent(bitlockerUnlock, nil)),
			},
		},
		{
			name: "payload wider than a uint64",
			events: []windowsLogEvent{
				windowsTaggedSIPAEvent(12, windowsSIPAEvent(bitlockerUnlock, make([]byte, maxBitlockerUnlockSize+1))),
			},
		},
		{
			name: "payload shorter than declared size",
			events: []windowsLogEvent{
				windowsTaggedSIPAEvent(12, windowsTruncatedSIPAEvent(bitlockerUnlock, 4, []byte{0x04, 0x00})),
			},
		},
		{
			name: "corrupt record after a valid one",
			events: []windowsLogEvent{
				bitlockerUnlockAggregate(t, 12, BitlockerStatusTPM, 4),
				windowsTaggedSIPAEvent(12, windowsSIPAEvent(bitlockerUnlock, nil)),
			},
		},
		{
			name: "corrupt record in the PCR13 duplicate",
			events: []windowsLogEvent{
				bitlockerUnlockAggregate(t, 12, BitlockerStatusTPM, 4),
				windowsTaggedSIPAEvent(13, windowsSIPAEvent(bitlockerUnlock, nil)),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseWindowsLogBitlocker(t, tc.events); err == nil {
				t.Error("ParseWinEvents() succeeded, want error for corrupt BitLocker record")
			}
		})
	}
}
