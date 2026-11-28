// Copyright 2026 The tcp-pep-go Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package hf

import (
	"encoding/binary"
	"errors"
	"sync"
)

// ErrDeltaDesync indicates that the receiver's reference payload ID does not match
// the base reference ID carried by an incoming delta frame (REQ-TRN-04 / REQ-PLD-03).
var ErrDeltaDesync = errors.New("delta reference state mismatch")

const (
	deltaOpCopy   byte = 0x01
	deltaOpInsert byte = 0x02
	deltaMinMatch      = 4
)

// DeltaCodec maintains per-stream sender and receiver reference payloads for
// stateful delta transfer (REQ-PLD-03).
type DeltaCodec struct {
	mu      sync.Mutex
	cfg     DeltaConfig
	metrics *Metrics

	txRef   []byte
	txRefID uint8

	rxRef   []byte
	rxRefID uint8
}

// NewDeltaCodec creates a DeltaCodec for a single bidirectional stream.
func NewDeltaCodec(cfg DeltaConfig, metrics *Metrics) *DeltaCodec {
	if cfg.MaxStateBytes <= 0 {
		cfg.MaxStateBytes = 16 * 1024
	}
	if cfg.MaxDeltaRatio <= 0 || cfg.MaxDeltaRatio >= 1.0 {
		cfg.MaxDeltaRatio = 0.75
	}
	return &DeltaCodec{
		cfg:     cfg,
		metrics: metrics,
	}
}

// Reset clears both transmit and receive delta reference states (e.g., on context resync).
func (d *DeltaCodec) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.txRef = nil
	d.txRefID = 0
	d.rxRef = nil
	d.rxRefID = 0
}

// Encode attempts to encode curr as a delta against the previous sent payload.
// Returns (encodedBytes, isDelta, newRefID).
// When isDelta is true, encodedBytes contains [baseRefID][targetLen(uvarint)][ops...].
// When isDelta is false, encodedBytes is curr itself and newRefID is the reference ID
// assigned to this full payload so the receiver can cache it.
func (d *DeltaCodec) Encode(curr []byte, encryptedBypass bool) ([]byte, bool, uint8) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if !d.cfg.Enabled || encryptedBypass || len(curr) < d.cfg.MinSize || len(curr) > d.cfg.MaxStateBytes {
		return curr, false, 0
	}

	nextRefID := d.nextRefID(d.txRefID)

	if len(d.txRef) > 0 && d.txRefID != 0 {
		delta := computeDelta(d.txRef, d.txRefID, curr)
		maxAllowed := int(float64(len(curr)) * d.cfg.MaxDeltaRatio)
		if len(delta) < len(curr) && len(delta) <= maxAllowed {
			// Update reference state to curr with new refID
			d.txRef = cloneBytes(curr)
			d.txRefID = nextRefID
			if d.metrics != nil {
				d.metrics.DeltaApplied.Add(1)
				d.metrics.DeltaInputBytes.Add(uint64(len(curr)))
				d.metrics.DeltaOutputBytes.Add(uint64(len(delta)))
			}
			return delta, true, nextRefID
		}
	}

	// Fallback to full payload and store as new reference
	d.txRef = cloneBytes(curr)
	d.txRefID = nextRefID
	if d.metrics != nil {
		d.metrics.DeltaFullFallback.Add(1)
	}
	return curr, false, nextRefID
}

// Decode reconstructs the full payload from either a full frame or a delta frame,
// updating the receiver reference state with newRefID.
func (d *DeltaCodec) Decode(data []byte, isDelta bool, newRefID uint8) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if !isDelta {
		if newRefID != 0 && len(data) <= d.cfg.MaxStateBytes {
			d.rxRef = cloneBytes(data)
			d.rxRefID = newRefID
		}
		return data, nil
	}

	if len(data) < 2 {
		return nil, errors.New("delta frame too short")
	}
	baseRefID := data[0]
	if d.rxRefID == 0 || d.rxRefID != baseRefID || len(d.rxRef) == 0 {
		return nil, ErrDeltaDesync
	}

	reconstructed, err := applyDelta(d.rxRef, data[1:], d.cfg.MaxStateBytes)
	if err != nil {
		return nil, err
	}

	if newRefID != 0 && len(reconstructed) <= d.cfg.MaxStateBytes {
		d.rxRef = cloneBytes(reconstructed)
		d.rxRefID = newRefID
	}
	return reconstructed, nil
}

func (d *DeltaCodec) nextRefID(cur uint8) uint8 {
	next := cur + 1
	if next == 0 {
		next = 1
	}
	return next
}

func cloneBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// computeDelta produces a compact COPY/INSERT patch transforming ref into target.
// Uses a 4-byte anchor hash table over ref so both fixed-offset and shifted-offset
// telemetry/JSON/status updates achieve high compression.
func computeDelta(ref []byte, baseRefID uint8, target []byte) []byte {
	// Build 4-byte index over ref (last or first occurrence per 4-byte key)
	index := make(map[uint32][]int, len(ref))
	for i := 0; i+deltaMinMatch <= len(ref); i++ {
		k := binary.BigEndian.Uint32(ref[i : i+deltaMinMatch])
		if len(index[k]) < 4 {
			index[k] = append(index[k], i)
		}
	}

	out := make([]byte, 0, len(target)/2+16)
	out = append(out, baseRefID)
	out = binary.AppendUvarint(out, uint64(len(target)))

	var litStart = -1
	flushLiteral := func(end int) {
		if litStart < 0 || end <= litStart {
			return
		}
		out = append(out, deltaOpInsert)
		//nolint:gosec
		out = binary.AppendUvarint(out, uint64(end-litStart))
		out = append(out, target[litStart:end]...)
		litStart = -1
	}

	pos := 0
	for pos < len(target) {
		bestOff := -1
		bestLen := 0

		if pos+deltaMinMatch <= len(target) {
			k := binary.BigEndian.Uint32(target[pos : pos+deltaMinMatch])
			if candidates, ok := index[k]; ok {
				for _, cand := range candidates {
					// Extend match
					mLen := deltaMinMatch
					for pos+mLen < len(target) && cand+mLen < len(ref) && target[pos+mLen] == ref[cand+mLen] {
						mLen++
					}
					if mLen > bestLen {
						bestLen = mLen
						bestOff = cand
					}
				}
			}
		}

		// Only emit COPY if match saves bytes vs literal insert
		if bestLen >= deltaMinMatch+1 && bestOff >= 0 {
			flushLiteral(pos)
			out = append(out, deltaOpCopy)
			out = binary.AppendUvarint(out, uint64(bestOff))
			out = binary.AppendUvarint(out, uint64(bestLen))
			pos += bestLen
		} else {
			if litStart < 0 {
				litStart = pos
			}
			pos++
		}
	}
	flushLiteral(len(target))

	return out
}

func applyDelta(ref, patch []byte, maxOutput int) ([]byte, error) {
	if maxOutput <= 0 {
		return nil, errors.New("invalid max output limit")
	}
	targetLenU64, n := binary.Uvarint(patch)
	if n <= 0 {
		return nil, errors.New("invalid delta target length")
	}
	if targetLenU64 > uint64(maxOutput) {
		return nil, errors.New("delta target length exceeds limit")
	}
	//nolint:gosec
	targetLen := int(targetLenU64)
	out := make([]byte, 0, targetLen)

	offset := n
	for offset < len(patch) {
		op := patch[offset]
		offset++
		switch op {
		case deltaOpCopy:
			refOff, rn := binary.Uvarint(patch[offset:])
			if rn <= 0 {
				return nil, errors.New("invalid delta copy offset")
			}
			offset += rn
			copyLen, ln := binary.Uvarint(patch[offset:])
			if ln <= 0 {
				return nil, errors.New("invalid delta copy length")
			}
			offset += ln
			if refOff+copyLen > uint64(len(ref)) {
				return nil, errors.New("delta copy out of reference bounds")
			}
			out = append(out, ref[refOff:refOff+copyLen]...)

		case deltaOpInsert:
			insLen, ln := binary.Uvarint(patch[offset:])
			if ln <= 0 {
				return nil, errors.New("invalid delta insert length")
			}
			offset += ln
			//nolint:gosec
			if uint64(offset)+insLen > uint64(len(patch)) {
				return nil, errors.New("delta insert exceeds patch bounds")
			}
			//nolint:gosec
			insLenInt := int(insLen)
			out = append(out, patch[offset:offset+insLenInt]...)
			offset += insLenInt

		default:
			return nil, errors.New("unknown delta opcode")
		}
		if len(out) > targetLen {
			return nil, errors.New("delta output exceeded target length")
		}
	}

	if len(out) != targetLen {
		return nil, errors.New("delta reconstructed length mismatch")
	}
	return out, nil
}
