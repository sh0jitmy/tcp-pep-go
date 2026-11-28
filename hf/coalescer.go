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
	"time"
)

// CoalescedBatch is the output emitted by a Coalescer when either MaxBytes
// or MaxHoldTime is reached (REQ-PLD-01).
type CoalescedBatch struct {
	Payload     []byte
	RecordCount int
	Coalesced   bool
}

// Coalescer aggregates small payloads sharing a stream/priority class into a single
// packed payload up to MaxBytes or MaxHoldTime (REQ-PLD-01).
type Coalescer struct {
	mu          sync.Mutex
	maxBytes    int
	maxHoldTime time.Duration
	onFlush     func(CoalescedBatch)
	metrics     *Metrics

	records    [][]byte
	totalBytes int
	timer      *time.Timer
	closed     bool
}

// NewCoalescer creates a new payload Coalescer.
func NewCoalescer(cfg CoalesceConfig, metrics *Metrics, onFlush func(CoalescedBatch)) *Coalescer {
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 900
	}
	hold := cfg.MaxHoldTime
	if hold < 0 {
		hold = 0
	}
	return &Coalescer{
		maxBytes:    maxBytes,
		maxHoldTime: hold,
		onFlush:     onFlush,
		metrics:     metrics,
	}
}

// Add appends a payload record. It flushes immediately if adding the record would
// exceed maxBytes, or starts the hold timer if this is the first buffered record.
func (c *Coalescer) Add(data []byte) {
	if len(data) == 0 {
		return
	}

	copied := make([]byte, len(data))
	copy(copied, data)

	var batches []CoalescedBatch

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}

	// Calculate projected framed size when multiple records are present (2B length prefix per record).
	projected := c.totalBytes + len(copied) + 2*(len(c.records)+1)
	if len(c.records) > 0 && projected > c.maxBytes {
		if b, ok := c.drainLocked(); ok {
			batches = append(batches, b)
		}
	}

	c.records = append(c.records, copied)
	c.totalBytes += len(copied)

	// Flush immediately if single record already fills maxBytes or hold time is 0.
	if c.totalBytes >= c.maxBytes || c.maxHoldTime == 0 {
		if b, ok := c.drainLocked(); ok {
			batches = append(batches, b)
		}
	} else if len(c.records) == 1 {
		c.timer = time.AfterFunc(c.maxHoldTime, c.Flush)
	}
	c.mu.Unlock()

	for _, b := range batches {
		c.emit(b)
	}
}

// Flush forces immediate emission of any buffered records.
func (c *Coalescer) Flush() {
	c.mu.Lock()
	b, ok := c.drainLocked()
	c.mu.Unlock()
	if ok {
		c.emit(b)
	}
}

// Close flushes remaining records and stops any active hold timer.
func (c *Coalescer) Close() {
	c.mu.Lock()
	c.closed = true
	b, ok := c.drainLocked()
	c.mu.Unlock()
	if ok {
		c.emit(b)
	}
}

func (c *Coalescer) drainLocked() (CoalescedBatch, bool) {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if len(c.records) == 0 {
		return CoalescedBatch{}, false
	}

	recs := c.records
	c.records = nil
	c.totalBytes = 0

	if len(recs) == 1 {
		return CoalescedBatch{
			Payload:     recs[0],
			RecordCount: 1,
			Coalesced:   false,
		}, true
	}

	packed := PackCoalesced(recs)
	return CoalescedBatch{
		Payload:     packed,
		RecordCount: len(recs),
		Coalesced:   true,
	}, true
}

func (c *Coalescer) emit(b CoalescedBatch) {
	if c.metrics != nil {
		//nolint:gosec
		c.metrics.CoalescedInputPackets.Add(uint64(b.RecordCount))
		c.metrics.CoalescedOutputFrames.Add(1)
	}
	if c.onFlush != nil {
		c.onFlush(b)
	}
}

// PackCoalesced packs multiple sub-records using 2-byte big-endian length prefixes.
func PackCoalesced(records [][]byte) []byte {
	total := 0
	for _, r := range records {
		total += 2 + len(r)
	}
	out := make([]byte, 0, total)
	var lenBuf [2]byte
	for _, r := range records {
		//nolint:gosec
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(r)))
		out = append(out, lenBuf[:]...)
		out = append(out, r...)
	}
	return out
}

// UnpackCoalesced unpacks a coalesced byte buffer back into individual sub-records.
func UnpackCoalesced(data []byte) ([][]byte, error) {
	var records [][]byte
	offset := 0
	for offset < len(data) {
		if offset+2 > len(data) {
			return nil, errors.New("truncated coalesced record length")
		}
		recLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
		offset += 2
		if offset+recLen > len(data) {
			return nil, errors.New("truncated coalesced record payload")
		}
		rec := make([]byte, recLen)
		copy(rec, data[offset:offset+recLen])
		records = append(records, rec)
		offset += recLen
	}
	return records, nil
}
