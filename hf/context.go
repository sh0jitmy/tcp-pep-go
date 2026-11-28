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
	"sync"
	"time"
)

// ContextFlags bit definitions exchanged in protocol.TypeCtxSync packets.
const (
	CtxFlagBlackBoundary byte = 1 << 0
	CtxFlagCompression   byte = 1 << 1
	CtxFlagDelta         byte = 1 << 2
	CtxFlagPriorityShift      = 3 // 2 bits (bits 3..4) encode Priority 0..3
	CtxFlagPriorityMask  byte = 0x03 << CtxFlagPriorityShift
)

// ContextEntry holds compressed header/session context metadata for a StreamID (REQ-TRN-03/04).
type ContextEntry struct {
	StreamID          uint16
	Epoch             uint8 // 4-bit rotating epoch (1..15)
	OrigDst           string
	Priority          Priority
	Boundary          SecurityBoundary
	EnableCompression bool
	EnableDelta       bool
	LastUpdated       time.Time
	ResyncPending     bool
}

// EncodeFlags packs context policy options into a single byte for CTX_SYNC transmission.
func (e *ContextEntry) EncodeFlags() byte {
	var f byte
	if e.Boundary == BoundaryBlack {
		f |= CtxFlagBlackBoundary
	}
	if e.EnableCompression {
		f |= CtxFlagCompression
	}
	if e.EnableDelta {
		f |= CtxFlagDelta
	}
	f |= (byte(e.Priority) & 0x03) << CtxFlagPriorityShift
	return f
}

// DecodeContextFlags unpacks policy options from a CTX_SYNC flags byte.
func DecodeContextFlags(flags byte) (Priority, SecurityBoundary, bool, bool) {
	prio := Priority((flags & CtxFlagPriorityMask) >> CtxFlagPriorityShift)
	boundary := BoundaryRed
	if flags&CtxFlagBlackBoundary != 0 {
		boundary = BoundaryBlack
	}
	comp := flags&CtxFlagCompression != 0
	delta := flags&CtxFlagDelta != 0
	return prio, boundary, comp, delta
}

// ContextTable manages compressed header contexts and epoch validation for resync (REQ-TRN-03/04).
type ContextTable struct {
	mu      sync.RWMutex
	entries map[uint16]*ContextEntry
	metrics *Metrics
}

// NewContextTable creates a new ContextTable.
func NewContextTable(metrics *Metrics) *ContextTable {
	return &ContextTable{
		entries: make(map[uint16]*ContextEntry),
		metrics: metrics,
	}
}

// Register creates or updates a context entry for streamID, initializing Epoch to 1 if zero.
func (ct *ContextTable) Register(entry ContextEntry) ContextEntry {
	ct.mu.Lock()
	defer ct.mu.Unlock()

	if entry.Epoch == 0 || entry.Epoch > 15 {
		entry.Epoch = 1
	}
	entry.LastUpdated = time.Now()
	copied := entry
	ct.entries[entry.StreamID] = &copied
	return copied
}

// Get retrieves a copy of the context entry for streamID.
func (ct *ContextTable) Get(streamID uint16) (ContextEntry, bool) {
	ct.mu.RLock()
	defer ct.mu.RUnlock()

	e, ok := ct.entries[streamID]
	if !ok {
		return ContextEntry{}, false
	}
	return *e, true
}

// Delete removes a context entry.
func (ct *ContextTable) Delete(streamID uint16) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	delete(ct.entries, streamID)
}

// ValidateEpoch checks whether incomingEpoch matches the registered context for streamID.
// Returns (ok, expectedEpoch).
func (ct *ContextTable) ValidateEpoch(streamID uint16, incomingEpoch uint8) (bool, uint8) {
	ct.mu.RLock()
	defer ct.mu.RUnlock()

	e, ok := ct.entries[streamID]
	if !ok {
		return false, 0
	}
	if incomingEpoch == 0 || e.Epoch != incomingEpoch {
		return false, e.Epoch
	}
	return true, e.Epoch
}

// RotateEpoch increments the 4-bit epoch (1..15) for streamID to perform a clean context reset.
func (ct *ContextTable) RotateEpoch(streamID uint16) (ContextEntry, bool) {
	return ct.RotateEpochPast(streamID, 0)
}

// RotateEpochPast advances the 4-bit epoch (1..15) strictly past both the local epoch and peerEpoch.
func (ct *ContextTable) RotateEpochPast(streamID uint16, peerEpoch uint8) (ContextEntry, bool) {
	ct.mu.Lock()
	defer ct.mu.Unlock()

	e, ok := ct.entries[streamID]
	if !ok {
		return ContextEntry{}, false
	}
	base := e.Epoch
	if peerEpoch > base && peerEpoch <= 15 {
		base = peerEpoch
	}
	next := base + 1
	if next > 15 {
		next = 1
	}
	if next == e.Epoch || next == peerEpoch {
		next = (next % 15) + 1
	}
	e.Epoch = next
	e.ResyncPending = false
	e.LastUpdated = time.Now()
	if ct.metrics != nil {
		ct.metrics.ContextResyncComplete.Add(1)
	}
	return *e, true
}

// ApplySync installs or resets a context entry received from a peer CTX_SYNC packet.
func (ct *ContextTable) ApplySync(streamID uint16, epoch uint8, flags byte, origDst string) ContextEntry {
	prio, boundary, comp, delta := DecodeContextFlags(flags)
	if epoch == 0 || epoch > 15 {
		epoch = 1
	}
	ct.mu.Lock()
	defer ct.mu.Unlock()

	entry := &ContextEntry{
		StreamID:          streamID,
		Epoch:             epoch,
		OrigDst:           origDst,
		Priority:          prio,
		Boundary:          boundary,
		EnableCompression: comp,
		EnableDelta:       delta,
		LastUpdated:       time.Now(),
		ResyncPending:     false,
	}
	ct.entries[streamID] = entry
	if ct.metrics != nil {
		ct.metrics.ContextResyncComplete.Add(1)
	}
	return *entry
}

// MarkResyncRequested records a resync request for metrics and tracking.
func (ct *ContextTable) MarkResyncRequested(streamID uint16) {
	ct.mu.Lock()
	if e, ok := ct.entries[streamID]; ok {
		e.ResyncPending = true
	}
	ct.mu.Unlock()
	if ct.metrics != nil {
		ct.metrics.ContextResyncRequests.Add(1)
	}
}
