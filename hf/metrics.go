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

import "sync/atomic"

// Metrics collects thread-safe HF-IP PEP operational, bandwidth reduction,
// discard, and link state transition counters (REQ-OBS-01).
type Metrics struct {
	InputBytes   atomic.Uint64
	InputPackets atomic.Uint64
	HFTxBytes    atomic.Uint64
	HFTxFrames   atomic.Uint64
	HFRxBytes    atomic.Uint64
	HFRxFrames   atomic.Uint64

	// Coalescing (REQ-PLD-01)
	CoalescedInputPackets atomic.Uint64
	CoalescedOutputFrames atomic.Uint64

	// Adaptive Compression (REQ-PLD-02)
	CompressionInputBytes       atomic.Uint64
	CompressionOutputBytes      atomic.Uint64
	CompressionApplied          atomic.Uint64
	CompressionSkippedLowGain   atomic.Uint64
	CompressionSkippedSmall     atomic.Uint64
	CompressionSkippedEncrypted atomic.Uint64

	// Delta Transfer (REQ-PLD-03)
	DeltaInputBytes   atomic.Uint64
	DeltaOutputBytes  atomic.Uint64
	DeltaApplied      atomic.Uint64
	DeltaFullFallback atomic.Uint64

	// Local Cache / Surrogate Response (REQ-PLD-04)
	CacheHits       atomic.Uint64
	CacheMisses     atomic.Uint64
	CacheSavedBytes atomic.Uint64

	// Transport & Context Resync (REQ-TRN-02..04)
	AckSuppressedCount    atomic.Uint64
	NakBatchesSent        atomic.Uint64
	NakItemsAggregated    atomic.Uint64
	ContextResyncRequests atomic.Uint64
	ContextResyncComplete atomic.Uint64

	// QoS, TTL, Preemption & Overflow Drops (REQ-QOS-01..03)
	TTLDroppedPackets      atomic.Uint64
	TTLDroppedBytes        atomic.Uint64
	OverflowDroppedPackets atomic.Uint64
	OverflowDroppedBytes   atomic.Uint64
	PreemptionCount        atomic.Uint64
	ClassTTLDrops          [NumPriorityClasses]atomic.Uint64
	ClassOverflowDrops     [NumPriorityClasses]atomic.Uint64

	// Security Boundary (REQ-SEC-01)
	EncryptionBypassCount atomic.Uint64
	EncryptionBypassBytes atomic.Uint64

	// Lower Link / ARQ / Half-Duplex / ALE (REQ-LNK-01..04)
	ARQStateTransitions  atomic.Uint64
	ARQRetransSuppressed atomic.Uint64
	ALEStateTransitions  atomic.Uint64
	TXOppWaits           atomic.Uint64
	RateUpdates          atomic.Uint64

	// Resource Usage (REQ-RES-01)
	ActiveSessions     atomic.Int64
	RejectedSessions   atomic.Uint64
	CurrentBufferBytes atomic.Int64
}

// MetricsSnapshot is a JSON-serializable point-in-time view of HF-IP PEP metrics.
type MetricsSnapshot struct {
	InputBytes                  uint64            `json:"input_bytes"`
	InputPackets                uint64            `json:"input_packets"`
	HFTxBytes                   uint64            `json:"hf_tx_bytes"`
	HFTxFrames                  uint64            `json:"hf_tx_frames"`
	HFRxBytes                   uint64            `json:"hf_rx_bytes"`
	HFRxFrames                  uint64            `json:"hf_rx_frames"`
	BandwidthReductionRatio     float64           `json:"bandwidth_reduction_ratio"`
	CoalescingRatio             float64           `json:"coalescing_ratio"`
	CoalescedInputPackets       uint64            `json:"coalesced_input_packets"`
	CoalescedOutputFrames       uint64            `json:"coalesced_output_frames"`
	CompressionInputBytes       uint64            `json:"compression_input_bytes"`
	CompressionOutputBytes      uint64            `json:"compression_output_bytes"`
	CompressionApplied          uint64            `json:"compression_applied"`
	CompressionSkippedLowGain   uint64            `json:"compression_skipped_low_gain"`
	CompressionSkippedSmall     uint64            `json:"compression_skipped_small"`
	CompressionSkippedEncrypted uint64            `json:"compression_skipped_encrypted"`
	DeltaInputBytes             uint64            `json:"delta_input_bytes"`
	DeltaOutputBytes            uint64            `json:"delta_output_bytes"`
	DeltaApplied                uint64            `json:"delta_applied"`
	DeltaFullFallback           uint64            `json:"delta_full_fallback"`
	CacheHits                   uint64            `json:"cache_hits"`
	CacheMisses                 uint64            `json:"cache_misses"`
	CacheSavedBytes             uint64            `json:"cache_saved_bytes"`
	AckSuppressedCount          uint64            `json:"ack_suppressed_count"`
	NakBatchesSent              uint64            `json:"nak_batches_sent"`
	NakItemsAggregated          uint64            `json:"nak_items_aggregated"`
	ContextResyncRequests       uint64            `json:"context_resync_requests"`
	ContextResyncComplete       uint64            `json:"context_resync_complete"`
	TTLDroppedPackets           uint64            `json:"ttl_dropped_packets"`
	TTLDroppedBytes             uint64            `json:"ttl_dropped_bytes"`
	OverflowDroppedPackets      uint64            `json:"overflow_dropped_packets"`
	OverflowDroppedBytes        uint64            `json:"overflow_dropped_bytes"`
	PreemptionCount             uint64            `json:"preemption_count"`
	ClassTTLDrops               map[string]uint64 `json:"class_ttl_drops"`
	ClassOverflowDrops          map[string]uint64 `json:"class_overflow_drops"`
	EncryptionBypassCount       uint64            `json:"encryption_bypass_count"`
	EncryptionBypassBytes       uint64            `json:"encryption_bypass_bytes"`
	ARQStateTransitions         uint64            `json:"arq_state_transitions"`
	ARQRetransSuppressed        uint64            `json:"arq_retrans_suppressed"`
	ALEStateTransitions         uint64            `json:"ale_state_transitions"`
	TXOppWaits                  uint64            `json:"tx_opp_waits"`
	RateUpdates                 uint64            `json:"rate_updates"`
	ActiveSessions              int64             `json:"active_sessions"`
	RejectedSessions            uint64            `json:"rejected_sessions"`
	CurrentBufferBytes          int64             `json:"current_buffer_bytes"`
}

// NewMetrics allocates a zeroed Metrics collector.
func NewMetrics() *Metrics {
	return &Metrics{}
}

// Snapshot returns an atomic snapshot of all metrics including derived reduction and coalescing ratios.
func (m *Metrics) Snapshot() MetricsSnapshot {
	inBytes := m.InputBytes.Load()
	txBytes := m.HFTxBytes.Load()
	var reductionRatio float64
	if inBytes > 0 {
		reductionRatio = 1.0 - float64(txBytes)/float64(inBytes)
	}

	cIn := m.CoalescedInputPackets.Load()
	cOut := m.CoalescedOutputFrames.Load()
	var coalesceRatio float64
	if cOut > 0 {
		coalesceRatio = float64(cIn) / float64(cOut)
	}

	classTTL := make(map[string]uint64, NumPriorityClasses)
	classOverflow := make(map[string]uint64, NumPriorityClasses)
	for i := 0; i < NumPriorityClasses; i++ {
		name := Priority(i).String()
		classTTL[name] = m.ClassTTLDrops[i].Load()
		classOverflow[name] = m.ClassOverflowDrops[i].Load()
	}

	return MetricsSnapshot{
		InputBytes:                  inBytes,
		InputPackets:                m.InputPackets.Load(),
		HFTxBytes:                   txBytes,
		HFTxFrames:                  m.HFTxFrames.Load(),
		HFRxBytes:                   m.HFRxBytes.Load(),
		HFRxFrames:                  m.HFRxFrames.Load(),
		BandwidthReductionRatio:     reductionRatio,
		CoalescingRatio:             coalesceRatio,
		CoalescedInputPackets:       cIn,
		CoalescedOutputFrames:       cOut,
		CompressionInputBytes:       m.CompressionInputBytes.Load(),
		CompressionOutputBytes:      m.CompressionOutputBytes.Load(),
		CompressionApplied:          m.CompressionApplied.Load(),
		CompressionSkippedLowGain:   m.CompressionSkippedLowGain.Load(),
		CompressionSkippedSmall:     m.CompressionSkippedSmall.Load(),
		CompressionSkippedEncrypted: m.CompressionSkippedEncrypted.Load(),
		DeltaInputBytes:             m.DeltaInputBytes.Load(),
		DeltaOutputBytes:            m.DeltaOutputBytes.Load(),
		DeltaApplied:                m.DeltaApplied.Load(),
		DeltaFullFallback:           m.DeltaFullFallback.Load(),
		CacheHits:                   m.CacheHits.Load(),
		CacheMisses:                 m.CacheMisses.Load(),
		CacheSavedBytes:             m.CacheSavedBytes.Load(),
		AckSuppressedCount:          m.AckSuppressedCount.Load(),
		NakBatchesSent:              m.NakBatchesSent.Load(),
		NakItemsAggregated:          m.NakItemsAggregated.Load(),
		ContextResyncRequests:       m.ContextResyncRequests.Load(),
		ContextResyncComplete:       m.ContextResyncComplete.Load(),
		TTLDroppedPackets:           m.TTLDroppedPackets.Load(),
		TTLDroppedBytes:             m.TTLDroppedBytes.Load(),
		OverflowDroppedPackets:      m.OverflowDroppedPackets.Load(),
		OverflowDroppedBytes:        m.OverflowDroppedBytes.Load(),
		PreemptionCount:             m.PreemptionCount.Load(),
		ClassTTLDrops:               classTTL,
		ClassOverflowDrops:          classOverflow,
		EncryptionBypassCount:       m.EncryptionBypassCount.Load(),
		EncryptionBypassBytes:       m.EncryptionBypassBytes.Load(),
		ARQStateTransitions:         m.ARQStateTransitions.Load(),
		ARQRetransSuppressed:        m.ARQRetransSuppressed.Load(),
		ALEStateTransitions:         m.ALEStateTransitions.Load(),
		TXOppWaits:                  m.TXOppWaits.Load(),
		RateUpdates:                 m.RateUpdates.Load(),
		ActiveSessions:              m.ActiveSessions.Load(),
		RejectedSessions:            m.RejectedSessions.Load(),
		CurrentBufferBytes:          m.CurrentBufferBytes.Load(),
	}
}
