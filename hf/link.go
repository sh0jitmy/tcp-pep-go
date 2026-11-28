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

// ARQState represents the lower-layer (e.g., STANAG 5066) ARQ state (REQ-LNK-02).
type ARQState string

const (
	ARQIdle           ARQState = "idle"
	ARQInFlight       ARQState = "in_flight"
	ARQRetransmitting ARQState = "retransmitting"
	ARQAckPending     ARQState = "ack_pending"
)

// DuplexState represents the HF radio half-duplex transceiver state (REQ-LNK-03).
type DuplexState string

const (
	DuplexFull       DuplexState = "full"
	DuplexTX         DuplexState = "tx"
	DuplexRX         DuplexState = "rx"
	DuplexTurnaround DuplexState = "turnaround"
)

// ALEState represents the 3G/4G ALE (Automatic Link Establishment) state (REQ-LNK-04).
type ALEState string

const (
	ALELinked       ALEState = "linked"
	ALEScanning     ALEState = "scanning"
	ALECalling      ALEState = "calling"
	ALESwitching    ALEState = "switching"
	ALEDisconnected ALEState = "disconnected"
)

// LinkState holds a snapshot of the current HF lower-layer link status.
type LinkState struct {
	EffectiveBps     int         `json:"effective_bps"`
	Modulation       string      `json:"modulation"`
	SNR              float64     `json:"snr_db"`
	ARQState         ARQState    `json:"arq_state"`
	ARQInFlight      int         `json:"arq_in_flight"`
	ARQMaxWindow     int         `json:"arq_max_window"`
	HalfDuplex       bool        `json:"half_duplex"`
	DuplexState      DuplexState `json:"duplex_state"`
	TXOppBudgetBytes int         `json:"tx_opp_budget_bytes"`
	TXOppUntil       time.Time   `json:"tx_opp_until"`
	ALEState         ALEState    `json:"ale_state"`
	ALEChannel       string      `json:"ale_channel"`
	UpdatedAt        time.Time   `json:"updated_at"`
}

// LinkController manages dynamic HF link rate, ARQ coordination, half-duplex TX opportunities,
// and 3G/4G ALE link switching events (REQ-LNK-01..04).
type LinkController struct {
	mu          sync.RWMutex
	state       LinkState
	metrics     *Metrics
	notifyCh    chan struct{}
	onALERelink func(channel string)
}

// NewLinkController creates a LinkController initialized from LinkConfig.
func NewLinkController(cfg LinkConfig, metrics *Metrics) *LinkController {
	duplex := DuplexFull
	if cfg.HalfDuplex {
		duplex = DuplexTX
	}
	return &LinkController{
		state: LinkState{
			EffectiveBps: cfg.InitialBps,
			Modulation:   "STANAG-4539",
			ARQState:     ARQIdle,
			HalfDuplex:   cfg.HalfDuplex,
			DuplexState:  duplex,
			ALEState:     ALELinked,
			ALEChannel:   "CH-01",
			UpdatedAt:    time.Now(),
		},
		metrics:  metrics,
		notifyCh: make(chan struct{}, 1),
	}
}

// SetALERelinkCallback registers a callback invoked when ALE transitions back to ALELinked.
func (lc *LinkController) SetALERelinkCallback(fn func(channel string)) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.onALERelink = fn
}

// NotifyCh returns a channel signaled whenever link state changes.
func (lc *LinkController) NotifyCh() <-chan struct{} {
	return lc.notifyCh
}

func (lc *LinkController) signal() {
	select {
	case lc.notifyCh <- struct{}{}:
	default:
	}
}

// Snapshot returns a thread-safe copy of the current LinkState.
func (lc *LinkController) Snapshot() LinkState {
	lc.mu.RLock()
	defer lc.mu.RUnlock()
	return lc.state
}

// UpdateRate dynamically updates effective link bitrate and modem waveform quality (REQ-LNK-01).
func (lc *LinkController) UpdateRate(bps int, modulation string, snr float64) {
	lc.mu.Lock()
	lc.state.EffectiveBps = bps
	if modulation != "" {
		lc.state.Modulation = modulation
	}
	lc.state.SNR = snr
	lc.state.UpdatedAt = time.Now()
	lc.mu.Unlock()

	if lc.metrics != nil {
		lc.metrics.RateUpdates.Add(1)
	}
	lc.signal()
}

// SetARQState updates the lower-layer ARQ status (REQ-LNK-02).
func (lc *LinkController) SetARQState(state ARQState, inFlight, maxWindow int) {
	lc.mu.Lock()
	changed := lc.state.ARQState != state
	lc.state.ARQState = state
	lc.state.ARQInFlight = inFlight
	if maxWindow >= 0 {
		lc.state.ARQMaxWindow = maxWindow
	}
	lc.state.UpdatedAt = time.Now()
	lc.mu.Unlock()

	if changed && lc.metrics != nil {
		lc.metrics.ARQStateTransitions.Add(1)
	}
	lc.signal()
}

// SetDuplexState updates the half-duplex radio TX/RX state and optional TX opportunity budget (REQ-LNK-03).
func (lc *LinkController) SetDuplexState(state DuplexState, txOppBytes int, txOppDuration time.Duration) {
	lc.mu.Lock()
	lc.state.HalfDuplex = state != DuplexFull
	lc.state.DuplexState = state
	lc.state.TXOppBudgetBytes = txOppBytes
	if txOppDuration > 0 {
		lc.state.TXOppUntil = time.Now().Add(txOppDuration)
	} else {
		lc.state.TXOppUntil = time.Time{}
	}
	lc.state.UpdatedAt = time.Now()
	lc.mu.Unlock()
	lc.signal()
}

// GrantTXOpportunity explicitly grants a half-duplex TX opportunity with byte and/or time limits (REQ-LNK-03).
func (lc *LinkController) GrantTXOpportunity(bytes int, duration time.Duration) {
	lc.SetDuplexState(DuplexTX, bytes, duration)
}

// SetALEState updates the 3G/4G ALE link state and channel identifier (REQ-LNK-04).
func (lc *LinkController) SetALEState(state ALEState, channel string) {
	lc.mu.Lock()
	prev := lc.state.ALEState
	changed := prev != state || (channel != "" && lc.state.ALEChannel != channel)
	lc.state.ALEState = state
	if channel != "" {
		lc.state.ALEChannel = channel
	}
	lc.state.UpdatedAt = time.Now()
	cb := lc.onALERelink
	ch := lc.state.ALEChannel
	lc.mu.Unlock()

	if changed && lc.metrics != nil {
		lc.metrics.ALEStateTransitions.Add(1)
	}
	if prev != ALELinked && state == ALELinked && cb != nil {
		go cb(ch)
	}
	lc.signal()
}

// ShouldSuppressRetransmission reports whether upper-layer PEP retransmissions should be suppressed
// because lower-layer ARQ is actively handling retransmission/ACK or the radio cannot transmit (REQ-LNK-02/03/04).
func (lc *LinkController) ShouldSuppressRetransmission() bool {
	lc.mu.RLock()
	defer lc.mu.RUnlock()

	if lc.state.ARQState == ARQRetransmitting || lc.state.ARQState == ARQAckPending {
		return true
	}
	if lc.state.ALEState != ALELinked {
		return true
	}
	if lc.state.HalfDuplex && lc.state.DuplexState != DuplexTX {
		return true
	}
	return false
}

// IsTimerPaused reports whether upper-layer protocol timers (LQR/NAK/handshake) should pause
// to avoid spurious timeouts during half-duplex RX/Turnaround or ALE channel switching (REQ-LNK-03/04).
func (lc *LinkController) IsTimerPaused() bool {
	lc.mu.RLock()
	defer lc.mu.RUnlock()

	if lc.state.ALEState != ALELinked {
		return true
	}
	if lc.state.HalfDuplex && lc.state.DuplexState != DuplexTX {
		return true
	}
	if lc.state.ARQState == ARQRetransmitting {
		return true
	}
	return false
}

// CanTransmit checks whether the HF link can currently accept a frame of size frameBytes.
// Returns (allowed, reason, effectiveBps).
func (lc *LinkController) CanTransmit(frameBytes int, now time.Time) (bool, string, int) {
	lc.mu.RLock()
	defer lc.mu.RUnlock()

	if lc.state.ALEState != ALELinked {
		return false, "ale_" + string(lc.state.ALEState), lc.state.EffectiveBps
	}
	if lc.state.HalfDuplex {
		if lc.state.DuplexState != DuplexTX {
			return false, "duplex_" + string(lc.state.DuplexState), lc.state.EffectiveBps
		}
		if !lc.state.TXOppUntil.IsZero() && now.After(lc.state.TXOppUntil) {
			return false, "tx_opp_expired", lc.state.EffectiveBps
		}
		if lc.state.TXOppBudgetBytes > 0 && frameBytes > lc.state.TXOppBudgetBytes {
			return false, "tx_opp_budget_exhausted", lc.state.EffectiveBps
		}
	}
	if lc.state.ARQState == ARQRetransmitting {
		return false, "arq_retransmitting", lc.state.EffectiveBps
	}
	if lc.state.ARQMaxWindow > 0 && lc.state.ARQInFlight >= lc.state.ARQMaxWindow {
		return false, "arq_window_full", lc.state.EffectiveBps
	}
	return true, "", lc.state.EffectiveBps
}

// ConsumeTXBudget deducts transmitted frame bytes from the active half-duplex TX opportunity budget.
func (lc *LinkController) ConsumeTXBudget(frameBytes int) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if lc.state.HalfDuplex && lc.state.TXOppBudgetBytes > 0 {
		lc.state.TXOppBudgetBytes -= frameBytes
		if lc.state.TXOppBudgetBytes <= 0 {
			lc.state.TXOppBudgetBytes = 0
			lc.state.DuplexState = DuplexTurnaround
		}
	}
}
