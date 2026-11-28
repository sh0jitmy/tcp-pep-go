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
	"context"
	"sync"
	"time"
)

// QueuedFrame represents a single HF wire frame queued for prioritized, link-aware transmission.
type QueuedFrame struct {
	StreamID   uint16
	Priority   Priority
	Data       []byte
	EnqueuedAt time.Time
	Deadline   time.Time
	IsRetrans  bool
	SendFn     func([]byte) error
}

// Scheduler implements multi-priority strict-preemptive queuing, TTL expiration discard,
// freshness/priority overflow dropping, and dynamic HF link-aware pacing (REQ-QOS-01..03, REQ-LNK-01..04, REQ-RES-01).
type Scheduler struct {
	mu             sync.Mutex
	queues         [NumPriorityClasses][]*QueuedFrame
	classBytes     [NumPriorityClasses]int64
	totalBytes     int64
	classCfg       [NumPriorityClasses]ClassQoSConfig
	maxTotalBytes  int64
	link           *LinkController
	metrics        *Metrics
	wakeCh         chan struct{}
	stopped        bool
	lastTxPriority Priority
	hasLastTx      bool
	nowFn          func() time.Time
}

// NewScheduler creates a new QoS and link-aware HF transmission Scheduler.
func NewScheduler(cfg Config, link *LinkController, metrics *Metrics) *Scheduler {
	maxTotal := cfg.Resources.MaxTotalBufferBytes
	if maxTotal <= 0 {
		maxTotal = 2 * 1024 * 1024
	}
	return &Scheduler{
		classCfg:      cfg.QoS,
		maxTotalBytes: maxTotal,
		link:          link,
		metrics:       metrics,
		wakeCh:        make(chan struct{}, 1),
		nowFn:         time.Now,
	}
}

func (s *Scheduler) signal() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

// Enqueue adds a frame to the appropriate priority queue, applying TTL expiry sweeps
// and priority/freshness-based overflow drop policies (REQ-QOS-01..03, REQ-RES-01).
// Returns true if enqueued, false if dropped due to overflow, expiration, or ARQ suppression.
func (s *Scheduler) Enqueue(frame *QueuedFrame) bool {
	if frame == nil || len(frame.Data) == 0 {
		return false
	}

	prio := frame.Priority
	if int(prio) >= NumPriorityClasses {
		prio = PriorityNormal
		frame.Priority = prio
	}

	// Suppress duplicate upper-layer retransmissions while lower-layer ARQ is active (REQ-LNK-02).
	if frame.IsRetrans && s.link != nil && s.link.ShouldSuppressRetransmission() {
		if s.metrics != nil {
			s.metrics.ARQRetransSuppressed.Add(1)
		}
		return false
	}

	now := s.nowFn()
	if frame.EnqueuedAt.IsZero() {
		frame.EnqueuedAt = now
	}
	if frame.Deadline.IsZero() {
		ttl := s.classCfg[prio].TTL
		if ttl > 0 {
			frame.Deadline = frame.EnqueuedAt.Add(ttl)
		}
	}

	// Immediately drop if already expired.
	if !frame.Deadline.IsZero() && now.After(frame.Deadline) {
		s.recordTTLDrop(prio, len(frame.Data))
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.stopped {
		return false
	}

	// 1. Purge any expired items first to free buffer space before dropping fresh items.
	s.purgeExpiredLocked(now)

	frameBytes := int64(len(frame.Data))
	cCfg := s.classCfg[prio]

	// Reject frame if it alone exceeds class or global byte limits.
	if (cCfg.MaxBytes > 0 && frameBytes > cCfg.MaxBytes) || frameBytes > s.maxTotalBytes {
		s.recordOverflowDrop(prio, len(frame.Data))
		return false
	}

	// 2. Enforce per-class packet and byte limits by dropping oldest item in the same class (freshness policy).
	for (cCfg.MaxPackets > 0 && len(s.queues[prio]) >= cCfg.MaxPackets) ||
		(cCfg.MaxBytes > 0 && s.classBytes[prio]+frameBytes > cCfg.MaxBytes) {
		if !s.dropOldestLocked(prio) {
			break
		}
	}

	// 3. Enforce global memory cap (REQ-RES-01 & REQ-QOS-03):
	// First evict oldest items from lower-priority classes; if still full, evict oldest in same class;
	// if only higher-priority items remain, drop the incoming lower-priority frame.
	for s.totalBytes+frameBytes > s.maxTotalBytes {
		dropped := false
		for p := Priority(NumPriorityClasses - 1); p > prio; p-- {
			if s.dropOldestLocked(p) {
				dropped = true
				break
			}
		}
		if dropped {
			continue
		}
		if s.dropOldestLocked(prio) {
			continue
		}
		// Cannot evict higher-priority frames: drop incoming frame.
		s.recordOverflowDrop(prio, len(frame.Data))
		return false
	}

	s.queues[prio] = append(s.queues[prio], frame)
	s.classBytes[prio] += frameBytes
	s.totalBytes += frameBytes
	if s.metrics != nil {
		s.metrics.CurrentBufferBytes.Store(s.totalBytes)
	}

	s.signal()
	return true
}

func (s *Scheduler) dropOldestLocked(prio Priority) bool {
	q := s.queues[prio]
	if len(q) == 0 {
		return false
	}
	victim := q[0]
	s.queues[prio] = q[1:]
	sz := int64(len(victim.Data))
	s.classBytes[prio] -= sz
	s.totalBytes -= sz
	if s.metrics != nil {
		s.metrics.CurrentBufferBytes.Store(s.totalBytes)
	}
	s.recordOverflowDrop(prio, len(victim.Data))
	return true
}

func (s *Scheduler) purgeExpiredLocked(now time.Time) {
	for p := 0; p < NumPriorityClasses; p++ {
		q := s.queues[p]
		if len(q) == 0 {
			continue
		}
		kept := q[:0]
		for _, item := range q {
			if !item.Deadline.IsZero() && now.After(item.Deadline) {
				sz := int64(len(item.Data))
				s.classBytes[p] -= sz
				s.totalBytes -= sz
				s.recordTTLDrop(Priority(p), len(item.Data))
			} else {
				kept = append(kept, item)
			}
		}
		s.queues[p] = kept
	}
	if s.metrics != nil {
		s.metrics.CurrentBufferBytes.Store(s.totalBytes)
	}
}

func (s *Scheduler) recordTTLDrop(prio Priority, nBytes int) {
	if s.metrics == nil {
		return
	}
	s.metrics.TTLDroppedPackets.Add(1)
	//nolint:gosec
	s.metrics.TTLDroppedBytes.Add(uint64(nBytes))
	s.metrics.ClassTTLDrops[prio].Add(1)
}

func (s *Scheduler) recordOverflowDrop(prio Priority, nBytes int) {
	if s.metrics == nil {
		return
	}
	s.metrics.OverflowDroppedPackets.Add(1)
	//nolint:gosec
	s.metrics.OverflowDroppedBytes.Add(uint64(nBytes))
	s.metrics.ClassOverflowDrops[prio].Add(1)
}

// QueueLen returns total queued frames across all priority classes.
func (s *Scheduler) QueueLen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for p := 0; p < NumPriorityClasses; p++ {
		total += len(s.queues[p])
	}
	return total
}

// StreamQueueLen returns queued frames for a specific StreamID.
func (s *Scheduler) StreamQueueLen(streamID uint16) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for p := 0; p < NumPriorityClasses; p++ {
		for _, item := range s.queues[p] {
			if item.StreamID == streamID {
				total++
			}
		}
	}
	return total
}

// ClassQueueLen returns queued frames for a specific priority class.
func (s *Scheduler) ClassQueueLen(prio Priority) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queues[prio])
}

// TotalBytes returns the current total bytes buffered across all priority queues.
func (s *Scheduler) TotalBytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.totalBytes
}

// PurgeExpired explicitly sweeps and drops TTL-expired frames across all queues.
func (s *Scheduler) PurgeExpired() {
	s.mu.Lock()
	s.purgeExpiredLocked(s.nowFn())
	s.mu.Unlock()
}

// Stop halts the scheduler.
func (s *Scheduler) Stop() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.signal()
}

// peekHighestLocked inspects the next non-expired highest-priority frame without removing it.
func (s *Scheduler) peekHighestLocked(now time.Time) (*QueuedFrame, Priority) {
	s.purgeExpiredLocked(now)
	for p := 0; p < NumPriorityClasses; p++ {
		if len(s.queues[p]) > 0 {
			return s.queues[p][0], Priority(p)
		}
	}
	return nil, PriorityBulk
}

// dequeueHighestLocked pops the highest-priority non-expired frame and detects preemption.
func (s *Scheduler) dequeueHighestLocked(now time.Time) *QueuedFrame {
	s.purgeExpiredLocked(now)
	for p := 0; p < NumPriorityClasses; p++ {
		if len(s.queues[p]) == 0 {
			continue
		}
		frame := s.queues[p][0]
		s.queues[p] = s.queues[p][1:]
		sz := int64(len(frame.Data))
		s.classBytes[p] -= sz
		s.totalBytes -= sz
		if s.metrics != nil {
			s.metrics.CurrentBufferBytes.Store(s.totalBytes)
		}

		// Detect preemption: a higher-priority frame interrupts an active lower-priority backlog.
		curPrio := Priority(p)
		if s.hasLastTx && curPrio < s.lastTxPriority && len(s.queues[s.lastTxPriority]) > 0 {
			if s.metrics != nil {
				s.metrics.PreemptionCount.Add(1)
			}
		}
		s.lastTxPriority = curPrio
		s.hasLastTx = true
		return frame
	}
	return nil
}

// Run executes the link-aware, preemptive transmission scheduling loop until ctx is canceled or Stop is called.
func (s *Scheduler) Run(ctx context.Context) {
	var nextTxAllowed time.Time
	var linkNotify <-chan struct{}
	if s.link != nil {
		linkNotify = s.link.NotifyCh()
	}

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		now := s.nowFn()

		s.mu.Lock()
		if s.stopped {
			s.mu.Unlock()
			return
		}
		peeked, _ := s.peekHighestLocked(now)
		s.mu.Unlock()

		if peeked == nil {
			select {
			case <-ctx.Done():
				return
			case <-s.wakeCh:
			case <-linkNotify:
			}
			continue
		}

		// Check lower-layer link gate (ALE, Half-Duplex TX Opp, ARQ window/retrans)
		effectiveBps := 0
		if s.link != nil {
			allowed, _, bps := s.link.CanTransmit(len(peeked.Data), now)
			effectiveBps = bps
			if !allowed {
				if s.metrics != nil {
					s.metrics.TXOppWaits.Add(1)
				}
				timer := time.NewTimer(20 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-linkNotify:
					timer.Stop()
				case <-s.wakeCh:
					timer.Stop()
				case <-timer.C:
				}
				continue
			}
		}

		// Rate pacing based on dynamic effective bitrate (REQ-LNK-01)
		if effectiveBps > 0 && now.Before(nextTxAllowed) {
			waitDur := nextTxAllowed.Sub(now)
			timer := time.NewTimer(waitDur)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-linkNotify:
				// Link rate or state changed; re-evaluate immediately.
				timer.Stop()
				nextTxAllowed = time.Time{}
				continue
			case <-timer.C:
			}
		}

		// Dequeue the highest-priority valid frame right before sending so newly arrived P0/P1
		// frames can preempt a queued P2/P3 frame right up to the moment of transmission!
		txNow := s.nowFn()
		s.mu.Lock()
		frame := s.dequeueHighestLocked(txNow)
		s.mu.Unlock()
		if frame == nil {
			continue
		}

		// Double-check ARQ suppression for retransmissions right before transmit.
		if frame.IsRetrans && s.link != nil && s.link.ShouldSuppressRetransmission() {
			if s.metrics != nil {
				s.metrics.ARQRetransSuppressed.Add(1)
			}
			continue
		}

		if frame.SendFn != nil {
			_ = frame.SendFn(frame.Data)
		}
		if s.metrics != nil {
			s.metrics.HFTxFrames.Add(1)
			s.metrics.HFTxBytes.Add(uint64(len(frame.Data)))
		}
		if s.link != nil {
			s.link.ConsumeTXBudget(len(frame.Data))
			st := s.link.Snapshot()
			effectiveBps = st.EffectiveBps
		}

		if effectiveBps > 0 {
			txSec := float64(len(frame.Data)*8) / float64(effectiveBps)
			txDur := time.Duration(txSec * float64(time.Second))
			nextTxAllowed = s.nowFn().Add(txDur)
		} else {
			nextTxAllowed = time.Time{}
		}
	}
}
