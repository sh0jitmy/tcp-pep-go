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
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestREQ_TRN_03_04_ContextAndResync verifies header context compression registration,
// epoch mismatch detection, and resynchronization recovery.
func TestREQ_TRN_03_04_ContextAndResync(t *testing.T) {
	cfg := DefaultConfig()
	m := NewMetrics()
	ct := NewContextTable(m)
	comp := NewAdaptiveCompressor(cfg.Compression, m)

	entry := ct.Register(ContextEntry{
		StreamID:          7,
		Epoch:             1,
		OrigDst:           "192.168.10.5:9000",
		Priority:          PriorityPositionStatus,
		Boundary:          BoundaryRed,
		EnableCompression: true,
		EnableDelta:       true,
	})
	if entry.Epoch != 1 {
		t.Fatalf("expected epoch 1, got %d", entry.Epoch)
	}

	txPipe := NewStreamPipeline(7, cfg, BoundaryRed, true, true, comp, ct, m)
	rxTable := NewContextTable(m)
	rxTable.ApplySync(7, entry.Epoch, entry.EncodeFlags(), entry.OrigDst)
	rxPipe := NewStreamPipeline(7, cfg, BoundaryRed, true, true, comp, rxTable, m)

	// Normal encode/decode succeeds
	msg1 := []byte(`{"unit":"ALPHA-1","lat":35.681236,"lon":139.767125,"alt":42,"seq":1,"status":"OPERATIONAL"}`)
	env1 := txPipe.Encode(msg1, false)
	recs, err := rxPipe.Decode(env1)
	if err != nil {
		t.Fatalf("expected decode success, got %v", err)
	}
	if len(recs) != 1 || !bytes.Equal(recs[0], msg1) {
		t.Fatalf("decoded payload mismatch")
	}

	// Simulate epoch desynchronization on receiver (e.g. after packet loss / peer reset)
	rxTable.RotateEpoch(7)
	msg2 := []byte(`{"unit":"ALPHA-1","lat":35.681299,"lon":139.767180,"alt":43,"seq":2,"status":"OPERATIONAL"}`)
	env2 := txPipe.Encode(msg2, false)
	if _, err := rxPipe.Decode(env2); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("expected ErrEpochMismatch, got %v", err)
	}

	// Perform resync: transmitter rotates epoch, resets delta state, syncs receiver
	ct.MarkResyncRequested(7)
	newEntry, ok := ct.RotateEpoch(7)
	if !ok {
		t.Fatalf("RotateEpoch failed")
	}
	txPipe.ResetState()
	rxTable.ApplySync(7, newEntry.Epoch, newEntry.EncodeFlags(), newEntry.OrigDst)
	rxPipe.ResetState()

	env3 := txPipe.Encode(msg2, false)
	recs3, err := rxPipe.Decode(env3)
	if err != nil {
		t.Fatalf("decode after resync failed: %v", err)
	}
	if !bytes.Equal(recs3[0], msg2) {
		t.Fatalf("post-resync payload mismatch")
	}

	snap := m.Snapshot()
	if snap.ContextResyncRequests < 1 || snap.ContextResyncComplete < 2 {
		t.Errorf("expected resync counters incremented, got req=%d complete=%d",
			snap.ContextResyncRequests, snap.ContextResyncComplete)
	}
}

// TestREQ_PLD_01_Coalescing verifies small-packet aggregation by MaxBytes and MaxHoldTime.
func TestREQ_PLD_01_Coalescing(t *testing.T) {
	m := NewMetrics()
	var mu sync.Mutex
	var batches []CoalescedBatch

	c := NewCoalescer(CoalesceConfig{
		Enabled:     true,
		MaxBytes:    120,
		MaxHoldTime: 30 * time.Millisecond,
	}, m, func(b CoalescedBatch) {
		mu.Lock()
		batches = append(batches, b)
		mu.Unlock()
	})
	defer c.Close()

	// Add 5 small 20-byte messages (5 * 22 = 110 <= 120, 6th triggers size flush)
	for i := 0; i < 6; i++ {
		c.Add([]byte(fmt.Sprintf("POS:%02d,35.68,139.76", i)))
	}

	// Wait for hold timer to flush the remaining 1 record
	time.Sleep(60 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(batches) != 2 {
		t.Fatalf("expected 2 flushed batches (size flush + hold flush), got %d", len(batches))
	}
	if !batches[0].Coalesced || batches[0].RecordCount != 5 {
		t.Fatalf("expected first batch to coalesce 5 records, got coalesced=%v count=%d",
			batches[0].Coalesced, batches[0].RecordCount)
	}
	unpacked, err := UnpackCoalesced(batches[0].Payload)
	if err != nil {
		t.Fatalf("UnpackCoalesced failed: %v", err)
	}
	if len(unpacked) != 5 || string(unpacked[0]) != "POS:00,35.68,139.76" || string(unpacked[4]) != "POS:04,35.68,139.76" {
		t.Fatalf("unpacked records mismatch: %q", unpacked)
	}
	if snap := m.Snapshot(); snap.CoalescingRatio < 2.5 {
		t.Errorf("expected coalescing ratio >= 2.5, got %.2f", snap.CoalescingRatio)
	}
}

// TestREQ_PLD_02_AdaptiveCompression verifies adaptive compression and uncompressed bypass paths.
func TestREQ_PLD_02_AdaptiveCompression(t *testing.T) {
	m := NewMetrics()
	comp := NewAdaptiveCompressor(CompressionConfig{
		Enabled:      true,
		MinSize:      48,
		MinGainRatio: 0.10,
		Level:        6,
	}, m)

	// 1. Compressible structured text -> compressed
	text := []byte(strings.Repeat(`{"node":"HF-STATION-01","status":"OK","freq_khz":7050.5,"snr":14.2}`+"\n", 8))
	out, compressed := comp.Compress(text, false)
	if !compressed {
		t.Fatalf("expected structured text to be compressed")
	}
	if len(out) >= len(text)/2 {
		t.Errorf("expected >50%% compression on structured text, got %d -> %d", len(text), len(out))
	}
	inflated, err := Decompress(out, 64*1024)
	if err != nil || !bytes.Equal(inflated, text) {
		t.Fatalf("decompress failed or mismatch: %v", err)
	}

	// 2. Small payload -> skipped
	_, compressed = comp.Compress([]byte("tiny"), false)
	if compressed {
		t.Fatalf("expected small payload to skip compression")
	}

	// 3. Random incompressible data -> low gain bypass
	rnd := make([]byte, 512)
	if _, err := rand.Read(rnd); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	outRnd, compressed := comp.Compress(rnd, false)
	if compressed || !bytes.Equal(outRnd, rnd) {
		t.Fatalf("expected incompressible random data to take uncompressed path")
	}

	// 4. Encrypted bypass -> skipped without compressing
	_, compressed = comp.Compress(text, true)
	if compressed {
		t.Fatalf("expected encrypted bypass to skip compression")
	}

	snap := m.Snapshot()
	if snap.CompressionApplied != 1 || snap.CompressionSkippedSmall != 1 ||
		snap.CompressionSkippedLowGain != 1 || snap.CompressionSkippedEncrypted != 1 {
		t.Errorf("unexpected compression counters: %+v", snap)
	}
}

// TestREQ_PLD_03_DeltaTransfer verifies delta compression on periodic updates and desync handling.
func TestREQ_PLD_03_DeltaTransfer(t *testing.T) {
	m := NewMetrics()
	cfg := DeltaConfig{Enabled: true, MinSize: 32, MaxDeltaRatio: 0.75, MaxStateBytes: 4096}
	tx := NewDeltaCodec(cfg, m)
	rx := NewDeltaCodec(cfg, m)

	// Periodic telemetry messages where seq rolls from 99 -> 100 (length shift) and coords shift slightly
	p1 := []byte(`{"type":"COT_POS","uid":"SHIP-42","time":"2026-11-28T10:00:00Z","lat":35.68120,"lon":139.76710,"hdg":182,"spd":12.4,"seq":99,"fuel":88,"status":"NOMINAL_PATROL_ROUTE_A"}`)
	p2 := []byte(`{"type":"COT_POS","uid":"SHIP-42","time":"2026-11-28T10:00:05Z","lat":35.68125,"lon":139.76714,"hdg":183,"spd":12.4,"seq":100,"fuel":88,"status":"NOMINAL_PATROL_ROUTE_A"}`)

	enc1, isDelta1, ref1 := tx.Encode(p1, false)
	if isDelta1 {
		t.Fatalf("first packet must be full frame")
	}
	dec1, err := rx.Decode(enc1, isDelta1, ref1)
	if err != nil || !bytes.Equal(dec1, p1) {
		t.Fatalf("first decode failed: %v", err)
	}

	enc2, isDelta2, ref2 := tx.Encode(p2, false)
	if !isDelta2 {
		t.Fatalf("second periodic packet should use delta encoding")
	}
	ratio := float64(len(enc2)) / float64(len(p2))
	if ratio > 0.35 {
		t.Errorf("expected delta size <= 35%% of original, got %d/%d (%.1f%%)", len(enc2), len(p2), ratio*100)
	}
	dec2, err := rx.Decode(enc2, isDelta2, ref2)
	if err != nil || !bytes.Equal(dec2, p2) {
		t.Fatalf("delta decode mismatch: err=%v got=%q", err, dec2)
	}

	// Simulate desync (drop packet 3 so receiver misses ref3)
	p3 := []byte(`{"type":"COT_POS","uid":"SHIP-42","time":"2026-11-28T10:00:10Z","lat":35.68130,"lon":139.76719,"hdg":184,"spd":12.5,"seq":101,"fuel":87,"status":"NOMINAL_PATROL_ROUTE_A"}`)
	p4 := []byte(`{"type":"COT_POS","uid":"SHIP-42","time":"2026-11-28T10:00:15Z","lat":35.68135,"lon":139.76723,"hdg":184,"spd":12.5,"seq":102,"fuel":87,"status":"NOMINAL_PATROL_ROUTE_A"}`)
	_, _, _ = tx.Encode(p3, false) // dropped on link
	enc4, isDelta4, ref4 := tx.Encode(p4, false)
	if _, err := rx.Decode(enc4, isDelta4, ref4); !errors.Is(err, ErrDeltaDesync) {
		t.Fatalf("expected ErrDeltaDesync on missing reference, got %v", err)
	}
}

// TestREQ_PLD_04_LocalCache verifies surrogate responses, TTL expiration, bounded memory, and BLACK bypass.
func TestREQ_PLD_04_LocalCache(t *testing.T) {
	m := NewMetrics()
	lc := NewLocalCache(CacheConfig{Enabled: true, DefaultTTL: 5 * time.Second, MaxBytes: 64}, m)

	now := time.Now()
	req := []byte("GET /status HTTP/1.1\r\n\r\n")
	resp := []byte("HTTP/1.1 200 OK\r\n\r\nSTATUS=GREEN")

	if _, hit := lc.Lookup("10.0.0.1:80", req, false, now); hit {
		t.Fatalf("expected initial cache miss")
	}

	lc.Store("10.0.0.1:80", req, resp, 5*time.Second, false, now)

	// Hit within TTL
	got, hit := lc.Lookup("10.0.0.1:80", req, false, now.Add(2*time.Second))
	if !hit || !bytes.Equal(got, resp) {
		t.Fatalf("expected cache hit with matching response")
	}

	// Bypass when encrypted (REQ-SEC-01)
	if _, hit := lc.Lookup("10.0.0.1:80", req, true, now.Add(2*time.Second)); hit {
		t.Fatalf("expected cache bypass for encrypted traffic")
	}

	// Expired after TTL
	if _, hit := lc.Lookup("10.0.0.1:80", req, false, now.Add(6*time.Second)); hit {
		t.Fatalf("expected cache miss after TTL expiry")
	}

	// Bounded memory eviction (REQ-RES-01)
	lc.Store("dst", []byte("r1"), bytes.Repeat([]byte("A"), 40), 10*time.Second, false, now)
	lc.Store("dst", []byte("r2"), bytes.Repeat([]byte("B"), 40), 10*time.Second, false, now)
	if lc.CurrentBytes() > 64 {
		t.Fatalf("cache exceeded MaxBytes cap: %d > 64", lc.CurrentBytes())
	}
}

// TestREQ_SEC_01_SecurityBoundary verifies BLACK boundary and ciphertext auto-detection.
func TestREQ_SEC_01_SecurityBoundary(t *testing.T) {
	plain := []byte("GET /telemetry HTTP/1.1\r\nHost: hf.local\r\n\r\n")

	// BLACK boundary always bypasses
	if bypass, reason := ShouldBypassInspection(BoundaryBlack, BoundaryRed, true, 7.5, plain); !bypass || reason != "black_boundary" {
		t.Fatalf("expected black_boundary bypass, got (%v, %s)", bypass, reason)
	}

	// RED boundary allows plaintext
	if bypass, _ := ShouldBypassInspection(BoundaryRed, BoundaryRed, true, 7.5, plain); bypass {
		t.Fatalf("expected plaintext to be inspected in RED boundary")
	}

	// TLS record auto-detected in RED boundary
	tlsClientHello := []byte{0x16, 0x03, 0x01, 0x00, 0x50, 0x01, 0x00, 0x00}
	if bypass, reason := ShouldBypassInspection(BoundaryRed, BoundaryRed, true, 7.5, tlsClientHello); !bypass || reason != "tls_record" {
		t.Fatalf("expected tls_record bypass, got (%v, %s)", bypass, reason)
	}

	// High-entropy random ciphertext auto-detected
	cipher := make([]byte, 256)
	if _, err := rand.Read(cipher); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	if bypass, reason := ShouldBypassInspection(BoundaryRed, BoundaryRed, true, 7.0, cipher); !bypass || reason != "high_entropy" {
		t.Fatalf("expected high_entropy bypass, got (%v, %s)", bypass, reason)
	}
}

// TestREQ_QOS_01_02_03_PriorityPreemptionTTLOverflow verifies strict priority preemption,
// stale TTL discarding, and priority/freshness overflow drop policies.
func TestREQ_QOS_01_02_03_PriorityPreemptionTTLOverflow(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Link.InitialBps = 0 // Immediate pacing for deterministic order verification
	cfg.Resources.MaxTotalBufferBytes = 300
	cfg.QoS[PriorityBulk] = ClassQoSConfig{TTL: 10 * time.Second, MaxPackets: 10, MaxBytes: 300}
	cfg.QoS[PriorityPositionStatus] = ClassQoSConfig{TTL: 50 * time.Millisecond, MaxPackets: 10, MaxBytes: 300}
	cfg.QoS[PriorityControlEmergency] = ClassQoSConfig{TTL: 10 * time.Second, MaxPackets: 10, MaxBytes: 300}

	m := NewMetrics()
	link := NewLinkController(cfg.Link, m)
	sched := NewScheduler(cfg, link, m)

	// 1. Overflow policy: fill 300B buffer with three 100B Bulk frames, then enqueue a 100B Emergency frame.
	// Bulk oldest frame must be evicted so Emergency succeeds and total bytes <= 300.
	sched.Enqueue(&QueuedFrame{Priority: PriorityBulk, Data: bytes.Repeat([]byte("1"), 100)})
	sched.Enqueue(&QueuedFrame{Priority: PriorityBulk, Data: bytes.Repeat([]byte("2"), 100)})
	sched.Enqueue(&QueuedFrame{Priority: PriorityBulk, Data: bytes.Repeat([]byte("3"), 100)})
	if !sched.Enqueue(&QueuedFrame{Priority: PriorityControlEmergency, Data: bytes.Repeat([]byte("E"), 100)}) {
		t.Fatalf("expected P0 frame to evict oldest P3 frame on global buffer overflow")
	}
	if sched.TotalBytes() > 300 {
		t.Fatalf("buffer limit violated: %d > 300", sched.TotalBytes())
	}
	if sched.ClassQueueLen(PriorityBulk) != 2 || sched.ClassQueueLen(PriorityControlEmergency) != 1 {
		t.Fatalf("unexpected queue lengths: P3=%d P0=%d", sched.ClassQueueLen(PriorityBulk), sched.ClassQueueLen(PriorityControlEmergency))
	}

	// 2. TTL expiry: enqueue a short-TTL position frame and let it expire before dequeue
	now := time.Now()
	sched.nowFn = func() time.Time { return now }
	sched.Enqueue(&QueuedFrame{
		Priority:   PriorityPositionStatus,
		Data:       []byte("STALE-POS"),
		EnqueuedAt: now,
		Deadline:   now.Add(20 * time.Millisecond),
	})
	now = now.Add(50 * time.Millisecond)
	sched.PurgeExpired()
	if sched.ClassQueueLen(PriorityPositionStatus) != 0 {
		t.Fatalf("expected expired P1 frame to be purged")
	}

	// 3. Preemption: ensure 2 Bulk frames are queued, dequeue one Bulk frame (setting lastTxPriority=Bulk),
	// then enqueue an URGENT P0 frame while a Bulk frame still waits -> next dequeue must preempt Bulk.
	sched.Enqueue(&QueuedFrame{Priority: PriorityBulk, Data: bytes.Repeat([]byte("4"), 50)})
	sched.mu.Lock()
	f0 := sched.dequeueHighestLocked(now) // drains E
	f1 := sched.dequeueHighestLocked(now) // drains Bulk #3 (lastTxPriority=Bulk, Bulk #4 remains)
	sched.mu.Unlock()
	if f0 == nil || f0.Priority != PriorityControlEmergency {
		t.Fatalf("expected P0 first")
	}
	if f1 == nil || f1.Priority != PriorityBulk {
		t.Fatalf("expected P3 second")
	}
	sched.Enqueue(&QueuedFrame{Priority: PriorityControlEmergency, Data: []byte("URGENT")})
	sched.mu.Lock()
	f2 := sched.dequeueHighestLocked(now)
	sched.mu.Unlock()
	if f2 == nil || f2.Priority != PriorityControlEmergency || string(f2.Data) != "URGENT" {
		t.Fatalf("expected URGENT P0 to preempt remaining P3 frame")
	}

	snap := m.Snapshot()
	if snap.OverflowDroppedPackets == 0 || snap.TTLDroppedPackets == 0 || snap.PreemptionCount == 0 {
		t.Errorf("expected overflow/TTL/preemption counters > 0, got overflow=%d ttl=%d preempt=%d",
			snap.OverflowDroppedPackets, snap.TTLDroppedPackets, snap.PreemptionCount)
	}
}

// TestREQ_LNK_01_02_03_04_LinkARQHalfDuplexALE verifies rate adaptation, ARQ suppression,
// half-duplex TX opportunities, and 3G/4G ALE link switching.
func TestREQ_LNK_01_02_03_04_LinkARQHalfDuplexALE(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Link.InitialBps = 2400
	cfg.Link.HalfDuplex = true

	m := NewMetrics()
	link := NewLinkController(cfg.Link, m)
	sched := NewScheduler(cfg, link, m)

	// REQ-LNK-01: Dynamic rate update
	link.UpdateRate(600, "STANAG-4539-600", 6.5)
	if st := link.Snapshot(); st.EffectiveBps != 600 || st.Modulation != "STANAG-4539-600" {
		t.Fatalf("rate update failed: %+v", st)
	}

	// REQ-LNK-02: ARQ retransmission suppresses duplicate upper-layer retransmissions
	link.SetARQState(ARQRetransmitting, 2, 4)
	if !link.ShouldSuppressRetransmission() {
		t.Fatalf("expected retransmission suppression during ARQRetransmitting")
	}
	if sched.Enqueue(&QueuedFrame{Priority: PriorityNormal, Data: []byte("DUP"), IsRetrans: true}) {
		t.Fatalf("expected scheduler to suppress duplicate retransmission during ARQRetransmitting")
	}
	link.SetARQState(ARQIdle, 0, 4)

	// REQ-LNK-03: Half-duplex RX blocks transmit and pauses timers; TX Opp allows bounded burst
	link.SetDuplexState(DuplexRX, 0, 0)
	if allowed, _, _ := link.CanTransmit(50, time.Now()); allowed {
		t.Fatalf("expected TX blocked during DuplexRX")
	}
	if !link.IsTimerPaused() {
		t.Fatalf("expected timers paused during DuplexRX")
	}

	link.GrantTXOpportunity(100, 2*time.Second)
	if allowed, _, _ := link.CanTransmit(60, time.Now()); !allowed {
		t.Fatalf("expected TX allowed within TX Opp budget")
	}
	link.ConsumeTXBudget(60)
	if allowed, _, _ := link.CanTransmit(60, time.Now()); allowed {
		t.Fatalf("expected TX blocked when frame exceeds remaining TX Opp budget (40B)")
	}

	// REQ-LNK-04: 3G/4G ALE switching holds TX and resumes highest-priority first on relink
	link.SetDuplexState(DuplexFull, 0, 0)
	link.UpdateRate(1000000, "ALE-4G-FAST", 20.0)
	relinkCh := make(chan string, 1)
	link.SetALERelinkCallback(func(ch string) { relinkCh <- ch })

	link.SetALEState(ALESwitching, "CH-02")
	if allowed, _, _ := link.CanTransmit(20, time.Now()); allowed {
		t.Fatalf("expected TX held during ALESwitching")
	}

	var mu sync.Mutex
	var sentOrder []string
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sched.Run(ctx)

	sched.Enqueue(&QueuedFrame{
		Priority: PriorityBulk,
		Data:     []byte("BULK"),
		SendFn: func(b []byte) error {
			mu.Lock()
			sentOrder = append(sentOrder, string(b))
			mu.Unlock()
			return nil
		},
	})
	sched.Enqueue(&QueuedFrame{
		Priority: PriorityControlEmergency,
		Data:     []byte("CTRL"),
		SendFn: func(b []byte) error {
			mu.Lock()
			sentOrder = append(sentOrder, string(b))
			mu.Unlock()
			return nil
		},
	})

	// Ensure nothing is sent while ALE is switching
	time.Sleep(40 * time.Millisecond)
	mu.Lock()
	if len(sentOrder) != 0 {
		t.Fatalf("frames transmitted during ALE switching: %v", sentOrder)
	}
	mu.Unlock()

	// Re-establish ALE link -> CTRL must be sent before BULK
	link.SetALEState(ALELinked, "CH-02")
	select {
	case ch := <-relinkCh:
		if ch != "CH-02" {
			t.Errorf("expected relink channel CH-02, got %s", ch)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("timed out waiting for ALE relink callback")
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(sentOrder)
		mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sentOrder) != 2 || sentOrder[0] != "CTRL" || sentOrder[1] != "BULK" {
		t.Fatalf("expected priority resumption [CTRL BULK], got %v", sentOrder)
	}

	snap := m.Snapshot()
	if snap.ARQStateTransitions < 2 || snap.ARQRetransSuppressed < 1 || snap.ALEStateTransitions < 2 || snap.RateUpdates < 2 {
		t.Errorf("expected link/ARQ/ALE transition metrics recorded, got %+v", snap)
	}
}

// TestREQ_RES_01_SessionLimits verifies concurrent session limits.
func TestREQ_RES_01_SessionLimits(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Resources.MaxSessions = 2
	eng := NewEngine(cfg)

	if !eng.TryAcquireSession() {
		t.Fatalf("1st session should be acquired")
	}
	if !eng.TryAcquireSession() {
		t.Fatalf("2nd session should be acquired")
	}
	if eng.TryAcquireSession() {
		t.Fatalf("3rd session should be rejected when MaxSessions=2")
	}
	eng.ReleaseSession()
	if !eng.TryAcquireSession() {
		t.Fatalf("session acquisition should succeed after release")
	}

	snap := eng.Metrics.Snapshot()
	if snap.ActiveSessions != 2 || snap.RejectedSessions != 1 {
		t.Fatalf("unexpected session counters: active=%d rejected=%d", snap.ActiveSessions, snap.RejectedSessions)
	}
}
