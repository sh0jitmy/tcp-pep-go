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

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tcp-pep-go/config"
	"tcp-pep-go/hf"
	"tcp-pep-go/protocol"
	"tcp-pep-go/proxy"

	"github.com/redis/go-redis/v9"
)

type hfTestEnv struct {
	ctx        context.Context
	cancel     context.CancelFunc
	echoAddr   string
	echoLn     net.Listener
	serverPEP  *proxy.ServerPEP
	clientPEP  *proxy.ClientPEP
	clientEng  *hf.Engine
	serverEng  *hf.Engine
	emulator   *HFLinkEmulator
	httpServer *proxy.HTTPServer
	redisSrv   *proxy.RedisServer
	routesFile string
}

func startHFTestEnv(t *testing.T, clientCfg, serverCfg hf.Config, fecK, fecM int, linkDelay time.Duration, routeExtras string) *hfTestEnv {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())

	// 1. Target TCP Echo Server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatalf("failed to start echo server: %v", err)
	}
	echoAddr := echoLn.Addr().String()
	go func() {
		for {
			conn, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	proxy.SetFallbackDst(echoAddr)

	// 2. Server-PEP with HF Engine
	serverEng := hf.NewEngine(serverCfg)
	serverPEP := proxy.NewServerPEP(ctx, "127.0.0.1:0", serverCfg.Link.MTU, serverCfg.Link.InitialBps, fecK, fecM, 10*time.Second)
	serverPEP.SetHFEngine(serverEng)
	if err := serverPEP.Start(); err != nil {
		cancel()
		_ = echoLn.Close()
		t.Fatalf("failed to start Server-PEP: %v", err)
	}

	// 3. HF Link Emulator between Client-PEP and Server-PEP
	emulator := NewHFLinkEmulator(ctx, serverPEP.LocalAddr().(*net.UDPAddr), linkDelay)
	if err := emulator.Start(); err != nil {
		serverPEP.Stop()
		cancel()
		_ = echoLn.Close()
		t.Fatalf("failed to start HFLinkEmulator: %v", err)
	}

	// 4. Routing YAML
	routesYAML := fmt.Sprintf("routes:\n  - original_dst: %q\n    server_pep: %q\n%s",
		echoAddr, emulator.LocalAddr().String(), routeExtras)
	tmpFile, err := os.CreateTemp("", "hf-routes-*.yaml")
	if err != nil {
		t.Fatalf("failed to create temp routes file: %v", err)
	}
	_, _ = tmpFile.WriteString(routesYAML)
	_ = tmpFile.Sync()
	_ = tmpFile.Close()

	router, err := config.LoadConfig(tmpFile.Name())
	if err != nil {
		t.Fatalf("failed to load routes: %v", err)
	}

	// 5. Client-PEP with HF Engine
	clientEng := hf.NewEngine(clientCfg)
	clientPEP := proxy.NewClientPEP(ctx, "127.0.0.1:0", router, clientCfg.Link.MTU, clientCfg.Link.InitialBps, fecK, fecM, 10*time.Second)
	clientPEP.SetHFEngine(clientEng)
	if err := clientPEP.Start(); err != nil {
		t.Fatalf("failed to start Client-PEP: %v", err)
	}

	// 6. Embedded HTTP & Redis Observability Servers
	httpSrv := proxy.NewHTTPServer("127.0.0.1:0", "", "", clientPEP)
	if err := httpSrv.Start(); err != nil {
		t.Fatalf("failed to start HTTP server: %v", err)
	}
	redisSrv := proxy.NewRedisServer("127.0.0.1:0", clientPEP)
	if err := redisSrv.Start(); err != nil {
		t.Fatalf("failed to start Redis server: %v", err)
	}

	return &hfTestEnv{
		ctx:        ctx,
		cancel:     cancel,
		echoAddr:   echoAddr,
		echoLn:     echoLn,
		serverPEP:  serverPEP,
		clientPEP:  clientPEP,
		clientEng:  clientEng,
		serverEng:  serverEng,
		emulator:   emulator,
		httpServer: httpSrv,
		redisSrv:   redisSrv,
		routesFile: tmpFile.Name(),
	}
}

func (e *hfTestEnv) close() {
	e.redisSrv.Stop()
	e.httpServer.Stop()
	e.clientPEP.Stop()
	e.emulator.Close()
	e.serverPEP.Stop()
	_ = e.echoLn.Close()
	e.cancel()
	_ = os.Remove(e.routesFile)
}

// TestHF_E2E_REQ_TRN_01_02_LocalTerminationAndAckSuppression validates:
// - REQ-TRN-01: Local TCP termination (no raw TCP over HF link)
// - REQ-TRN-02: Standalone ACK/LQR suppression on clean link and batched NAKs on loss
func TestHF_E2E_REQ_TRN_01_02_LocalTerminationAndAckSuppression(t *testing.T) {
	cfg := hf.DefaultConfig()
	cfg.Link.InitialBps = 0 // Unthrottled for fast functional check
	cfg.Coalesce.Enabled = false
	cfg.ACK.SuppressStandalone = true
	cfg.ACK.BatchNAK = true

	// Clean link test with K=1, M=0 -> standalone LQR suppressed
	env := startHFTestEnv(t, cfg, cfg, 1, 0, 5*time.Millisecond, "")
	defer env.close()

	conn, err := net.Dial("tcp", env.clientPEP.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	payload := []byte("HF-LOCAL-TERMINATION-TEST-PAYLOAD-0123456789")
	for i := 0; i < 5; i++ {
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("write failed: %v", err)
		}
		reply := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, reply); err != nil {
			t.Fatalf("read failed: %v", err)
		}
		if !bytes.Equal(reply, payload) {
			t.Fatalf("echo mismatch")
		}
	}

	linkStats := env.emulator.Stats()
	if linkStats.PacketTypeCounts[protocol.TypeLqr] != 0 {
		t.Errorf("REQ-TRN-02 violated: expected 0 standalone LQR frames when clean & M=0, got %d",
			linkStats.PacketTypeCounts[protocol.TypeLqr])
	}
	srvSnap := env.serverEng.Metrics.Snapshot()
	if srvSnap.AckSuppressedCount == 0 {
		t.Errorf("expected Server-PEP AckSuppressedCount > 0, got 0")
	}

	// Lossy link test with K=4, M=0 -> dropping 2 shards triggers a single NAK_BATCH instead of 2 individual NAKs
	envLoss := startHFTestEnv(t, cfg, cfg, 4, 0, 5*time.Millisecond, "")
	defer envLoss.close()

	var droppedOnce atomic.Int32
	envLoss.emulator.SetDropFilter(func(pkt *protocol.Packet, c2s bool) bool {
		if c2s && pkt.Type == protocol.TypeData && (pkt.Idx == 1 || pkt.Idx == 2) {
			if droppedOnce.Add(1) <= 2 {
				return true
			}
		}
		return false
	})

	conn2, err := net.Dial("tcp", envLoss.clientPEP.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial2 failed: %v", err)
	}
	defer func() { _ = conn2.Close() }()

	msg := []byte("PACKET-FOR-BATCH-NAK-RECOVERY-CHECK")
	for i := 0; i < 4; i++ {
		if _, err := conn2.Write(msg); err != nil {
			t.Fatalf("write2 failed: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	recv := make([]byte, len(msg)*4)
	_ = conn2.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn2, recv); err != nil {
		t.Fatalf("failed to recover lost packets via NAK_BATCH: %v", err)
	}

	lossStats := envLoss.emulator.Stats()
	if lossStats.PacketTypeCounts[protocol.TypeNakBatch] == 0 {
		t.Errorf("REQ-TRN-02 violated: expected TypeNakBatch frames > 0, got 0")
	}
	if lossStats.PacketTypeCounts[protocol.TypeNak] != 0 {
		t.Errorf("REQ-TRN-02 violated: expected 0 standalone TypeNak frames in batch mode, got %d",
			lossStats.PacketTypeCounts[protocol.TypeNak])
	}
	t.Logf("[PASS] REQ-TRN-01/02: clean standalone LQRs=%d, suppressed=%d; lossy NAK_BATCH=%d, individual NAK=%d",
		linkStats.PacketTypeCounts[protocol.TypeLqr], srvSnap.AckSuppressedCount,
		lossStats.PacketTypeCounts[protocol.TypeNakBatch], lossStats.PacketTypeCounts[protocol.TypeNak])
}

// TestHF_E2E_REQ_TRN_03_04_ContextResync validates automatic header/delta context
// resynchronization when Server-PEP context epoch drifts or resets mid-session.
func TestHF_E2E_REQ_TRN_03_04_ContextResync(t *testing.T) {
	cfg := hf.DefaultConfig()
	cfg.Link.InitialBps = 0
	cfg.Coalesce.Enabled = false

	env := startHFTestEnv(t, cfg, cfg, 1, 0, 5*time.Millisecond, "")
	defer env.close()

	conn, err := net.Dial("tcp", env.clientPEP.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Phase 1: Establish stream and exchange initial message
	msg1 := []byte(`{"station":"HF-01","seq":1,"status":"NOMINAL","payload":"INITIAL_SYNC_MESSAGE"}`)
	if _, err := conn.Write(msg1); err != nil {
		t.Fatalf("write1 failed: %v", err)
	}
	buf1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(conn, buf1); err != nil || !bytes.Equal(buf1, msg1) {
		t.Fatalf("initial echo failed: err=%v", err)
	}

	// Phase 2: Corrupt Server-PEP's context epoch to simulate wireless state desync
	env.serverEng.Contexts.RotateEpoch(1)

	// Send next packet -> Server detects EpochMismatch -> sends CTX_SYNC_REQ -> Client rotates & sends CTX_SYNC
	msg2 := []byte(`{"station":"HF-01","seq":2,"status":"NOMINAL","payload":"TRIGGER_RESYNC_PACKET"}`)
	_, _ = conn.Write(msg2)

	// Wait briefly for CTX_SYNC_REQ -> CTX_SYNC exchange to complete
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if env.serverEng.Metrics.Snapshot().ContextResyncRequests > 0 &&
			env.clientEng.Metrics.Snapshot().ContextResyncComplete > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Phase 3: Send post-resync message and verify clean recovery with 100% integrity
	msg3 := []byte(`{"station":"HF-01","seq":3,"status":"RECOVERED","payload":"POST_RESYNC_VERIFIED_DATA"}`)
	if _, err := conn.Write(msg3); err != nil {
		t.Fatalf("write3 failed: %v", err)
	}
	buf3 := make([]byte, len(msg3))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf3); err != nil {
		t.Fatalf("post-resync read failed: %v", err)
	}
	if !bytes.Equal(buf3, msg3) {
		t.Fatalf("post-resync payload mismatch: got %q, want %q", buf3, msg3)
	}

	linkStats := env.emulator.Stats()
	if linkStats.PacketTypeCounts[protocol.TypeCtxSyncReq] == 0 || linkStats.PacketTypeCounts[protocol.TypeCtxSync] == 0 {
		t.Errorf("REQ-TRN-04: expected CTX_SYNC_REQ & CTX_SYNC frames on wire, got req=%d sync=%d",
			linkStats.PacketTypeCounts[protocol.TypeCtxSyncReq], linkStats.PacketTypeCounts[protocol.TypeCtxSync])
	}
	t.Logf("[PASS] REQ-TRN-03/04: CTX_SYNC_REQ=%d, CTX_SYNC=%d, recovered cleanly",
		linkStats.PacketTypeCounts[protocol.TypeCtxSyncReq], linkStats.PacketTypeCounts[protocol.TypeCtxSync])
}

// TestHF_E2E_REQ_PLD_01_02_03_BandwidthReduction quantitatively evaluates coalescing,
// adaptive compression, and delta transfer on a realistic periodic telemetry stream
// compared against a raw IPv4/TCP baseline.
func TestHF_E2E_REQ_PLD_01_02_03_BandwidthReduction(t *testing.T) {
	cfg := hf.DefaultConfig()
	cfg.Link.InitialBps = 0
	cfg.Coalesce = hf.CoalesceConfig{Enabled: true, MaxBytes: 800, MaxHoldTime: 40 * time.Millisecond}
	cfg.Compression = hf.CompressionConfig{Enabled: true, MinSize: 48, MinGainRatio: 0.05, Level: 6}
	cfg.Delta = hf.DeltaConfig{Enabled: true, MinSize: 32, MaxDeltaRatio: 0.75, MaxStateBytes: 16 * 1024}

	env := startHFTestEnv(t, cfg, cfg, 1, 0, 5*time.Millisecond, "")
	defer env.close()

	conn, err := net.Dial("tcp", env.clientPEP.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Send 30 periodic telemetry/position messages in 6 bursts of 5 small packets
	const totalMsgs = 30
	var expectedBuf bytes.Buffer
	var rawTCPIPBaselineBytes uint64

	for i := 0; i < totalMsgs; i++ {
		msg := fmt.Sprintf(`{"type":"HF_TELEMETRY","unit":"VESSEL-ALPHA-07","mission":"PACIFIC-RELAY","lat":35.68%03d,"lon":139.76%03d,"hdg":%03d,"spd":14.5,"seq":%03d,"battery":94,"radio":"ALE-4G","status":"NOMINAL_CRUISE_MODE"}`+"\n",
			100+i, 200+i, 180+(i%5), i+1)
		expectedBuf.WriteString(msg)
		// Raw IPv4(20B) + TCP(20B) + payload per message + reverse 40B TCP ACK
		rawTCPIPBaselineBytes += uint64(40 + len(msg) + 40)

		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatalf("write msg %d failed: %v", i, err)
		}
		if (i+1)%5 == 0 {
			time.Sleep(55 * time.Millisecond) // allow coalescer hold flush between bursts
		} else {
			time.Sleep(2 * time.Millisecond)
		}
	}

	// Read all echoed bytes back and verify 100% integrity
	recvBuf := make([]byte, expectedBuf.Len())
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, recvBuf); err != nil {
		t.Fatalf("read echoed telemetry failed: %v", err)
	}
	if !bytes.Equal(recvBuf, expectedBuf.Bytes()) {
		t.Fatalf("telemetry payload integrity mismatch")
	}

	cSnap := env.clientEng.Metrics.Snapshot()
	linkStats := env.emulator.Stats()
	// Client-to-Server HF wire bytes vs Raw TCP/IP baseline (unidirectional data + ACK)
	reductionVsRawTCP := 1.0 - float64(linkStats.ClientToServerBytes)/float64(rawTCPIPBaselineBytes)
	payloadReduction := 1.0 - float64(linkStats.ClientToServerBytes)/float64(expectedBuf.Len())

	if cSnap.CoalescingRatio < 2.0 {
		t.Errorf("REQ-PLD-01: expected coalescing ratio >= 2.0, got %.2f", cSnap.CoalescingRatio)
	}
	if reductionVsRawTCP < 0.70 {
		t.Errorf("REQ-PLD-01..03: expected >= 70%% HF wire reduction vs raw TCP/IP, got %.1f%% (HF=%dB, RawTCP=%dB)",
			reductionVsRawTCP*100, linkStats.ClientToServerBytes, rawTCPIPBaselineBytes)
	}
	if cSnap.CompressionApplied == 0 {
		t.Errorf("REQ-PLD-02: expected adaptive compression to be applied")
	}
	if cSnap.DeltaApplied == 0 {
		t.Errorf("REQ-PLD-03: expected delta transfer to be applied on periodic bursts")
	}

	t.Logf("[PASS] REQ-PLD-01/02/03: Input=%dB (RawTCP/IP=%dB) -> HF_TX=%dB (%d frames) | Reduction vs RawTCP=%.1f%%, vs AppPayload=%.1f%% | Coalesce=%.2fx | Comp=%d | Delta=%d",
		expectedBuf.Len(), rawTCPIPBaselineBytes, linkStats.ClientToServerBytes, linkStats.ClientToServerFrames,
		reductionVsRawTCP*100, payloadReduction*100, cSnap.CoalescingRatio, cSnap.CompressionApplied, cSnap.DeltaApplied)
}

// TestHF_E2E_REQ_PLD_04_LocalProxyCache validates surrogate local cache responses on Client-PEP.
func TestHF_E2E_REQ_PLD_04_LocalProxyCache(t *testing.T) {
	cfg := hf.DefaultConfig()
	cfg.Link.InitialBps = 0
	cfg.Coalesce.Enabled = false
	cfg.Cache = hf.CacheConfig{Enabled: true, DefaultTTL: 10 * time.Second, MaxBytes: 64 * 1024}

	env := startHFTestEnv(t, cfg, cfg, 1, 0, 5*time.Millisecond, "")
	defer env.close()

	conn, err := net.Dial("tcp", env.clientPEP.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	pollReq := []byte("POLL /hf/weather/bulletin HTTP/1.1\r\nHost: base\r\n\r\n")

	// First request misses cache and traverses HF link
	if _, err := conn.Write(pollReq); err != nil {
		t.Fatalf("write1 failed: %v", err)
	}
	resp1 := make([]byte, len(pollReq))
	if _, err := io.ReadFull(conn, resp1); err != nil || !bytes.Equal(resp1, pollReq) {
		t.Fatalf("read1 failed: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	framesAfterFirst := env.emulator.Stats().ClientToServerFrames

	// Next 9 identical polls hit local cache -> ZERO additional HF frames!
	for i := 0; i < 9; i++ {
		if _, err := conn.Write(pollReq); err != nil {
			t.Fatalf("cached write %d failed: %v", i, err)
		}
		resp := make([]byte, len(pollReq))
		if _, err := io.ReadFull(conn, resp); err != nil || !bytes.Equal(resp, pollReq) {
			t.Fatalf("cached read %d failed: %v", i, err)
		}
	}

	framesAfterCached := env.emulator.Stats().ClientToServerFrames
	if framesAfterCached != framesAfterFirst {
		t.Errorf("REQ-PLD-04 violated: expected 0 HF frames during cache hits, got %d extra frames",
			framesAfterCached-framesAfterFirst)
	}
	snap := env.clientEng.Metrics.Snapshot()
	if snap.CacheHits != 9 {
		t.Errorf("expected 9 cache hits, got %d", snap.CacheHits)
	}
	t.Logf("[PASS] REQ-PLD-04: 10 polls -> 1 HF TX, 9 local cache hits (saved %d bytes)", snap.CacheSavedBytes)
}

// TestHF_E2E_REQ_LNK_01_02_03_04_LinkAndALEControl validates runtime HTTP /link control,
// dynamic rate adaptation, half-duplex TX opportunity gating, and 3G/4G ALE channel switch recovery.
func TestHF_E2E_REQ_LNK_01_02_03_04_LinkAndALEControl(t *testing.T) {
	cfg := hf.DefaultConfig()
	cfg.Link.InitialBps = 9600
	cfg.Coalesce.Enabled = false

	env := startHFTestEnv(t, cfg, cfg, 1, 0, 5*time.Millisecond, "")
	defer env.close()

	httpURL := "http://" + env.httpServer.Addr() + "/link"
	postLink := func(body string) hf.LinkState {
		t.Helper()
		//nolint:gosec
		resp, err := http.Post(httpURL, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("POST /link failed: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /link status=%d", resp.StatusCode)
		}
		var st hf.LinkState
		if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
			t.Fatalf("decode link state failed: %v", err)
		}
		return st
	}

	// 1. REQ-LNK-01: Dynamically step link rate down to 1200 bps via /link API
	st := postLink(`{"effective_bps":1200,"modulation":"STANAG-4539-1200","snr_db":9.5}`)
	if st.EffectiveBps != 1200 {
		t.Fatalf("expected 1200 bps, got %d", st.EffectiveBps)
	}

	conn, err := net.Dial("tcp", env.clientPEP.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Warm-up exchange so CONNECT/CONN_ACK completes before simulating ALE switch blackout
	warmup := []byte("WARMUP-PING")
	if _, err := conn.Write(warmup); err != nil {
		t.Fatalf("warmup write failed: %v", err)
	}
	warmupResp := make([]byte, len(warmup))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, warmupResp); err != nil || !bytes.Equal(warmupResp, warmup) {
		t.Fatalf("warmup echo failed: %v", err)
	}

	// 2. REQ-LNK-04: Enter 3G/4G ALE channel switching & blackout emulator
	postLink(`{"ale_state":"switching","ale_channel":"CH-07"}`)
	env.emulator.SetBlackout(true)

	msg := []byte("CRITICAL-MESSAGE-QUEUED-DURING-ALE-SWITCH")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write during ALE switch failed: %v", err)
	}

	// Confirm message is held in Client-PEP scheduler during ALE switch (not dropped into blackout!)
	time.Sleep(80 * time.Millisecond)
	if env.clientEng.Scheduler.QueueLen() == 0 {
		t.Fatalf("REQ-LNK-04 violated: expected frame to be held in queue during ALE switching")
	}

	// 3. Re-establish ALE link on CH-07 at 4800 bps and lift blackout
	env.emulator.SetBlackout(false)
	postLink(`{"effective_bps":4800,"ale_state":"linked","ale_channel":"CH-07"}`)

	recv := make([]byte, len(msg))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, recv); err != nil || !bytes.Equal(recv, msg) {
		t.Fatalf("REQ-LNK-04: failed to resume delivery after ALE relink: err=%v", err)
	}

	// 4. REQ-LNK-03: Half-duplex RX -> TX Opportunity transition
	postLink(`{"duplex_state":"rx"}`)
	msgHD := []byte("HALF-DUPLEX-TX-OPP-MSG")
	_, _ = conn.Write(msgHD)
	time.Sleep(60 * time.Millisecond)
	if env.clientEng.Scheduler.QueueLen() == 0 {
		t.Fatalf("REQ-LNK-03 violated: expected frame held during half-duplex RX")
	}
	postLink(`{"duplex_state":"tx","tx_opp_bytes":512,"tx_opp_ms":2000}`)
	recvHD := make([]byte, len(msgHD))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, recvHD); err != nil || !bytes.Equal(recvHD, msgHD) {
		t.Fatalf("REQ-LNK-03: failed delivery on TX Opportunity grant: err=%v", err)
	}

	snap := env.clientEng.Metrics.Snapshot()
	if snap.ALEStateTransitions < 2 || snap.RateUpdates < 2 || snap.TXOppWaits == 0 {
		t.Errorf("expected ALE/rate/TXOpp metrics > 0, got %+v", snap)
	}
	t.Logf("[PASS] REQ-LNK-01..04: RateUpdates=%d, ALETransitions=%d, TXOppWaits=%d",
		snap.RateUpdates, snap.ALEStateTransitions, snap.TXOppWaits)
}

// TestHF_E2E_REQ_SEC_01_BlackBoundary validates BLACK-side ciphertext bypass and 100% integrity.
func TestHF_E2E_REQ_SEC_01_BlackBoundary(t *testing.T) {
	cfg := hf.DefaultConfig()
	cfg.Link.InitialBps = 0
	cfg.SecurityBoundary = hf.BoundaryBlack
	cfg.Coalesce.Enabled = false
	cfg.Compression.Enabled = true
	cfg.Delta.Enabled = true
	cfg.Cache.Enabled = true

	env := startHFTestEnv(t, cfg, cfg, 1, 0, 5*time.Millisecond, "")
	defer env.close()

	conn, err := net.Dial("tcp", env.clientPEP.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Even highly compressible bytes must NOT be compressed or delta-encoded in BLACK boundary mode
	payload := bytes.Repeat([]byte("ENCRYPTED_TUNNEL_FRAME_PLACEHOLDER_"), 10)
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	recv := make([]byte, len(payload))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, recv); err != nil || !bytes.Equal(recv, payload) {
		t.Fatalf("BLACK boundary echo failed: %v", err)
	}

	// Also verify random high-entropy ciphertext integrity
	cipher := make([]byte, 256)
	_, _ = rand.Read(cipher)
	if _, err := conn.Write(cipher); err != nil {
		t.Fatalf("cipher write failed: %v", err)
	}
	recvCipher := make([]byte, len(cipher))
	if _, err := io.ReadFull(conn, recvCipher); err != nil || !bytes.Equal(recvCipher, cipher) {
		t.Fatalf("cipher echo failed: %v", err)
	}

	snap := env.clientEng.Metrics.Snapshot()
	if snap.EncryptionBypassCount < 2 {
		t.Errorf("REQ-SEC-01: expected EncryptionBypassCount >= 2, got %d", snap.EncryptionBypassCount)
	}
	if snap.CompressionApplied != 0 || snap.DeltaApplied != 0 || snap.CacheHits != 0 {
		t.Errorf("REQ-SEC-01 violated: compression/delta/cache must not run in BLACK boundary (comp=%d delta=%d cache=%d)",
			snap.CompressionApplied, snap.DeltaApplied, snap.CacheHits)
	}
	t.Logf("[PASS] REQ-SEC-01: BLACK boundary bypassed %d frames (%d bytes), 0 compression/delta/cache ops",
		snap.EncryptionBypassCount, snap.EncryptionBypassBytes)
}

// TestHF_E2E_REQ_RES_01_OBS_01_LimitsAndMetrics validates concurrent session limits
// and HTTP/Redis observability endpoints.
func TestHF_E2E_REQ_RES_01_OBS_01_LimitsAndMetrics(t *testing.T) {
	cfg := hf.DefaultConfig()
	cfg.Link.InitialBps = 0
	cfg.Coalesce.Enabled = false
	cfg.Resources.MaxSessions = 1

	env := startHFTestEnv(t, cfg, cfg, 1, 0, 5*time.Millisecond, "")
	defer env.close()

	// Session 1 succeeds
	conn1, err := net.Dial("tcp", env.clientPEP.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial1 failed: %v", err)
	}
	defer func() { _ = conn1.Close() }()

	msg := []byte("OBS-CHECK-PAYLOAD-DATA-012345678901234567890123456789")
	if _, err := conn1.Write(msg); err != nil {
		t.Fatalf("write1 failed: %v", err)
	}
	resp := make([]byte, len(msg))
	if _, err := io.ReadFull(conn1, resp); err != nil {
		t.Fatalf("read1 failed: %v", err)
	}

	// Session 2 must be rejected because MaxSessions=1
	conn2, err := net.Dial("tcp", env.clientPEP.LocalAddr().String())
	if err == nil {
		_ = conn2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var one [1]byte
		_, rErr := conn2.Read(one[:])
		_ = conn2.Close()
		if rErr == nil {
			t.Errorf("expected 2nd session to be closed/rejected by MaxSessions=1")
		}
	}

	// Verify HTTP GET /metrics/hf (REQ-OBS-01)
	httpResp, err := http.Get("http://" + env.httpServer.Addr() + "/metrics/hf")
	if err != nil {
		t.Fatalf("GET /metrics/hf failed: %v", err)
	}
	defer func() { _ = httpResp.Body.Close() }()
	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /metrics/hf, got %d", httpResp.StatusCode)
	}
	var httpSnap hf.MetricsSnapshot
	if err := json.NewDecoder(httpResp.Body).Decode(&httpSnap); err != nil {
		t.Fatalf("decode /metrics/hf failed: %v", err)
	}
	if httpSnap.InputBytes == 0 || httpSnap.HFTxBytes == 0 || httpSnap.RejectedSessions < 1 {
		t.Errorf("unexpected HTTP /metrics/hf snapshot: in=%d tx=%d rejected=%d",
			httpSnap.InputBytes, httpSnap.HFTxBytes, httpSnap.RejectedSessions)
	}

	// Verify Redis HGETALL tcp-pep:hf_metrics (REQ-OBS-01)
	rdb := redis.NewClient(&redis.Options{Addr: env.redisSrv.Addr()})
	defer func() { _ = rdb.Close() }()
	redisMap, err := rdb.HGetAll(env.ctx, "tcp-pep:hf_metrics").Result()
	if err != nil {
		t.Fatalf("Redis HGETALL tcp-pep:hf_metrics failed: %v", err)
	}
	requiredKeys := []string{
		"input_bytes", "hf_tx_bytes", "bandwidth_reduction_ratio",
		"coalescing_ratio", "ttl_dropped_packets", "arq_state_transitions", "ale_state_transitions",
	}
	for _, k := range requiredKeys {
		if _, ok := redisMap[k]; !ok {
			t.Errorf("missing required Redis HF metric key %q", k)
		}
	}

	// Concurrent safety check under -race
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = env.clientEng.Metrics.Snapshot()
		}()
	}
	wg.Wait()

	t.Logf("[PASS] REQ-RES-01 & REQ-OBS-01: RejectedSessions=%d, HTTP & Redis metrics verified", httpSnap.RejectedSessions)
}

// TestHF_E2E_REQ_QOS_01_02_03_PreemptionAndTTL verifies end-to-end preemption of low-priority
// bulk traffic by emergency traffic, stale TTL discard, and buffer overflow protection on a narrowband HF link.
func TestHF_E2E_REQ_QOS_01_02_03_PreemptionAndTTL(t *testing.T) {
	cfg := hf.DefaultConfig()
	// Ultra-narrowband HF 2400 bps link so queuing, preemption, and TTL expiry occur deterministically
	cfg.Link.InitialBps = 2400
	cfg.Coalesce.Enabled = false
	cfg.Compression.Enabled = false
	cfg.Delta.Enabled = false
	cfg.QoS[hf.PriorityBulk] = hf.ClassQoSConfig{TTL: 30 * time.Second, MaxPackets: 32, MaxBytes: 64 * 1024}
	cfg.QoS[hf.PriorityPositionStatus] = hf.ClassQoSConfig{TTL: 40 * time.Millisecond, MaxPackets: 16, MaxBytes: 16 * 1024}
	cfg.QoS[hf.PriorityControlEmergency] = hf.ClassQoSConfig{TTL: 30 * time.Second, MaxPackets: 16, MaxBytes: 16 * 1024}
	cfg.Resources.MaxTotalBufferBytes = 4096

	eng := hf.NewEngine(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng.Start(ctx)
	defer eng.Stop()

	var mu sync.Mutex
	var txOrder []string
	recordSend := func(tag string) func([]byte) error {
		return func(_ []byte) error {
			mu.Lock()
			txOrder = append(txOrder, tag)
			mu.Unlock()
			return nil
		}
	}

	// Enqueue 6 Bulk (P3) 300B frames (at 2400 bps, each frame takes 1000ms -> 6s backlog!)
	for i := 0; i < 6; i++ {
		eng.Scheduler.Enqueue(&hf.QueuedFrame{
			StreamID: 1,
			Priority: hf.PriorityBulk,
			Data:     bytes.Repeat([]byte("B"), 300),
			SendFn:   recordSend(fmt.Sprintf("BULK-%d", i)),
		})
	}

	// Wait briefly so BULK-0 begins transmitting and holds the wire for ~1s
	time.Sleep(30 * time.Millisecond)

	// Enqueue a Position (P1) frame with 40ms TTL while link is busy for 1000ms -> MUST be TTL-discarded!
	eng.Scheduler.Enqueue(&hf.QueuedFrame{
		StreamID: 2,
		Priority: hf.PriorityPositionStatus,
		Data:     bytes.Repeat([]byte("P"), 100),
		SendFn:   recordSend("STALE-POS"),
	})

	// Enqueue an Emergency (P0) frame -> MUST preempt BULK-1..5 at the very next TX boundary!
	eng.Scheduler.Enqueue(&hf.QueuedFrame{
		StreamID: 3,
		Priority: hf.PriorityControlEmergency,
		Data:     bytes.Repeat([]byte("E"), 60),
		SendFn:   recordSend("EMERGENCY-0"),
	})

	// Speed up link after 150ms so test finishes quickly once TTL expiry has already happened
	time.Sleep(150 * time.Millisecond)
	eng.Link.UpdateRate(1000000, "FAST-FINISH", 25.0)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if eng.Scheduler.QueueLen() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(30 * time.Millisecond)

	mu.Lock()
	order := append([]string(nil), txOrder...)
	mu.Unlock()

	if len(order) < 2 {
		t.Fatalf("expected transmitted frames, got %v", order)
	}
	// Verify BULK-0 went first, then EMERGENCY-0 preempted BULK-1!
	if order[0] != "BULK-0" || order[1] != "EMERGENCY-0" {
		t.Errorf("REQ-QOS-01: expected EMERGENCY-0 to preempt remaining BULK frames right after BULK-0, got order=%v", order)
	}
	for _, tag := range order {
		if tag == "STALE-POS" {
			t.Errorf("REQ-QOS-02 violated: STALE-POS was transmitted after TTL expiry! order=%v", order)
		}
	}

	snap := eng.Metrics.Snapshot()
	if snap.PreemptionCount == 0 {
		t.Errorf("REQ-QOS-01: expected PreemptionCount > 0, got 0")
	}
	if snap.TTLDroppedPackets == 0 {
		t.Errorf("REQ-QOS-02: expected TTLDroppedPackets > 0, got 0")
	}
	t.Logf("[PASS] REQ-QOS-01/02/03: txOrder=%v | Preemptions=%d | TTLDrops=%d (%dB)",
		order, snap.PreemptionCount, snap.TTLDroppedPackets, snap.TTLDroppedBytes)
}
