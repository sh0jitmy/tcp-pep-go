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

package proxy

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type mockPEPWithNode struct {
	sessions map[uint16]*Session
	info     NodeInfo
}

func (m *mockPEPWithNode) GetSessions() map[uint16]*Session {
	return m.sessions
}

func (m *mockPEPWithNode) GetNodeInfo() NodeInfo {
	return m.info
}

func TestMonitorTrackerRatesPeersAndHistoryCap(t *testing.T) {
	peer1, _ := net.ResolveUDPAddr("udp", "10.10.0.2:20000")
	sess1 := NewSession(context.Background(), 1, nil, peer1, nil, false, 1200, 128000, 5, 2)
	defer sess1.Close()

	mockPEP := &mockPEPWithNode{
		sessions: map[uint16]*Session{1: sess1},
		info: NodeInfo{
			Mode:         "client",
			ListenAddr:   ":10080",
			MTU:          1200,
			BandwidthBps: 128000,
			FECK:         5,
			FECM:         2,
			ConfiguredRoutes: []RouteSummary{
				{OriginalDst: "192.168.1.10:80", ServerPEP: "10.10.0.2:20000"},
				{OriginalDst: "172.16.0.0/16", ServerPEP: "10.10.0.9:20000"},
			},
		},
	}

	tracker := NewMonitorTracker(
		[]PEPInstance{mockPEP},
		time.Now().Add(-10*time.Second),
		func() bool { return true },
		func() bool { return true },
		func() bool { return false },
		nil,
	)
	defer tracker.Stop()

	// Advance counters and sample again after 100ms
	time.Sleep(100 * time.Millisecond)
	atomic.AddUint64(&sess1.txBytes, 20000)
	atomic.AddUint64(&sess1.rxBytes, 10000)
	atomic.AddUint64(&sess1.txPackets, 20)
	atomic.AddUint64(&sess1.rxPackets, 10)
	atomic.AddUint64(&sess1.txRetransmissions, 3)
	atomic.StoreUint32(&sess1.losses, 1)

	snap := tracker.SampleNow()

	if snap.Summary.ActiveSessions != 1 {
		t.Fatalf("expected 1 active session, got %d", snap.Summary.ActiveSessions)
	}
	if snap.Summary.TxBytesPerSec <= 0 || snap.Summary.RxBytesPerSec <= 0 {
		t.Fatalf("expected positive 1s TX/RX rates, got tx=%.1f rx=%.1f", snap.Summary.TxBytesPerSec, snap.Summary.RxBytesPerSec)
	}
	if snap.Summary.RetransPerSec <= 0 || snap.Summary.RetransTotal != 3 {
		t.Fatalf("expected retransmissions tracked, got rate=%.2f total=%d", snap.Summary.RetransPerSec, snap.Summary.RetransTotal)
	}
	if snap.Summary.ConnectedPeers != 1 || snap.Summary.ConfiguredPeers != 2 {
		t.Fatalf("expected 1 connected / 2 configured peers, got %d / %d", snap.Summary.ConnectedPeers, snap.Summary.ConfiguredPeers)
	}
	if len(snap.Peers) != 2 {
		t.Fatalf("expected 2 peer rows (1 active + 1 standby), got %d", len(snap.Peers))
	}
	if snap.Peers[0].PeerAddr != "10.10.0.2:20000" || snap.Peers[0].ActiveSessions != 1 {
		t.Errorf("expected active peer first, got %+v", snap.Peers[0])
	}
	if snap.Peers[1].PeerAddr != "10.10.0.9:20000" || snap.Peers[1].Status != "STANDBY" {
		t.Errorf("expected standby peer second, got %+v", snap.Peers[1])
	}
	if len(snap.Sessions) != 1 || snap.Sessions[0].PeerPEPAddr != "10.10.0.2:20000" {
		t.Errorf("expected session with PeerPEPAddr, got %+v", snap.Sessions)
	}

	// Verify 60-sample rolling history cap
	for i := 0; i < 70; i++ {
		tracker.SampleNow()
	}
	capped := tracker.Snapshot()
	if len(capped.History) != monitorHistoryLimit {
		t.Fatalf("expected history capped at %d, got %d", monitorHistoryLimit, len(capped.History))
	}
}
