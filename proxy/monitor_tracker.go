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
	"fmt"
	"runtime"
	"sort"
	"sync"
	"time"

	"tcp-pep-go/hf"
	"tcp-pep-go/internal/web"
)

const (
	monitorSampleInterval = 1 * time.Second
	monitorHistoryLimit   = 60
)

// RouteSummary describes a configured Client-PEP route entry for monitoring.
type RouteSummary struct {
	OriginalDst string
	ServerPEP   string
	Priority    string
	Boundary    string
}

// NodeInfo exposes runtime configuration of a ClientPEP or ServerPEP instance.
type NodeInfo struct {
	Mode             string
	ListenAddr       string
	UDPAddr          string
	MTU              int
	BandwidthBps     int
	FECK             int
	FECM             int
	IdleTimeoutSec   int
	HFEnabled        bool
	ConfiguredRoutes []RouteSummary
}

// NodeInfoProvider is an optional interface implemented by PEP instances to report node metadata.
type NodeInfoProvider interface {
	GetNodeInfo() NodeInfo
}

type sessionKey struct {
	mode     string
	streamID uint16
}

type sessionCounterSample struct {
	txBytes   uint64
	rxBytes   uint64
	txPackets uint64
	rxPackets uint64
	retrans   uint64
}

// MonitorTracker samples live PEP session counters every second to compute per-second throughput,
// retransmission rates, Server<->Client peer tunnel status, and a 60-second rolling history.
type MonitorTracker struct {
	peps      []PEPInstance
	startedAt time.Time
	tlsOn     func() bool
	authOn    func() bool
	otelOn    func() bool
	hfEngine  func() *hf.Engine

	mu          sync.RWMutex
	lastSample  time.Time
	prevTotal   sessionCounterSample
	prevPerSess map[sessionKey]sessionCounterSample
	hasPrev     bool
	history     []web.TrafficPoint
	latest      web.DashboardSnapshot

	stopCh   chan struct{}
	stopOnce sync.Once
}

// NewMonitorTracker creates a MonitorTracker for the given PEP instances.
func NewMonitorTracker(
	peps []PEPInstance,
	startedAt time.Time,
	tlsOn func() bool,
	authOn func() bool,
	otelOn func() bool,
	hfEngine func() *hf.Engine,
) *MonitorTracker {
	t := &MonitorTracker{
		peps:        peps,
		startedAt:   startedAt,
		tlsOn:       tlsOn,
		authOn:      authOn,
		otelOn:      otelOn,
		hfEngine:    hfEngine,
		prevPerSess: make(map[sessionKey]sessionCounterSample),
		history:     make([]web.TrafficPoint, 0, monitorHistoryLimit),
		stopCh:      make(chan struct{}),
	}
	t.SampleNow()
	return t
}

// Start begins periodic 1-second background sampling.
func (t *MonitorTracker) Start() {
	go func() {
		ticker := time.NewTicker(monitorSampleInterval)
		defer ticker.Stop()
		for {
			select {
			case <-t.stopCh:
				return
			case <-ticker.C:
				t.SampleNow()
			}
		}
	}()
}

// Stop halts background sampling.
func (t *MonitorTracker) Stop() {
	t.stopOnce.Do(func() {
		close(t.stopCh)
	})
}

// Snapshot returns the most recent DashboardSnapshot (with live HF link/metrics state).
func (t *MonitorTracker) Snapshot() web.DashboardSnapshot {
	t.mu.RLock()
	snap := t.latest
	snap.UptimeSeconds = time.Since(t.startedAt).Seconds()
	if len(t.history) > 0 {
		snap.History = make([]web.TrafficPoint, len(t.history))
		copy(snap.History, t.history)
	}
	t.mu.RUnlock()

	if t.hfEngine != nil {
		if eng := t.hfEngine(); eng != nil {
			canTx, pauseReason, _ := eng.Link.CanTransmit(1, time.Now())
			snap.HF = &web.HFStatus{
				Metrics:     eng.Metrics.Snapshot(),
				Link:        eng.Link.Snapshot(),
				CanTransmit: canTx,
				PauseReason: pauseReason,
			}
		}
	}
	return snap
}

// SampleNow captures a point-in-time snapshot and updates 1-second delta rates and rolling history.
func (t *MonitorTracker) SampleNow() web.DashboardSnapshot {
	now := time.Now()

	// Collect node info and raw session stats outside the tracker lock.
	var nodes []web.NodeView
	configuredByPeer := make(map[string][]string)
	for _, pep := range t.peps {
		if np, ok := pep.(NodeInfoProvider); ok {
			ni := np.GetNodeInfo()
			routes := make([]web.RouteEntry, 0, len(ni.ConfiguredRoutes))
			for _, r := range ni.ConfiguredRoutes {
				routes = append(routes, web.RouteEntry{
					OriginalDst: r.OriginalDst,
					ServerPEP:   r.ServerPEP,
					Priority:    r.Priority,
					Boundary:    r.Boundary,
				})
				if r.ServerPEP != "" {
					configuredByPeer[r.ServerPEP] = append(configuredByPeer[r.ServerPEP], r.OriginalDst)
				}
			}
			nodes = append(nodes, web.NodeView{
				Mode:             ni.Mode,
				ListenAddr:       ni.ListenAddr,
				UDPAddr:          ni.UDPAddr,
				MTU:              ni.MTU,
				BandwidthBps:     ni.BandwidthBps,
				FECK:             ni.FECK,
				FECM:             ni.FECM,
				IdleTimeoutSec:   ni.IdleTimeoutSec,
				HFEnabled:        ni.HFEnabled,
				ConfiguredRoutes: routes,
			})
		}
	}

	rawSessions := make([]SessionStats, 0)
	for _, pep := range t.peps {
		for _, sess := range pep.GetSessions() {
			rawSessions = append(rawSessions, sess.GetMonitorStats())
		}
	}
	sort.Slice(rawSessions, func(i, j int) bool {
		if rawSessions[i].Mode != rawSessions[j].Mode {
			return rawSessions[i].Mode < rawSessions[j].Mode
		}
		return rawSessions[i].StreamID < rawSessions[j].StreamID
	})

	var hfStatus *web.HFStatus
	if t.hfEngine != nil {
		if eng := t.hfEngine(); eng != nil {
			canTx, pauseReason, _ := eng.Link.CanTransmit(1, now)
			hfStatus = &web.HFStatus{
				Metrics:     eng.Metrics.Snapshot(),
				Link:        eng.Link.Snapshot(),
				CanTransmit: canTx,
				PauseReason: pauseReason,
			}
		}
	}

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	t.mu.Lock()
	defer t.mu.Unlock()

	elapsedSec := 0.0
	if t.hasPrev {
		elapsedSec = now.Sub(t.lastSample).Seconds()
		if elapsedSec < 0.05 {
			elapsedSec = 0.05
		}
	}

	curPerSess := make(map[sessionKey]sessionCounterSample, len(rawSessions))
	sessions := make([]web.SessionView, 0, len(rawSessions))
	peerMap := make(map[string]*web.PeerConnection)

	// Pre-populate standby configured peers so routes without active traffic remain visible.
	for peerAddr, dsts := range configuredByPeer {
		sort.Strings(dsts)
		peerMap[peerAddr] = &web.PeerConnection{
			PeerAddr:         peerAddr,
			Direction:        "Client → Server",
			Status:           "STANDBY",
			ConfiguredRoutes: dsts,
		}
	}

	var summary web.TrafficSummary
	var curMSum int
	var totalTxDelta, totalRxDelta, totalTxPktDelta, totalRxPktDelta, totalRetransDelta uint64

	for _, st := range rawSessions {
		key := sessionKey{mode: st.Mode, streamID: st.StreamID}
		cur := sessionCounterSample{
			txBytes:   st.TxBytes,
			rxBytes:   st.RxBytes,
			txPackets: st.TxPackets,
			rxPackets: st.RxPackets,
			retrans:   st.TxRetransmissions,
		}
		curPerSess[key] = cur

		var txBpsSec, rxBpsSec, txPpsSec, rxPpsSec, retransSec float64
		if t.hasPrev {
			prev, existed := t.prevPerSess[key]
			var dTx, dRx, dTxPkt, dRxPkt, dRet uint64
			if existed {
				dTx = safeSub(cur.txBytes, prev.txBytes)
				dRx = safeSub(cur.rxBytes, prev.rxBytes)
				dTxPkt = safeSub(cur.txPackets, prev.txPackets)
				dRxPkt = safeSub(cur.rxPackets, prev.rxPackets)
				dRet = safeSub(cur.retrans, prev.retrans)
			} else {
				// New session appeared since the previous tick: count its initial transfer in this interval.
				dTx = cur.txBytes
				dRx = cur.rxBytes
				dTxPkt = cur.txPackets
				dRxPkt = cur.rxPackets
				dRet = cur.retrans
			}
			totalTxDelta += dTx
			totalRxDelta += dRx
			totalTxPktDelta += dTxPkt
			totalRxPktDelta += dRxPkt
			totalRetransDelta += dRet

			txBpsSec = float64(dTx) / elapsedSec
			rxBpsSec = float64(dRx) / elapsedSec
			txPpsSec = float64(dTxPkt) / elapsedSec
			rxPpsSec = float64(dRxPkt) / elapsedSec
			retransSec = float64(dRet) / elapsedSec
		}

		retransRatio := 0.0
		if st.TxPackets > 0 {
			retransRatio = (float64(st.TxRetransmissions) / float64(st.TxPackets)) * 100.0
		}

		idleAge := formatIdleAge(st.LastActive, now)
		state := st.State
		if state == "" {
			state = "ACTIVE"
		}

		sv := web.SessionView{
			StreamID:          st.StreamID,
			Mode:              st.Mode,
			State:             state,
			TargetAddr:        st.TargetAddr,
			LocalAddr:         st.LocalAddr,
			PeerPEPAddr:       st.PeerPEPAddr,
			BandwidthBps:      st.BandwidthBps,
			LinkMTU:           st.LinkMTU,
			CurM:              st.CurM,
			FECK:              st.FEC_K,
			FECM:              st.FEC_M,
			TxBytes:           st.TxBytes,
			RxBytes:           st.RxBytes,
			TxPackets:         st.TxPackets,
			RxPackets:         st.RxPackets,
			Losses:            st.Losses,
			TxRetransmissions: st.TxRetransmissions,
			ConsecutiveOk:     st.ConsecutiveOk,
			LastActive:        st.LastActive,
			IdleAge:           idleAge,
			TxBytesPerSec:     txBpsSec,
			RxBytesPerSec:     rxBpsSec,
			TxPacketsPerSec:   txPpsSec,
			RxPacketsPerSec:   rxPpsSec,
			RetransPerSec:     retransSec,
			RetransRatioPct:   retransRatio,
		}
		sessions = append(sessions, sv)

		// Accumulate global totals
		summary.ActiveSessions++
		summary.TxBytesTotal += st.TxBytes
		summary.RxBytesTotal += st.RxBytes
		summary.TxPacketsTotal += st.TxPackets
		summary.RxPacketsTotal += st.RxPackets
		summary.RetransTotal += st.TxRetransmissions
		summary.TotalLosses += uint64(st.Losses)
		curMSum += st.CurM
		if st.CurM > summary.MaxCurM {
			summary.MaxCurM = st.CurM
		}
		if st.FEC_M > summary.MaxFECM {
			summary.MaxFECM = st.FEC_M
		}

		// Aggregate into Client <-> Server PeerConnection
		peerAddr := st.PeerPEPAddr
		if peerAddr == "" {
			peerAddr = "unknown"
		}
		pc, ok := peerMap[peerAddr]
		if !ok {
			dir := "Client → Server"
			if st.Mode == "server" {
				dir = "Client → Server (Inbound)"
			}
			pc = &web.PeerConnection{
				PeerAddr:  peerAddr,
				Direction: dir,
			}
			peerMap[peerAddr] = pc
		}
		pc.ActiveSessions++
		pc.TxBytesPerSec += txBpsSec
		pc.RxBytesPerSec += rxBpsSec
		pc.TxBytesTotal += st.TxBytes
		pc.RxBytesTotal += st.RxBytes
		pc.TxPacketsTotal += st.TxPackets
		pc.RxPacketsTotal += st.RxPackets
		pc.RetransTotal += st.TxRetransmissions
		pc.RetransPerSec += retransSec
		pc.Losses += uint64(st.Losses)
		if st.CurM > pc.MaxCurM {
			pc.MaxCurM = st.CurM
		}
		if st.FEC_M > pc.MaxFECM {
			pc.MaxFECM = st.FEC_M
		}
		if pc.LastActive == "" || st.LastActive > pc.LastActive {
			pc.LastActive = st.LastActive
			pc.IdleAge = idleAge
		}
	}

	if t.hasPrev {
		summary.TxBytesPerSec = float64(totalTxDelta) / elapsedSec
		summary.RxBytesPerSec = float64(totalRxDelta) / elapsedSec
		summary.TxBps = summary.TxBytesPerSec * 8.0
		summary.RxBps = summary.RxBytesPerSec * 8.0
		summary.TxPacketsPerSec = float64(totalTxPktDelta) / elapsedSec
		summary.RxPacketsPerSec = float64(totalRxPktDelta) / elapsedSec
		summary.RetransPerSec = float64(totalRetransDelta) / elapsedSec
	}

	if summary.TxPacketsTotal > 0 {
		summary.RetransRatioPct = (float64(summary.RetransTotal) / float64(summary.TxPacketsTotal)) * 100.0
	}
	if summary.ActiveSessions > 0 {
		summary.AvgCurM = float64(curMSum) / float64(summary.ActiveSessions)
	}

	// Finalize peer statuses
	peers := make([]web.PeerConnection, 0, len(peerMap))
	for _, pc := range peerMap {
		if pc.ActiveSessions > 0 {
			summary.ConnectedPeers++
			if pc.TxPacketsTotal > 0 {
				pc.RetransRatioPct = (float64(pc.RetransTotal) / float64(pc.TxPacketsTotal)) * 100.0
			}
			switch {
			case pc.RetransRatioPct >= 10.0 || pc.Losses >= 3:
				pc.Status = "LOSSY"
			case pc.MaxCurM > 0 || pc.RetransPerSec > 0:
				pc.Status = "DEGRADED"
			default:
				pc.Status = "CONNECTED"
			}
		}
		peers = append(peers, *pc)
	}
	summary.ConfiguredPeers = len(configuredByPeer)
	sort.Slice(peers, func(i, j int) bool {
		if (peers[i].ActiveSessions > 0) != (peers[j].ActiveSessions > 0) {
			return peers[i].ActiveSessions > 0
		}
		return peers[i].PeerAddr < peers[j].PeerAddr
	})

	// Overall health status
	switch {
	case summary.ActiveSessions == 0:
		summary.HealthStatus = "IDLE"
	case summary.RetransRatioPct >= 10.0 || summary.TotalLosses >= 3:
		summary.HealthStatus = "DEGRADED"
	case summary.MaxCurM > 0 || summary.RetransPerSec > 0:
		summary.HealthStatus = "ADAPTING"
	default:
		summary.HealthStatus = "HEALTHY"
	}

	// Append history point and compute 60s peaks
	pt := web.TrafficPoint{
		Timestamp:       now,
		TxBytesPerSec:   summary.TxBytesPerSec,
		RxBytesPerSec:   summary.RxBytesPerSec,
		TxPacketsPerSec: summary.TxPacketsPerSec,
		RxPacketsPerSec: summary.RxPacketsPerSec,
		RetransPerSec:   summary.RetransPerSec,
		ActiveSessions:  summary.ActiveSessions,
		AvgCurM:         summary.AvgCurM,
	}
	if len(t.history) >= monitorHistoryLimit {
		copy(t.history, t.history[1:])
		t.history[len(t.history)-1] = pt
	} else {
		t.history = append(t.history, pt)
	}

	for _, h := range t.history {
		if h.TxBytesPerSec > summary.PeakTxBytesPerSec {
			summary.PeakTxBytesPerSec = h.TxBytesPerSec
		}
		if h.RxBytesPerSec > summary.PeakRxBytesPerSec {
			summary.PeakRxBytesPerSec = h.RxBytesPerSec
		}
	}

	t.prevPerSess = curPerSess
	t.prevTotal = sessionCounterSample{
		txBytes:   summary.TxBytesTotal,
		rxBytes:   summary.RxBytesTotal,
		txPackets: summary.TxPacketsTotal,
		rxPackets: summary.RxPacketsTotal,
		retrans:   summary.RetransTotal,
	}
	t.lastSample = now
	t.hasPrev = true

	histCopy := make([]web.TrafficPoint, len(t.history))
	copy(histCopy, t.history)

	snap := web.DashboardSnapshot{
		CollectedAt:   now,
		UptimeSeconds: now.Sub(t.startedAt).Seconds(),
		TLSEnabled:    t.tlsOn != nil && t.tlsOn(),
		AuthEnabled:   t.authOn != nil && t.authOn(),
		OTelEnabled:   t.otelOn != nil && t.otelOn(),
		Nodes:         nodes,
		Summary:       summary,
		Runtime: web.RuntimeStats{
			Goroutines:     runtime.NumGoroutine(),
			HeapAllocBytes: mem.HeapAlloc,
			SysBytes:       mem.Sys,
		},
		Peers:    peers,
		Sessions: sessions,
		History:  histCopy,
		HF:       hfStatus,
	}
	t.latest = snap
	return snap
}

func safeSub(cur, prev uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return 0
}

func formatIdleAge(lastActiveRFC3339 string, now time.Time) string {
	if lastActiveRFC3339 == "" {
		return "-"
	}
	ts, err := time.Parse(time.RFC3339, lastActiveRFC3339)
	if err != nil {
		return "-"
	}
	d := now.Sub(ts)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Second:
		return "now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm%ds ago", int(d.Minutes()), int(d.Seconds())%60)
	default:
		return fmt.Sprintf("%dh%dm ago", int(d.Hours()), int(d.Minutes())%60)
	}
}
