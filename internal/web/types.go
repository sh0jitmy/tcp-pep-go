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

package web

import (
	"time"

	"tcp-pep-go/hf"
)

// RouteEntry describes a configured Client-PEP routing rule.
type RouteEntry struct {
	OriginalDst string `json:"original_dst"`
	ServerPEP   string `json:"server_pep"`
	Priority    string `json:"priority,omitempty"`
	Boundary    string `json:"boundary,omitempty"`
}

// NodeView summarizes a PEP daemon instance (Client-PEP or Server-PEP).
type NodeView struct {
	Mode             string       `json:"mode"`
	ListenAddr       string       `json:"listen_addr"`
	UDPAddr          string       `json:"udp_addr,omitempty"`
	MTU              int          `json:"mtu"`
	BandwidthBps     int          `json:"bandwidth_bps"`
	FECK             int          `json:"fec_k"`
	FECM             int          `json:"fec_m"`
	IdleTimeoutSec   int          `json:"idle_timeout_sec"`
	HFEnabled        bool         `json:"hf_enabled"`
	ConfiguredRoutes []RouteEntry `json:"configured_routes,omitempty"`
}

// TrafficSummary aggregates real-time 1-second rates, cumulative totals, and link health.
type TrafficSummary struct {
	ActiveSessions    int     `json:"active_sessions"`
	ConnectedPeers    int     `json:"connected_peers"`
	ConfiguredPeers   int     `json:"configured_peers"`
	TxBytesTotal      uint64  `json:"tx_bytes_total"`
	RxBytesTotal      uint64  `json:"rx_bytes_total"`
	TxPacketsTotal    uint64  `json:"tx_packets_total"`
	RxPacketsTotal    uint64  `json:"rx_packets_total"`
	RetransTotal      uint64  `json:"retrans_total"`
	TxBytesPerSec     float64 `json:"tx_bytes_per_sec"`
	RxBytesPerSec     float64 `json:"rx_bytes_per_sec"`
	TxBps             float64 `json:"tx_bps"`
	RxBps             float64 `json:"rx_bps"`
	TxPacketsPerSec   float64 `json:"tx_packets_per_sec"`
	RxPacketsPerSec   float64 `json:"rx_packets_per_sec"`
	RetransPerSec     float64 `json:"retrans_per_sec"`
	RetransRatioPct   float64 `json:"retrans_ratio_pct"`
	PeakTxBytesPerSec float64 `json:"peak_tx_bytes_per_sec"`
	PeakRxBytesPerSec float64 `json:"peak_rx_bytes_per_sec"`
	AvgCurM           float64 `json:"avg_cur_m"`
	MaxCurM           int     `json:"max_cur_m"`
	MaxFECM           int     `json:"max_fec_m"`
	TotalLosses       uint64  `json:"total_losses"`
	HealthStatus      string  `json:"health_status"`
}

// RuntimeStats captures lightweight Go runtime telemetry.
type RuntimeStats struct {
	Goroutines     int    `json:"goroutines"`
	HeapAllocBytes uint64 `json:"heap_alloc_bytes"`
	SysBytes       uint64 `json:"sys_bytes"`
}

// PeerConnection represents an aggregated Client-PEP <-> Server-PEP tunnel link.
type PeerConnection struct {
	PeerAddr         string   `json:"peer_addr"`
	Direction        string   `json:"direction"` // "Client -> Server" or "Client -> Local Server"
	Status           string   `json:"status"`    // "CONNECTED", "DEGRADED", "LOSSY", "STANDBY"
	ActiveSessions   int      `json:"active_sessions"`
	ConfiguredRoutes []string `json:"configured_routes,omitempty"`
	TxBytesPerSec    float64  `json:"tx_bytes_per_sec"`
	RxBytesPerSec    float64  `json:"rx_bytes_per_sec"`
	TxBytesTotal     uint64   `json:"tx_bytes_total"`
	RxBytesTotal     uint64   `json:"rx_bytes_total"`
	TxPacketsTotal   uint64   `json:"tx_packets_total"`
	RxPacketsTotal   uint64   `json:"rx_packets_total"`
	RetransTotal     uint64   `json:"retrans_total"`
	RetransPerSec    float64  `json:"retrans_per_sec"`
	RetransRatioPct  float64  `json:"retrans_ratio_pct"`
	Losses           uint64   `json:"losses"`
	MaxCurM          int      `json:"max_cur_m"`
	MaxFECM          int      `json:"max_fec_m"`
	LastActive       string   `json:"last_active,omitempty"`
	IdleAge          string   `json:"idle_age,omitempty"`
}

// SessionView represents an active stream session augmented with 1-second traffic and retransmission rates.
type SessionView struct {
	StreamID          uint16  `json:"stream_id"`
	Mode              string  `json:"mode"`
	State             string  `json:"state"`
	TargetAddr        string  `json:"target_addr"`
	LocalAddr         string  `json:"local_addr,omitempty"`
	PeerPEPAddr       string  `json:"peer_pep_addr,omitempty"`
	BandwidthBps      int     `json:"bandwidth_bps,omitempty"`
	LinkMTU           int     `json:"link_mtu,omitempty"`
	CurM              int     `json:"cur_m"`
	FECK              int     `json:"fec_k"`
	FECM              int     `json:"fec_m"`
	TxBytes           uint64  `json:"tx_bytes"`
	RxBytes           uint64  `json:"rx_bytes"`
	TxPackets         uint64  `json:"tx_packets"`
	RxPackets         uint64  `json:"rx_packets"`
	Losses            uint32  `json:"losses"`
	TxRetransmissions uint64  `json:"tx_retransmissions"`
	ConsecutiveOk     int     `json:"consecutive_ok"`
	LastActive        string  `json:"last_active"`
	IdleAge           string  `json:"idle_age"`
	TxBytesPerSec     float64 `json:"tx_bytes_per_sec"`
	RxBytesPerSec     float64 `json:"rx_bytes_per_sec"`
	TxPacketsPerSec   float64 `json:"tx_packets_per_sec"`
	RxPacketsPerSec   float64 `json:"rx_packets_per_sec"`
	RetransPerSec     float64 `json:"retrans_per_sec"`
	RetransRatioPct   float64 `json:"retrans_ratio_pct"`
}

// TrafficPoint is one 1-second sample stored in the 60-second rolling history ring.
type TrafficPoint struct {
	Timestamp       time.Time `json:"timestamp"`
	TxBytesPerSec   float64   `json:"tx_bytes_per_sec"`
	RxBytesPerSec   float64   `json:"rx_bytes_per_sec"`
	TxPacketsPerSec float64   `json:"tx_packets_per_sec"`
	RxPacketsPerSec float64   `json:"rx_packets_per_sec"`
	RetransPerSec   float64   `json:"retrans_per_sec"`
	ActiveSessions  int       `json:"active_sessions"`
	AvgCurM         float64   `json:"avg_cur_m"`
}

// HFStatus bundles HF-IP PEP bandwidth optimization metrics and live radio link state.
type HFStatus struct {
	Metrics     hf.MetricsSnapshot `json:"metrics"`
	Link        hf.LinkState       `json:"link"`
	CanTransmit bool               `json:"can_transmit"`
	PauseReason string             `json:"pause_reason,omitempty"`
}

// DashboardSnapshot is the full real-time state rendered by the HTMX dashboard and /api/monitor.
type DashboardSnapshot struct {
	CollectedAt   time.Time        `json:"collected_at"`
	UptimeSeconds float64          `json:"uptime_seconds"`
	TLSEnabled    bool             `json:"tls_enabled"`
	AuthEnabled   bool             `json:"auth_enabled"`
	OTelEnabled   bool             `json:"otel_enabled"`
	Nodes         []NodeView       `json:"nodes,omitempty"`
	Summary       TrafficSummary   `json:"summary"`
	Runtime       RuntimeStats     `json:"runtime"`
	Peers         []PeerConnection `json:"peers,omitempty"`
	Sessions      []SessionView    `json:"sessions,omitempty"`
	History       []TrafficPoint   `json:"history,omitempty"`
	HF            *HFStatus        `json:"hf,omitempty"`
}

// LinkUpdateRequest carries HF link control updates submitted via the HTMX admin form.
type LinkUpdateRequest struct {
	EffectiveBps *int
	Modulation   string
	SNR          float64
	ARQState     *hf.ARQState
	DuplexState  *hf.DuplexState
	ALEState     *hf.ALEState
	ALEChannel   string
}

// DataProvider supplies live PEP snapshots and optional HF link control to the HTMX handler.
type DataProvider interface {
	Snapshot() DashboardSnapshot
	UpdateLink(req LinkUpdateRequest) (*hf.LinkState, error)
}
