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
	"fmt"
	"html/template"
	"math"
	"strconv"
	"strings"
	"time"
)

// SVGChart holds pre-computed polyline coordinates for pure server-side SVG charts.
type SVGChart struct {
	Width        int
	Height       int
	PrimaryLine  string
	PrimaryArea  string
	SecondLine   string
	SecondArea   string
	MaxLabel     string
	MidLabel     string
	SampleCount  int
	HasSecondary bool
}

// OverviewViewModel supplies template data for partials/overview.html.
type OverviewViewModel struct {
	Snapshot        DashboardSnapshot
	ThroughputChart SVGChart
	RetransChart    SVGChart
	CollectedClock  string
}

// PeersViewModel supplies template data for partials/peers.html.
type PeersViewModel struct {
	Snapshot DashboardSnapshot
}

// SessionsViewModel supplies template data for partials/sessions.html.
type SessionsViewModel struct {
	Query        string
	TotalCount   int
	MatchedCount int
	Sessions     []SessionView
	CollectedAt  string
}

// HFViewModel supplies template data for partials/hf_panel.html.
type HFViewModel struct {
	Enabled      bool
	HF           *HFStatus
	CanControl   bool
	StatusNotice string
	ErrorNotice  string
}

// DashboardPageData supplies template data for full dashboard.html and SSG rendering.
type DashboardPageData struct {
	Title       string
	Snapshot    DashboardSnapshot
	Overview    OverviewViewModel
	Peers       PeersViewModel
	Sessions    SessionsViewModel
	HF          HFViewModel
	AuthEnabled bool
	CanControl  bool
	StaticMode  bool
	BasePath    string
}

// LoginPageData supplies template data for login.html.
type LoginPageData struct {
	Title      string
	ErrorMsg   string
	TLSEnabled bool
	BasePath   string
}

func templateFuncMap() template.FuncMap {
	return template.FuncMap{
		"fmtBytes":  formatBytes,
		"fmtRate":   formatRate,
		"fmtBps":    formatBps,
		"fmtFloat1": func(v float64) string { return fmt.Sprintf("%.1f", v) },
		"fmtFloat2": func(v float64) string { return fmt.Sprintf("%.2f", v) },
		"fmtPct":    func(v float64) string { return fmt.Sprintf("%.2f%%", v) },
		"fmtUptime": formatUptime,
		"badgeClass": func(status string) string {
			switch strings.ToUpper(status) {
			case "HEALTHY", "CONNECTED", "ACTIVE", "OK", "LINKED", "IDLE":
				if strings.ToUpper(status) == "IDLE" {
					return "badge-muted"
				}
				return "badge-ok"
			case "ADAPTING", "DEGRADED", "CLOSING", "STANDBY", "WAITING_ACK", "WAIT_TX", "CALLING", "SCANNING":
				return "badge-warn"
			case "LOSSY", "CLOSED", "RETRANSMITTING", "PAUSED", "LINK_DOWN":
				return "badge-err"
			default:
				return "badge-muted"
			}
		},
		"joinStrings": func(items []string) string {
			if len(items) == 0 {
				return "-"
			}
			return strings.Join(items, ", ")
		},
		"bandwidthSavingsPct": func(inBytes, outBytes uint64) string {
			if inBytes == 0 {
				return "0.0%"
			}
			if outBytes >= inBytes {
				return "0.0%"
			}
			pct := (float64(inBytes-outBytes) / float64(inBytes)) * 100.0
			return fmt.Sprintf("%.1f%%", pct)
		},
	}
}

func formatBytes(b uint64) string {
	const (
		kb = 1024.0
		mb = 1024.0 * kb
		gb = 1024.0 * mb
	)
	v := float64(b)
	switch {
	case v >= gb:
		return fmt.Sprintf("%.2f GiB", v/gb)
	case v >= mb:
		return fmt.Sprintf("%.2f MiB", v/mb)
	case v >= kb:
		return fmt.Sprintf("%.1f KiB", v/kb)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatRate(bytesPerSec float64) string {
	if bytesPerSec < 0 {
		bytesPerSec = 0
	}
	const (
		kb = 1024.0
		mb = 1024.0 * kb
	)
	switch {
	case bytesPerSec >= mb:
		return fmt.Sprintf("%.2f MiB/s", bytesPerSec/mb)
	case bytesPerSec >= kb:
		return fmt.Sprintf("%.1f KiB/s", bytesPerSec/kb)
	default:
		return fmt.Sprintf("%.0f B/s", bytesPerSec)
	}
}

func formatBps(bps float64) string {
	if bps < 0 {
		bps = 0
	}
	switch {
	case bps >= 1_000_000:
		return fmt.Sprintf("%.2f Mbps", bps/1_000_000)
	case bps >= 1_000:
		return fmt.Sprintf("%.1f kbps", bps/1_000)
	default:
		return fmt.Sprintf("%.0f bps", bps)
	}
}

func formatUptime(seconds float64) string {
	if seconds < 0 {
		seconds = 0
	}
	d := time.Duration(seconds) * time.Second
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	hours := d / time.Hour
	d -= hours * time.Hour
	mins := d / time.Minute
	d -= mins * time.Minute
	secs := d / time.Second
	if days > 0 {
		return fmt.Sprintf("%dd %02dh %02dm %02ds", days, hours, mins, secs)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %02dm %02ds", hours, mins, secs)
	}
	if mins > 0 {
		return fmt.Sprintf("%dm %02ds", mins, secs)
	}
	return fmt.Sprintf("%ds", secs)
}

func buildOverviewViewModel(snap DashboardSnapshot) OverviewViewModel {
	txVals := make([]float64, len(snap.History))
	rxVals := make([]float64, len(snap.History))
	retVals := make([]float64, len(snap.History))
	for i, pt := range snap.History {
		txVals[i] = pt.TxBytesPerSec
		rxVals[i] = pt.RxBytesPerSec
		retVals[i] = pt.RetransPerSec
	}

	return OverviewViewModel{
		Snapshot:        snap,
		ThroughputChart: buildSVGChart(480, 120, txVals, rxVals, formatRate),
		RetransChart:    buildSVGChart(480, 120, retVals, nil, func(v float64) string { return fmt.Sprintf("%.1f/s", v) }),
		CollectedClock:  snap.CollectedAt.Format("15:04:05"),
	}
}

func buildSVGChart(width, height int, primary, secondary []float64, labelFn func(float64) string) SVGChart {
	chart := SVGChart{
		Width:        width,
		Height:       height,
		SampleCount:  len(primary),
		HasSecondary: len(secondary) > 0,
	}
	maxVal := 0.0
	for _, v := range primary {
		if v > maxVal {
			maxVal = v
		}
	}
	for _, v := range secondary {
		if v > maxVal {
			maxVal = v
		}
	}
	if maxVal <= 0 {
		maxVal = 1.0
	} else {
		maxVal *= 1.15
	}
	chart.MaxLabel = labelFn(maxVal)
	chart.MidLabel = labelFn(maxVal / 2.0)

	padX := 8.0
	padY := 10.0
	plotW := float64(width) - 2*padX
	plotH := float64(height) - 2*padY

	buildPoly := func(vals []float64) (string, string) {
		if len(vals) == 0 {
			return "", ""
		}
		var linePts strings.Builder
		var firstX, lastX float64
		n := len(vals)
		for i, v := range vals {
			var x float64
			if n > 1 {
				x = padX + (float64(i)/float64(n-1))*plotW
			} else {
				x = padX + plotW
			}
			clamped := math.Max(0, math.Min(v, maxVal))
			y := padY + plotH*(1.0-clamped/maxVal)
			if i == 0 {
				firstX = x
			}
			lastX = x
			if i > 0 {
				linePts.WriteByte(' ')
			}
			fmt.Fprintf(&linePts, "%.1f,%.1f", x, y)
		}
		line := linePts.String()
		bottomY := padY + plotH
		area := fmt.Sprintf("%.1f,%.1f %s %.1f,%.1f", firstX, bottomY, line, lastX, bottomY)
		return line, area
	}

	chart.PrimaryLine, chart.PrimaryArea = buildPoly(primary)
	if len(secondary) > 0 {
		chart.SecondLine, chart.SecondArea = buildPoly(secondary)
	}
	return chart
}

func filterSessions(all []SessionView, query string) []SessionView {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return all
	}
	out := make([]SessionView, 0, len(all))
	for _, s := range all {
		idStr := strconv.FormatUint(uint64(s.StreamID), 10)
		if strings.Contains(idStr, q) ||
			strings.Contains(strings.ToLower(s.Mode), q) ||
			strings.Contains(strings.ToLower(s.State), q) ||
			strings.Contains(strings.ToLower(s.TargetAddr), q) ||
			strings.Contains(strings.ToLower(s.LocalAddr), q) ||
			strings.Contains(strings.ToLower(s.PeerPEPAddr), q) {
			out = append(out, s)
		}
	}
	return out
}
