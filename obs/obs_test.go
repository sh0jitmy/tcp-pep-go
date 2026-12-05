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

package obs

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tcp-pep-go/hf"

	"go.opentelemetry.io/otel"
)

func TestRotatingFileWriter_SizeGzipRetentionAndReopen(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "pep.log")

	w, err := NewRotatingFileWriter(LogConfig{
		FilePath:     logPath,
		MaxSizeBytes: 256,
		MaxBackups:   2,
		MaxAgeDays:   7,
		Compress:     true,
	})
	if err != nil {
		t.Fatalf("NewRotatingFileWriter failed: %v", err)
	}
	defer func() { _ = w.Close() }()

	// Create a backdated old backup to verify MaxAgeDays pruning
	stalePath := filepath.Join(dir, "pep-20200101T000000.000-000.log.gz")
	if err := os.WriteFile(stalePath, []byte("old"), 0o600); err != nil {
		t.Fatalf("write stale backup failed: %v", err)
	}
	oldTime := time.Now().Add(-30 * 24 * time.Hour)
	if err := os.Chtimes(stalePath, oldTime, oldTime); err != nil {
		t.Fatalf("Chtimes failed: %v", err)
	}

	// Write 12 records of ~80 bytes each -> triggers multiple rotations
	for i := 0; i < 12; i++ {
		line := strings.Repeat("A", 75) + "\n"
		if _, err := w.Write([]byte(line)); err != nil {
			t.Fatalf("Write %d failed: %v", i, err)
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Verify active file exists with 0600 permissions
	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat active log failed: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("expected active log mode 0600, got %o", info.Mode().Perm())
	}

	// Verify stale backup was pruned and retained .gz backups <= MaxBackups (2)
	if _, err := os.Stat(stalePath); !os.IsNotExist(err) {
		t.Errorf("expected stale backup older than MaxAgeDays to be removed")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	var gzBackups []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "pep-") && strings.HasSuffix(e.Name(), ".log.gz") {
			gzBackups = append(gzBackups, filepath.Join(dir, e.Name()))
		}
	}
	if len(gzBackups) == 0 || len(gzBackups) > 2 {
		t.Fatalf("expected 1..2 gzipped backups (MaxBackups=2), got %d: %v", len(gzBackups), gzBackups)
	}

	// Verify rotated .gz archive decompresses cleanly
	// #nosec G304 -- path inside t.TempDir()
	gzFile, err := os.Open(gzBackups[0])
	if err != nil {
		t.Fatalf("open gz backup failed: %v", err)
	}
	gzReader, err := gzip.NewReader(gzFile)
	if err != nil {
		_ = gzFile.Close()
		t.Fatalf("gzip.NewReader failed: %v", err)
	}
	plain, err := io.ReadAll(gzReader)
	_ = gzReader.Close()
	_ = gzFile.Close()
	if err != nil || !strings.Contains(string(plain), "AAAAA") {
		t.Fatalf("decompressed rotated log invalid: err=%v len=%d", err, len(plain))
	}

	// Simulate external logrotate (rename active file + Reopen on SIGHUP)
	movedPath := filepath.Join(dir, "pep.log.1")
	if err := os.Rename(logPath, movedPath); err != nil {
		t.Fatalf("external rename failed: %v", err)
	}
	if err := w.Reopen(); err != nil {
		t.Fatalf("Reopen failed: %v", err)
	}
	if _, err := w.Write([]byte("after-reopen\n")); err != nil {
		t.Fatalf("Write after Reopen failed: %v", err)
	}
	// #nosec G304 -- path inside t.TempDir()
	reopenedContent, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(reopenedContent), "after-reopen") {
		t.Fatalf("expected reopened log file to contain new entry, got %q (err=%v)", string(reopenedContent), err)
	}
}

func TestLogger_AuditAndOTelTraceCorrelation(t *testing.T) {
	ctx := context.Background()
	tel, err := InitOTel(ctx, OTelConfig{ServiceName: "tcp-pep-test"})
	if err != nil {
		t.Fatalf("InitOTel failed: %v", err)
	}
	defer func() { _ = tel.Shutdown(ctx) }()

	logPath := filepath.Join(t.TempDir(), "audit.log")
	lc, err := InitLogger(LogConfig{
		Format:       "json",
		Level:        "debug",
		FilePath:     logPath,
		MaxSizeBytes: 1024 * 1024,
	})
	if err != nil {
		t.Fatalf("InitLogger failed: %v", err)
	}
	defer func() { _ = lc.Close() }()

	spanCtx, span := otel.Tracer("test").Start(ctx, "audit-check")
	expectedTraceID := span.SpanContext().TraceID().String()
	expectedSpanID := span.SpanContext().SpanID().String()

	Audit(spanCtx, "api_key_rotated", slog.String("actor", "ops-admin"))
	span.End()
	_ = lc.Close()

	// #nosec G304 -- path inside t.TempDir()
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	var record map[string]any
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatalf("invalid JSON log record %q: %v", string(raw), err)
	}
	if record["log_type"] != "audit" || record["event"] != "api_key_rotated" {
		t.Errorf("expected audit fields, got %+v", record)
	}
	if record["trace_id"] != expectedTraceID || record["span_id"] != expectedSpanID {
		t.Errorf("trace correlation mismatch: got (%v, %v), want (%s, %s)",
			record["trace_id"], record["span_id"], expectedTraceID, expectedSpanID)
	}
}

func TestOTel_OTLPHTTPExportTracesAndMetrics(t *testing.T) {
	var traceRequests atomic.Int64
	var metricRequests atomic.Int64

	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if len(body) > 0 {
			switch r.URL.Path {
			case "/v1/traces":
				traceRequests.Add(1)
			case "/v1/metrics":
				metricRequests.Add(1)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	ctx := context.Background()
	tel, err := InitOTel(ctx, OTelConfig{
		ServiceName:    "tcp-pep-e2e-collector-test",
		ServiceVersion: "test",
		Endpoint:       collector.URL,
		Insecure:       true,
		ExportInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("InitOTel with mock collector failed: %v", err)
	}
	if !tel.OTLPEnabled() {
		t.Fatalf("expected OTLPEnabled=true")
	}

	if err := tel.RegisterPEPObservables(func() PEPMetricsSnapshot {
		snap := hf.NewMetrics().Snapshot()
		snap.InputBytes = 1000
		snap.HFTxBytes = 250
		return PEPMetricsSnapshot{
			ActiveSessions: 2,
			TxBytesTotal:   4096,
			HF:             &snap,
			Link:           &hf.LinkState{EffectiveBps: 4800},
		}
	}); err != nil {
		t.Fatalf("RegisterPEPObservables failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/stats", nil)
	spanCtx, span := tel.StartHTTPSpan(req, "/stats")
	tel.RecordHTTPRequest(spanCtx, http.MethodGet, "/stats", http.StatusOK, 12*time.Millisecond)
	tel.RecordAuthFailure(spanCtx, "http", "invalid_key")
	span.End()

	flushCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := tel.ForceFlush(flushCtx); err != nil {
		t.Fatalf("ForceFlush failed: %v", err)
	}
	if err := tel.Shutdown(flushCtx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}

	if traceRequests.Load() == 0 {
		t.Errorf("expected mock OTLP collector to receive /v1/traces export, got 0")
	}
	if metricRequests.Load() == 0 {
		t.Errorf("expected mock OTLP collector to receive /v1/metrics export, got 0")
	}
}
