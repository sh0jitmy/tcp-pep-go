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
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/trace"
)

type traceIDCtxKey struct{}

// WithTraceID returns a child context carrying traceID for structured log correlation.
func WithTraceID(ctx context.Context, traceID string) context.Context {
	if traceID == "" {
		return ctx
	}
	return context.WithValue(ctx, traceIDCtxKey{}, traceID)
}

// TraceIDFromContext extracts the trace ID stored in ctx, if any.
func TraceIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(traceIDCtxKey{}).(string); ok {
		return v
	}
	return ""
}

// NewTraceID generates a 128-bit lowercase hexadecimal trace identifier.
func NewTraceID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%032x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// LogConfig configures structured logging and built-in log file rotation.
type LogConfig struct {
	// Format selects "json" (default, recommended for Fluent Bit / Loki) or "text".
	Format string
	// Level selects "debug", "info" (default), "warn", or "error".
	Level string
	// FilePath enables writing logs to a rotating file (0600 permissions). Empty logs to stderr only.
	FilePath string
	// AlsoStderr duplicates logs to stderr when FilePath is set.
	AlsoStderr bool
	// MaxSizeBytes rotates the active log file once it reaches this size (default: 50 MiB).
	MaxSizeBytes int64
	// MaxBackups limits the number of rotated backup files retained (0 keeps all).
	MaxBackups int
	// MaxAgeDays deletes rotated backup files older than this many days (0 disables age pruning).
	MaxAgeDays int
	// Compress gzip-compresses rotated log files.
	Compress bool
}

// DefaultLogConfig returns production defaults for structured rotatable logging.
func DefaultLogConfig() LogConfig {
	return LogConfig{
		Format:       "json",
		Level:        "info",
		MaxSizeBytes: 50 * 1024 * 1024,
		MaxBackups:   5,
		MaxAgeDays:   30,
		Compress:     true,
	}
}

// RotatingFileWriter is a thread-safe io.WriteCloser that rotates log files by size,
// prunes backups by count and age, optionally gzip-compresses rotated files, and
// supports SIGHUP Reopen() for compatibility with external logrotate.
type RotatingFileWriter struct {
	mu           sync.Mutex
	path         string
	maxSizeBytes int64
	maxBackups   int
	maxAge       time.Duration
	compress     bool

	file    *os.File
	curSize int64
	seq     int
}

// NewRotatingFileWriter opens or creates path (mode 0600) and initializes rotation state.
func NewRotatingFileWriter(cfg LogConfig) (*RotatingFileWriter, error) {
	if cfg.FilePath == "" {
		return nil, fmt.Errorf("log file path must not be empty")
	}
	maxSize := cfg.MaxSizeBytes
	if maxSize <= 0 {
		maxSize = 50 * 1024 * 1024
	}
	var maxAge time.Duration
	if cfg.MaxAgeDays > 0 {
		maxAge = time.Duration(cfg.MaxAgeDays) * 24 * time.Hour
	}

	w := &RotatingFileWriter{
		path:         cfg.FilePath,
		maxSizeBytes: maxSize,
		maxBackups:   cfg.MaxBackups,
		maxAge:       maxAge,
		compress:     cfg.Compress,
	}
	if err := w.openExistingOrNewLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

// Write appends p to the active log file, rotating first if writing p would exceed maxSizeBytes.
func (w *RotatingFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.file == nil {
		if err := w.openExistingOrNewLocked(); err != nil {
			return 0, err
		}
	}

	if w.curSize > 0 && w.curSize+int64(len(p)) > w.maxSizeBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}

	n, err := w.file.Write(p)
	w.curSize += int64(n)
	return n, err
}

// Rotate forces an immediate log rotation (useful for manual maintenance or tests).
func (w *RotatingFileWriter) Rotate() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.rotateLocked()
}

// Reopen closes and reopens the configured log path (compatible with external logrotate + SIGHUP).
func (w *RotatingFileWriter) Reopen() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	return w.openExistingOrNewLocked()
}

// Close flushes and closes the underlying file handle.
func (w *RotatingFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func (w *RotatingFileWriter) openExistingOrNewLocked() error {
	dir := filepath.Dir(w.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create log directory %s: %w", dir, err)
		}
	}
	// #nosec G304 -- operator-configured log file path
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open log file %s: %w", w.path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	w.file = f
	w.curSize = info.Size()
	return nil
}

func (w *RotatingFileWriter) rotateLocked() error {
	if w.file != nil {
		_ = w.file.Sync()
		_ = w.file.Close()
		w.file = nil
	}

	if _, err := os.Stat(w.path); err == nil {
		w.seq++
		backupPath := w.backupFilePath(time.Now(), w.seq)
		if err := os.Rename(w.path, backupPath); err != nil {
			return fmt.Errorf("rename log file for rotation: %w", err)
		}
		if w.compress {
			if err := compressLogFile(backupPath); err != nil {
				// Keep uncompressed backup rather than losing logs.
				_, _ = fmt.Fprintf(os.Stderr, "[obs] log compression failed for %s: %v\n", backupPath, err)
			}
		}
	}

	if err := w.openExistingOrNewLocked(); err != nil {
		return err
	}
	w.pruneBackupsLocked()
	return nil
}

func (w *RotatingFileWriter) backupFilePath(ts time.Time, seq int) string {
	dir := filepath.Dir(w.path)
	base := filepath.Base(w.path)
	ext := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, ext)
	stamp := ts.UTC().Format("20060102T150405.000")
	return filepath.Join(dir, fmt.Sprintf("%s-%s-%03d%s", prefix, stamp, seq%1000, ext))
}

func (w *RotatingFileWriter) pruneBackupsLocked() {
	dir := filepath.Dir(w.path)
	base := filepath.Base(w.path)
	ext := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, ext) + "-"

	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}

	type backupInfo struct {
		path    string
		modTime time.Time
	}
	var backups []backupInfo
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		if !strings.HasSuffix(name, ext) && !strings.HasSuffix(name, ext+".gz") {
			continue
		}
		info, statErr := entry.Info()
		if statErr != nil {
			continue
		}
		backups = append(backups, backupInfo{
			path:    filepath.Join(dir, name),
			modTime: info.ModTime(),
		})
	}

	// Sort newest first so we retain the most recent MaxBackups files.
	sort.Slice(backups, func(i, j int) bool {
		if backups[i].modTime.Equal(backups[j].modTime) {
			return backups[i].path > backups[j].path
		}
		return backups[i].modTime.After(backups[j].modTime)
	})

	cutoff := time.Time{}
	if w.maxAge > 0 {
		cutoff = time.Now().Add(-w.maxAge)
	}

	for idx, b := range backups {
		tooMany := w.maxBackups > 0 && idx >= w.maxBackups
		tooOld := !cutoff.IsZero() && b.modTime.Before(cutoff)
		if tooMany || tooOld {
			_ = os.Remove(b.path)
		}
	}
}

func compressLogFile(srcPath string) error {
	// #nosec G304 -- internal rotated backup path under configured log dir
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	dstPath := srcPath + ".gz"
	// #nosec G304 -- internal rotated backup path under configured log dir
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(out)
	if _, err := io.Copy(gz, in); err != nil {
		_ = gz.Close()
		_ = out.Close()
		_ = os.Remove(dstPath)
		return err
	}
	if err := gz.Close(); err != nil {
		_ = out.Close()
		_ = os.Remove(dstPath)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dstPath)
		return err
	}
	return os.Remove(srcPath)
}

// traceContextHandler wraps an slog.Handler to automatically inject OTel trace_id/span_id
// (or fallback context trace_id) into every structured log record.
type traceContextHandler struct {
	slog.Handler
}

func (h *traceContextHandler) Handle(ctx context.Context, r slog.Record) error {
	if ctx != nil {
		if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
			r.AddAttrs(
				slog.String("trace_id", sc.TraceID().String()),
				slog.String("span_id", sc.SpanID().String()),
			)
			return h.Handler.Handle(ctx, r)
		}
		if tid := TraceIDFromContext(ctx); tid != "" {
			r.AddAttrs(slog.String("trace_id", tid))
		}
	}
	return h.Handler.Handle(ctx, r)
}

func (h *traceContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &traceContextHandler{Handler: h.Handler.WithAttrs(attrs)}
}

func (h *traceContextHandler) WithGroup(name string) slog.Handler {
	return &traceContextHandler{Handler: h.Handler.WithGroup(name)}
}

// LoggerController holds the configured structured logger and optional rotating file handle.
type LoggerController struct {
	Logger  *slog.Logger
	rotator *RotatingFileWriter
}

// Reopen reopens the active log file (for SIGHUP / external logrotate integration).
func (lc *LoggerController) Reopen() error {
	if lc == nil || lc.rotator == nil {
		return nil
	}
	return lc.rotator.Reopen()
}

// Rotate forces an immediate log file rotation.
func (lc *LoggerController) Rotate() error {
	if lc == nil || lc.rotator == nil {
		return nil
	}
	return lc.rotator.Rotate()
}

// Close closes the underlying rotating file handle if present.
func (lc *LoggerController) Close() error {
	if lc == nil || lc.rotator == nil {
		return nil
	}
	return lc.rotator.Close()
}

// ParseLogLevel parses a log level string into slog.Level.
func ParseLogLevel(level string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// InitLogger builds a structured slog.Logger with optional rotating file output,
// sets it as the process-wide slog default (routing stdlib log.Printf through slog),
// and returns a LoggerController for lifecycle management.
func InitLogger(cfg LogConfig) (*LoggerController, error) {
	var out io.Writer = os.Stderr
	var rotator *RotatingFileWriter

	if cfg.FilePath != "" {
		var err error
		rotator, err = NewRotatingFileWriter(cfg)
		if err != nil {
			return nil, err
		}
		if cfg.AlsoStderr {
			out = io.MultiWriter(os.Stderr, rotator)
		} else {
			out = rotator
		}
	}

	opts := &slog.HandlerOptions{
		Level: ParseLogLevel(cfg.Level),
	}
	var baseHandler slog.Handler
	if strings.EqualFold(strings.TrimSpace(cfg.Format), "text") {
		baseHandler = slog.NewTextHandler(out, opts)
	} else {
		baseHandler = slog.NewJSONHandler(out, opts)
	}

	logger := slog.New(&traceContextHandler{Handler: baseHandler})
	slog.SetDefault(logger)

	return &LoggerController{
		Logger:  logger,
		rotator: rotator,
	}, nil
}

// Audit emits a structured security/control audit log record tagged with log_type="audit"
// so downstream log pipelines (Fluent Bit / Loki / SIEM) can route audit trails independently.
func Audit(ctx context.Context, event string, attrs ...any) {
	all := make([]any, 0, len(attrs)+4)
	all = append(all, slog.String("log_type", "audit"), slog.String("event", event))
	all = append(all, attrs...)
	slog.Default().InfoContext(ctx, "audit event", all...)
}
