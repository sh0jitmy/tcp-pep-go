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
	"compress/flate"
	"errors"
	"io"
	"sync"
)

// AdaptiveCompressor applies raw DEFLATE compression only when payload size,
// security boundary, and measured compression gain meet configured thresholds (REQ-PLD-02).
type AdaptiveCompressor struct {
	cfg        CompressionConfig
	metrics    *Metrics
	writerPool sync.Pool
}

// NewAdaptiveCompressor initializes an AdaptiveCompressor with pooled flate writers.
func NewAdaptiveCompressor(cfg CompressionConfig, metrics *Metrics) *AdaptiveCompressor {
	level := cfg.Level
	if level < flate.BestSpeed || level > flate.BestCompression {
		level = flate.DefaultCompression
	}
	cfg.Level = level
	ac := &AdaptiveCompressor{
		cfg:     cfg,
		metrics: metrics,
	}
	ac.writerPool = sync.Pool{
		New: func() any {
			w, err := flate.NewWriter(io.Discard, cfg.Level)
			if err != nil {
				return nil
			}
			return w
		},
	}
	return ac
}

// Compress attempts adaptive compression. Returns (output, wasCompressed).
// If encryptedBypass is true, payload is too small, or compression gain is below MinGainRatio,
// the uncompressed payload is returned untouched.
func (ac *AdaptiveCompressor) Compress(data []byte, encryptedBypass bool) ([]byte, bool) {
	if !ac.cfg.Enabled || len(data) == 0 {
		return data, false
	}

	if encryptedBypass {
		if ac.metrics != nil {
			ac.metrics.CompressionSkippedEncrypted.Add(1)
		}
		return data, false
	}

	if len(data) < ac.cfg.MinSize {
		if ac.metrics != nil {
			ac.metrics.CompressionSkippedSmall.Add(1)
		}
		return data, false
	}

	var buf bytes.Buffer
	w, ok := ac.writerPool.Get().(*flate.Writer)
	if !ok || w == nil {
		var err error
		w, err = flate.NewWriter(&buf, ac.cfg.Level)
		if err != nil {
			return data, false
		}
	} else {
		w.Reset(&buf)
	}
	defer ac.writerPool.Put(w)

	if _, err := w.Write(data); err != nil {
		return data, false
	}
	if err := w.Close(); err != nil {
		return data, false
	}

	compressed := buf.Bytes()
	maxAllowed := int(float64(len(data)) * (1.0 - ac.cfg.MinGainRatio))
	if len(compressed) == 0 || len(compressed) >= len(data) || len(compressed) > maxAllowed {
		if ac.metrics != nil {
			ac.metrics.CompressionSkippedLowGain.Add(1)
		}
		return data, false
	}

	if ac.metrics != nil {
		ac.metrics.CompressionApplied.Add(1)
		ac.metrics.CompressionInputBytes.Add(uint64(len(data)))
		ac.metrics.CompressionOutputBytes.Add(uint64(len(compressed)))
	}

	out := make([]byte, len(compressed))
	copy(out, compressed)
	return out, true
}

// Decompress inflates a raw DEFLATE compressed payload, enforcing a safety expansion cap.
func Decompress(data []byte, maxOutputBytes int) ([]byte, error) {
	if maxOutputBytes <= 0 {
		maxOutputBytes = 256 * 1024
	}
	r := flate.NewReader(bytes.NewReader(data))
	defer func() { _ = r.Close() }()

	limited := io.LimitReader(r, int64(maxOutputBytes)+1)
	out, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(out) > maxOutputBytes {
		return nil, errors.New("decompressed payload exceeds safety limit")
	}
	return out, nil
}
