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

import "errors"

// Compact HF payload envelope flag bits (lower 4 bits of envelope byte 0).
const (
	EnvFlagCompressed      byte = 1 << 0
	EnvFlagDelta           byte = 1 << 1
	EnvFlagCoalesced       byte = 1 << 2
	EnvFlagEncryptedBypass byte = 1 << 3
)

// ErrEpochMismatch indicates the incoming HF envelope epoch does not match the local context.
var ErrEpochMismatch = errors.New("hf context epoch mismatch")

// StreamPipeline runs the per-stream HF payload transformation pipeline:
// Security boundary check -> Delta encoding -> Adaptive compression -> Compact envelope.
type StreamPipeline struct {
	streamID          uint16
	globalBoundary    SecurityBoundary
	routeBoundary     SecurityBoundary
	autoDetectEnc     bool
	entropyThreshold  float64
	enableCompression bool
	enableDelta       bool

	compressor *AdaptiveCompressor
	delta      *DeltaCodec
	contexts   *ContextTable
	metrics    *Metrics
}

// NewStreamPipeline constructs a StreamPipeline bound to a specific stream context.
func NewStreamPipeline(
	streamID uint16,
	cfg Config,
	routeBoundary SecurityBoundary,
	enableComp, enableDelta bool,
	compressor *AdaptiveCompressor,
	contexts *ContextTable,
	metrics *Metrics,
) *StreamPipeline {
	deltaCfg := cfg.Delta
	deltaCfg.Enabled = cfg.Delta.Enabled && enableDelta
	return &StreamPipeline{
		streamID:          streamID,
		globalBoundary:    cfg.SecurityBoundary,
		routeBoundary:     routeBoundary,
		autoDetectEnc:     cfg.AutoDetectEncrypted,
		entropyThreshold:  cfg.EntropyThreshold,
		enableCompression: cfg.Compression.Enabled && enableComp,
		enableDelta:       deltaCfg.Enabled,
		compressor:        compressor,
		delta:             NewDeltaCodec(deltaCfg, metrics),
		contexts:          contexts,
		metrics:           metrics,
	}
}

// ResetState resets stateful codecs (e.g. Delta reference) upon context resynchronization.
func (sp *StreamPipeline) ResetState() {
	sp.delta.Reset()
}

// Encode transforms a payload (or coalesced batch) into a compact HF wire envelope:
//
//	Byte 0: [Epoch (4b) | Flags (4b)]
//	Byte 1 (only when Delta enabled & refID != 0): [RefID (8b)]
//	Bytes N..: Transformed payload
func (sp *StreamPipeline) Encode(payload []byte, isCoalesced bool) []byte {
	epoch := uint8(1)
	if entry, ok := sp.contexts.Get(sp.streamID); ok && entry.Epoch > 0 {
		epoch = entry.Epoch
	}

	bypass, _ := ShouldBypassInspection(sp.globalBoundary, sp.routeBoundary, sp.autoDetectEnc, sp.entropyThreshold, payload)
	if bypass && sp.metrics != nil {
		sp.metrics.EncryptionBypassCount.Add(1)
		sp.metrics.EncryptionBypassBytes.Add(uint64(len(payload)))
	}

	var flags byte
	if isCoalesced {
		flags |= EnvFlagCoalesced
	}
	if bypass {
		flags |= EnvFlagEncryptedBypass
	}

	work := payload
	var refID uint8
	var isDelta bool
	if sp.enableDelta && !bypass {
		work, isDelta, refID = sp.delta.Encode(work, bypass)
		if isDelta {
			flags |= EnvFlagDelta
		}
	}

	if sp.enableCompression && !bypass && sp.compressor != nil {
		compressed, ok := sp.compressor.Compress(work, bypass)
		if ok {
			work = compressed
			flags |= EnvFlagCompressed
		}
	} else if bypass && sp.metrics != nil {
		sp.metrics.CompressionSkippedEncrypted.Add(1)
	}

	// Compact header: 2 bytes if delta tracking is active (to carry RefID), 1 byte otherwise.
	// To keep framing unambiguous, we always include a 2-byte envelope header:
	// [Epoch(4b)|Flags(4b)] [RefID(8b)] — only 2 bytes total!
	out := make([]byte, 2+len(work))
	out[0] = ((epoch & 0x0F) << 4) | (flags & 0x0F)
	out[1] = refID
	copy(out[2:], work)
	return out
}

// Decode validates the HF context epoch and reverses compression, delta, and coalescing.
// Returns the reconstructed list of original payloads, or an error triggering context resync.
func (sp *StreamPipeline) Decode(envelope []byte) ([][]byte, error) {
	if len(envelope) < 2 {
		return nil, errors.New("hf envelope too short")
	}

	epoch := envelope[0] >> 4
	flags := envelope[0] & 0x0F
	refID := envelope[1]
	body := envelope[2:]

	if sp.contexts != nil {
		if ok, _ := sp.contexts.ValidateEpoch(sp.streamID, epoch); !ok {
			return nil, ErrEpochMismatch
		}
	}

	var err error
	work := body

	if flags&EnvFlagCompressed != 0 {
		work, err = Decompress(work, 256*1024)
		if err != nil {
			return nil, err
		}
	}

	isDelta := flags&EnvFlagDelta != 0
	if isDelta || refID != 0 {
		work, err = sp.delta.Decode(work, isDelta, refID)
		if err != nil {
			return nil, err
		}
	}

	if flags&EnvFlagCoalesced != 0 {
		return UnpackCoalesced(work)
	}

	out := make([]byte, len(work))
	copy(out, work)
	return [][]byte{out}, nil
}
