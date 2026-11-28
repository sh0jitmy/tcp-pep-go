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
	"strings"
	"time"
)

// Priority represents the QoS priority class for HF traffic (REQ-QOS-01).
// Lower numeric values indicate higher transmission priority.
type Priority uint8

const (
	// PriorityControlEmergency is the highest priority class (control / emergency).
	PriorityControlEmergency Priority = 0
	// PriorityPositionStatus is for periodic position / situational awareness / telemetry.
	PriorityPositionStatus Priority = 1
	// PriorityNormal is for standard interactive or operational traffic.
	PriorityNormal Priority = 2
	// PriorityBulk is the lowest priority class (bulk file transfer / background sync).
	PriorityBulk Priority = 3

	// NumPriorityClasses is the total number of priority classes.
	NumPriorityClasses = 4
)

// String returns the canonical string name of the Priority class.
func (p Priority) String() string {
	switch p {
	case PriorityControlEmergency:
		return "control"
	case PriorityPositionStatus:
		return "position"
	case PriorityNormal:
		return "normal"
	case PriorityBulk:
		return "bulk"
	default:
		return "normal"
	}
}

// ParsePriority parses a string priority name into a Priority value.
func ParsePriority(s string) Priority {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "control", "emergency", "p0":
		return PriorityControlEmergency
	case "position", "status", "telemetry", "p1":
		return PriorityPositionStatus
	case "bulk", "low", "p3":
		return PriorityBulk
	default:
		return PriorityNormal
	}
}

// SecurityBoundary specifies where the PEP operates relative to encryption (REQ-SEC-01).
type SecurityBoundary string

const (
	// BoundaryRed indicates cleartext side (application/payload optimization allowed).
	BoundaryRed SecurityBoundary = "red"
	// BoundaryBlack indicates ciphertext side (bypass compression, delta, and app caching).
	BoundaryBlack SecurityBoundary = "black"
)

// ParseSecurityBoundary parses a string boundary specification.
func ParseSecurityBoundary(s string) SecurityBoundary {
	if strings.EqualFold(strings.TrimSpace(s), string(BoundaryBlack)) {
		return BoundaryBlack
	}
	return BoundaryRed
}

// CoalesceConfig controls small-packet payload coalescing (REQ-PLD-01).
type CoalesceConfig struct {
	Enabled     bool
	MaxBytes    int
	MaxHoldTime time.Duration
}

// CompressionConfig controls adaptive payload compression (REQ-PLD-02).
type CompressionConfig struct {
	Enabled      bool
	MinSize      int
	MinGainRatio float64 // Minimum fractional reduction required (e.g. 0.05 = 5%)
	Level        int     // flate compression level (1..9, default 6)
}

// DeltaConfig controls stateful delta payload transfer (REQ-PLD-03).
type DeltaConfig struct {
	Enabled       bool
	MinSize       int
	MaxDeltaRatio float64 // Use delta only if deltaLen <= fullLen * MaxDeltaRatio
	MaxStateBytes int     // Upper bound on per-stream reference state
}

// CacheConfig controls local proxy caching and surrogate responses (REQ-PLD-04).
type CacheConfig struct {
	Enabled    bool
	DefaultTTL time.Duration
	MaxBytes   int64
}

// ACKConfig controls ACK suppression and NAK/LQR aggregation (REQ-TRN-02).
type ACKConfig struct {
	SuppressStandalone bool
	AggregateInterval  time.Duration
	BatchNAK           bool
}

// ClassQoSConfig configures TTL and buffer limits for a single priority class (REQ-QOS-01..03).
type ClassQoSConfig struct {
	TTL        time.Duration
	MaxPackets int
	MaxBytes   int64
}

// ResourceConfig enforces hard memory, buffer, and concurrency limits (REQ-RES-01).
type ResourceConfig struct {
	MaxSessions         int
	MaxTotalBufferBytes int64
}

// LinkConfig configures initial HF link parameters (REQ-LNK-01..04).
type LinkConfig struct {
	InitialBps int
	HalfDuplex bool
	MTU        int
}

// Config is the top-level HF-IP PEP configuration.
type Config struct {
	Enabled             bool
	SecurityBoundary    SecurityBoundary
	AutoDetectEncrypted bool
	EntropyThreshold    float64
	Coalesce            CoalesceConfig
	Compression         CompressionConfig
	Delta               DeltaConfig
	Cache               CacheConfig
	ACK                 ACKConfig
	QoS                 [NumPriorityClasses]ClassQoSConfig
	Resources           ResourceConfig
	Link                LinkConfig
}

// DefaultConfig returns a production-ready default HF-IP PEP configuration.
func DefaultConfig() Config {
	return Config{
		Enabled:             true,
		SecurityBoundary:    BoundaryRed,
		AutoDetectEncrypted: true,
		EntropyThreshold:    7.5,
		Coalesce: CoalesceConfig{
			Enabled:     true,
			MaxBytes:    900,
			MaxHoldTime: 60 * time.Millisecond,
		},
		Compression: CompressionConfig{
			Enabled:      true,
			MinSize:      48,
			MinGainRatio: 0.05,
			Level:        6,
		},
		Delta: DeltaConfig{
			Enabled:       true,
			MinSize:       32,
			MaxDeltaRatio: 0.75,
			MaxStateBytes: 16 * 1024,
		},
		Cache: CacheConfig{
			Enabled:    false,
			DefaultTTL: 10 * time.Second,
			MaxBytes:   1 * 1024 * 1024,
		},
		ACK: ACKConfig{
			SuppressStandalone: true,
			AggregateInterval:  80 * time.Millisecond,
			BatchNAK:           true,
		},
		QoS: [NumPriorityClasses]ClassQoSConfig{
			PriorityControlEmergency: {TTL: 60 * time.Second, MaxPackets: 128, MaxBytes: 256 * 1024},
			PriorityPositionStatus:   {TTL: 5 * time.Second, MaxPackets: 128, MaxBytes: 256 * 1024},
			PriorityNormal:           {TTL: 30 * time.Second, MaxPackets: 256, MaxBytes: 512 * 1024},
			PriorityBulk:             {TTL: 120 * time.Second, MaxPackets: 256, MaxBytes: 512 * 1024},
		},
		Resources: ResourceConfig{
			MaxSessions:         64,
			MaxTotalBufferBytes: 2 * 1024 * 1024,
		},
		Link: LinkConfig{
			InitialBps: 9600,
			HalfDuplex: false,
			MTU:        1200,
		},
	}
}
