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
	"math"
)

// ShannonEntropy computes the Shannon entropy (in bits per byte, 0..8) of data.
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}
	n := float64(len(data))
	var entropy float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// ShouldBypassInspection determines whether payload compression, delta encoding,
// and application-level caching must be bypassed due to encryption boundary policy
// or ciphertext detection (REQ-SEC-01).
func ShouldBypassInspection(globalBoundary, routeBoundary SecurityBoundary, autoDetect bool, entropyThreshold float64, payload []byte) (bool, string) {
	effective := globalBoundary
	if routeBoundary == BoundaryBlack {
		effective = BoundaryBlack
	}
	if effective == BoundaryBlack {
		return true, "black_boundary"
	}

	if !autoDetect || len(payload) == 0 {
		return false, ""
	}

	// Detect TLS record layer headers (Handshake 0x16, Application Data 0x17, ChangeCipherSpec 0x14)
	if len(payload) >= 5 {
		ct := payload[0]
		if (ct == 0x14 || ct == 0x16 || ct == 0x17) && payload[1] == 0x03 && payload[2] <= 0x04 {
			return true, "tls_record"
		}
	}

	// Detect SSH protocol banner
	if len(payload) >= 4 && bytes.HasPrefix(payload, []byte("SSH-")) {
		return true, "ssh_stream"
	}

	// High-entropy ciphertext / already-compressed data detection
	if len(payload) >= 64 && entropyThreshold > 0 {
		if ShannonEntropy(payload) >= entropyThreshold {
			return true, "high_entropy"
		}
	}

	return false, ""
}
