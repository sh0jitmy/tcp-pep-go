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

package protocol

import (
	"bytes"
	"testing"
)

func TestHFPacketMarshalUnmarshal(t *testing.T) {
	tests := []struct {
		name string
		pkt  *Packet
	}{
		{
			name: "CTX_SYNC",
			pkt: &Packet{
				Type:         TypeCtxSync,
				StreamID:     42,
				ContextEpoch: 7,
				ContextFlags: 0x0E,
				Addr:         "10.20.30.40:8443",
			},
		},
		{
			name: "CTX_SYNC_REQ",
			pkt: &Packet{
				Type:         TypeCtxSyncReq,
				StreamID:     42,
				ContextEpoch: 6,
				ResyncReason: ResyncReasonEpochMismatch,
			},
		},
		{
			name: "NAK_BATCH_with_LQR",
			pkt: &Packet{
				Type:     TypeNakBatch,
				StreamID: 15,
				HasLQR:   true,
				GroupID:  1024,
				Losses:   3,
				SeqNums:  []byte{10, 12, 14},
			},
		},
		{
			name: "NAK_BATCH_without_LQR",
			pkt: &Packet{
				Type:     TypeNakBatch,
				StreamID: 15,
				HasLQR:   false,
				SeqNums:  []byte{1, 2, 3, 4},
			},
		},
		{
			name: "DATA_compact_header",
			pkt: &Packet{
				Type:     TypeData,
				StreamID: 100,
				SeqNum:   9,
				GroupID:  5,
				Idx:      0,
				IsParity: false,
				Payload:  []byte("hello-hf"),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := Marshal(tc.pkt)
			if err != nil {
				t.Fatalf("Marshal failed: %v", err)
			}
			got, err := Unmarshal(raw)
			if err != nil {
				t.Fatalf("Unmarshal failed: %v", err)
			}
			if got.Type != tc.pkt.Type || got.StreamID != tc.pkt.StreamID {
				t.Fatalf("header mismatch: got (%v,%d), want (%v,%d)", got.Type, got.StreamID, tc.pkt.Type, tc.pkt.StreamID)
			}
			if got.Addr != tc.pkt.Addr {
				t.Errorf("Addr mismatch: got %q, want %q", got.Addr, tc.pkt.Addr)
			}
			if got.ContextEpoch != tc.pkt.ContextEpoch || got.ContextFlags != tc.pkt.ContextFlags || got.ResyncReason != tc.pkt.ResyncReason {
				t.Errorf("Context fields mismatch: got (%d,%d,%d), want (%d,%d,%d)",
					got.ContextEpoch, got.ContextFlags, got.ResyncReason,
					tc.pkt.ContextEpoch, tc.pkt.ContextFlags, tc.pkt.ResyncReason)
			}
			if got.HasLQR != tc.pkt.HasLQR || got.GroupID != tc.pkt.GroupID || got.Losses != tc.pkt.Losses {
				t.Errorf("LQR fields mismatch: got (%v,%d,%d), want (%v,%d,%d)",
					got.HasLQR, got.GroupID, got.Losses,
					tc.pkt.HasLQR, tc.pkt.GroupID, tc.pkt.Losses)
			}
			if !bytes.Equal(got.SeqNums, tc.pkt.SeqNums) {
				t.Errorf("SeqNums mismatch: got %v, want %v", got.SeqNums, tc.pkt.SeqNums)
			}
			if !bytes.Equal(got.Payload, tc.pkt.Payload) {
				t.Errorf("Payload mismatch: got %q, want %q", got.Payload, tc.pkt.Payload)
			}
		})
	}

	// Verify compact DATA header overhead: 6 bytes vs 40 bytes IPv4+TCP header = 85% reduction (REQ-TRN-03)
	dataBuf, err := Marshal(&Packet{Type: TypeData, StreamID: 1, Payload: []byte("abc")})
	if err != nil {
		t.Fatalf("Marshal DATA failed: %v", err)
	}
	headerLen := len(dataBuf) - 3
	if headerLen != 6 {
		t.Fatalf("expected 6-byte DATA header, got %d", headerLen)
	}
}
