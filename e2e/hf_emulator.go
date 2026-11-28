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

package e2e

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"tcp-pep-go/protocol"
)

// HFLinkStats records wire-level statistics observed on the emulated HF radio link.
type HFLinkStats struct {
	ClientToServerBytes  uint64
	ServerToClientBytes  uint64
	ClientToServerFrames uint64
	ServerToClientFrames uint64
	DroppedFrames        uint64
	PacketTypeCounts     map[protocol.PacketType]uint64
}

// HFLinkEmulator simulates an HF radio / STANAG 5066 / 3G-4G ALE link between Client-PEP and Server-PEP.
// It measures exact wire bytes, frame counts, packet types, and can inject delay, packet loss,
// half-duplex turnarounds, and ALE channel switch blackouts.
type HFLinkEmulator struct {
	serverAddr *net.UDPAddr
	conn1      *net.UDPConn // faces Client-PEP
	conn2      *net.UDPConn // faces Server-PEP

	mu          sync.Mutex
	clientAddr  *net.UDPAddr
	oneWayDelay time.Duration
	blackout    bool
	dropFilter  func(pkt *protocol.Packet, dirClientToServer bool) bool
	typeCounts  map[protocol.PacketType]uint64

	c2sBytes  atomic.Uint64
	s2cBytes  atomic.Uint64
	c2sFrames atomic.Uint64
	s2cFrames atomic.Uint64
	dropped   atomic.Uint64

	ctx    context.Context
	cancel context.CancelFunc
}

// NewHFLinkEmulator creates a new HFLinkEmulator targeting serverAddr.
func NewHFLinkEmulator(ctx context.Context, serverAddr *net.UDPAddr, oneWayDelay time.Duration) *HFLinkEmulator {
	subCtx, cancel := context.WithCancel(ctx)
	return &HFLinkEmulator{
		serverAddr:  serverAddr,
		oneWayDelay: oneWayDelay,
		typeCounts:  make(map[protocol.PacketType]uint64),
		ctx:         subCtx,
		cancel:      cancel,
	}
}

// Start opens local UDP relay sockets and begins forwarding frames.
func (e *HFLinkEmulator) Start() error {
	var err error
	e.conn1, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		return err
	}
	e.conn2, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		_ = e.conn1.Close()
		return err
	}
	go e.relayLoop(e.conn1, e.conn2, true)
	go e.relayLoop(e.conn2, e.conn1, false)
	return nil
}

// LocalAddr returns the UDP address that Client-PEP should send to.
func (e *HFLinkEmulator) LocalAddr() net.Addr {
	return e.conn1.LocalAddr()
}

// Close shuts down the emulator sockets and goroutines.
func (e *HFLinkEmulator) Close() {
	e.cancel()
	if e.conn1 != nil {
		_ = e.conn1.Close()
	}
	if e.conn2 != nil {
		_ = e.conn2.Close()
	}
}

// SetBlackout simulates HF fading / ALE channel switching blackout when enabled.
func (e *HFLinkEmulator) SetBlackout(on bool) {
	e.mu.Lock()
	e.blackout = on
	e.mu.Unlock()
}

// SetDropFilter sets an optional deterministic packet drop predicate for testing recovery/resync.
func (e *HFLinkEmulator) SetDropFilter(fn func(pkt *protocol.Packet, dirClientToServer bool) bool) {
	e.mu.Lock()
	e.dropFilter = fn
	e.mu.Unlock()
}

// Stats returns a thread-safe snapshot of wire-level HF link measurements.
func (e *HFLinkEmulator) Stats() HFLinkStats {
	e.mu.Lock()
	counts := make(map[protocol.PacketType]uint64, len(e.typeCounts))
	for k, v := range e.typeCounts {
		counts[k] = v
	}
	e.mu.Unlock()
	return HFLinkStats{
		ClientToServerBytes:  e.c2sBytes.Load(),
		ServerToClientBytes:  e.s2cBytes.Load(),
		ClientToServerFrames: e.c2sFrames.Load(),
		ServerToClientFrames: e.s2cFrames.Load(),
		DroppedFrames:        e.dropped.Load(),
		PacketTypeCounts:     counts,
	}
}

type delayedFrame struct {
	deliverAt time.Time
	payload   []byte
	to        *net.UDPAddr
}

func (e *HFLinkEmulator) relayLoop(src, dst *net.UDPConn, c2s bool) {
	delayCh := make(chan delayedFrame, 1024)
	go func() {
		for {
			select {
			case <-e.ctx.Done():
				return
			case df := <-delayCh:
				if wait := time.Until(df.deliverAt); wait > 0 {
					timer := time.NewTimer(wait)
					select {
					case <-e.ctx.Done():
						timer.Stop()
						return
					case <-timer.C:
					}
				}
				_, _ = dst.WriteToUDP(df.payload, df.to)
			}
		}
	}()

	buf := make([]byte, 4096)
	for {
		select {
		case <-e.ctx.Done():
			return
		default:
		}
		_ = src.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, rAddr, err := src.ReadFromUDP(buf)
		if err != nil {
			continue
		}

		frame := make([]byte, n)
		copy(frame, buf[:n])

		if c2s {
			e.mu.Lock()
			e.clientAddr = rAddr
			e.mu.Unlock()
			e.c2sFrames.Add(1)
			//nolint:gosec
			e.c2sBytes.Add(uint64(n))
		} else {
			e.s2cFrames.Add(1)
			//nolint:gosec
			e.s2cBytes.Add(uint64(n))
		}

		pkt, parseErr := protocol.Unmarshal(frame)

		e.mu.Lock()
		if parseErr == nil {
			e.typeCounts[pkt.Type]++
		}
		blackout := e.blackout
		filter := e.dropFilter
		delay := e.oneWayDelay
		target := e.serverAddr
		if !c2s {
			target = e.clientAddr
		}
		e.mu.Unlock()

		if target == nil {
			continue
		}
		if blackout || (parseErr == nil && filter != nil && filter(pkt, c2s)) {
			e.dropped.Add(1)
			continue
		}

		if delay > 0 {
			select {
			case delayCh <- delayedFrame{deliverAt: time.Now().Add(delay), payload: frame, to: target}:
			default:
				e.dropped.Add(1)
			}
		} else {
			_, _ = dst.WriteToUDP(frame, target)
		}
	}
}
