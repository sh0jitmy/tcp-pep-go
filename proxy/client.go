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

package proxy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"tcp-pep-go/config"
	"tcp-pep-go/hf"
	"tcp-pep-go/protocol"
)

// ClientPEP implements the client-side transparent TCP proxy that intercepts outbound
// TCP connections, maps them to remote Server-PEP nodes, and translates TCP traffic into paced UDP packets.
type ClientPEP struct {
	listenAddr  string
	router      *config.Router
	mtu         int
	bandwidth   int
	fecK        int
	fecM        int
	idleTimeout time.Duration
	hfEngine    *hf.Engine

	tcpListener *net.TCPListener
	udpConn     *net.UDPConn

	mu       sync.RWMutex
	sessions map[uint16]*Session
	lastID   uint16
	stopped  bool
	ctx      context.Context
	cancel   context.CancelFunc

	muConnect       sync.Mutex
	pendingConnects map[uint16]chan error
}

// NewClientPEP instantiates a new ClientPEP daemon configuration.
func NewClientPEP(ctx context.Context, listenAddr string, router *config.Router, mtu, bandwidth, k, m int, idleTimeout time.Duration) *ClientPEP {
	subCtx, cancel := context.WithCancel(ctx)
	return &ClientPEP{
		listenAddr:      listenAddr,
		router:          router,
		mtu:             mtu,
		bandwidth:       bandwidth,
		fecK:            k,
		fecM:            m,
		idleTimeout:     idleTimeout,
		sessions:        make(map[uint16]*Session),
		pendingConnects: make(map[uint16]chan error),
		ctx:             subCtx,
		cancel:          cancel,
	}
}

// SetHFEngine attaches an HF-IP PEP Engine to this ClientPEP before Start().
func (c *ClientPEP) SetHFEngine(engine *hf.Engine) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hfEngine = engine
}

// GetHFEngine returns the attached HF-IP PEP Engine, or nil in legacy mode.
func (c *ClientPEP) GetHFEngine() *hf.Engine {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.hfEngine
}

// Start launches the transparent proxy TCP listener, UDP packet socket,
// and the concurrent demux and connection clean-up routines.
func (c *ClientPEP) Start() error {
	if c.hfEngine != nil {
		c.hfEngine.Start(c.ctx)
	}
	// Listen on TCP transparent proxy port
	lAddr, err := net.ResolveTCPAddr("tcp", c.listenAddr)
	if err != nil {
		return err
	}
	l, err := net.ListenTCP("tcp", lAddr)
	if err != nil {
		return err
	}
	c.tcpListener = l

	// Listen on a random UDP port for sending/receiving encapsulated UDP traffic
	uAddr, err := net.ResolveUDPAddr("udp", ":0")
	if err != nil {
		_ = l.Close()
		return err
	}
	u, err := net.ListenUDP("udp", uAddr)
	if err != nil {
		_ = l.Close()
		return err
	}
	c.udpConn = u
	_ = u.SetReadBuffer(2 * 1024 * 1024)
	_ = u.SetWriteBuffer(2 * 1024 * 1024)

	log.Printf("[Client-PEP] TCP listening on %s, UDP bound to %s", c.listenAddr, u.LocalAddr().String())

	// Start UDP receive demultiplexer
	go c.udpDemuxLoop()

	// Start connection cleanup loop
	go c.cleanupLoop()

	// Start accepting TCP connections
	go c.acceptLoop()

	return nil
}

// Stop gracefully shuts down the transparent TCP listener, UDP socket,
// and releases all active stream sessions.
func (c *ClientPEP) Stop() {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return
	}
	c.stopped = true
	c.mu.Unlock()

	c.cancel()
	if c.hfEngine != nil {
		c.hfEngine.Stop()
	}
	if c.tcpListener != nil {
		_ = c.tcpListener.Close()
	}
	if c.udpConn != nil {
		_ = c.udpConn.Close()
	}

	c.mu.Lock()
	for _, sess := range c.sessions {
		sess.Close()
	}
	c.sessions = make(map[uint16]*Session)
	c.mu.Unlock()
}

func (c *ClientPEP) acceptLoop() {
	for {
		conn, err := c.tcpListener.AcceptTCP()
		if err != nil {
			c.mu.RLock()
			stopped := c.stopped
			c.mu.RUnlock()
			if stopped {
				return
			}
			log.Printf("[Client-PEP] Accept error: %v", err)
			continue
		}

		go c.handleTCPConn(conn)
	}
}

func (c *ClientPEP) getNextStreamID() (uint16, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// 12-bit limit is 4095. StreamID 0 is reserved.
	start := c.lastID
	for {
		c.lastID = (c.lastID % 4095) + 1
		if _, ok := c.sessions[c.lastID]; !ok {
			return c.lastID, nil
		}
		if c.lastID == start {
			return 0, errors.New("out of stream IDs")
		}
	}
}

func (c *ClientPEP) handleTCPConn(conn *net.TCPConn) {
	defer func() {
		// If setup fails, ensure the connection is closed
	}()

	// 1. Get original destination address
	origDst, err := GetOriginalDST(conn)
	if err != nil {
		log.Printf("[Client-PEP] Failed to get original destination: %v", err)
		_ = conn.Close()
		return
	}

	// 2. Resolve Server-PEP address and route policy using router
	c.mu.RLock()
	router := c.router
	hfEngine := c.hfEngine
	c.mu.RUnlock()

	routeRule, err := router.LookupRule(origDst)
	if err != nil {
		log.Printf("[Client-PEP] Routing failed for original destination %s: %v", origDst, err)
		_ = conn.Close()
		return
	}
	serverPEPStr := routeRule.ServerPEP

	serverPEPAddr, err := net.ResolveUDPAddr("udp", serverPEPStr)
	if err != nil {
		log.Printf("[Client-PEP] Failed to resolve Server-PEP address %s: %v", serverPEPStr, err)
		_ = conn.Close()
		return
	}

	// Enforce concurrent session limit (REQ-RES-01)
	if hfEngine != nil {
		if !hfEngine.TryAcquireSession() {
			log.Printf("[Client-PEP] Max concurrent sessions reached; rejecting connection to %s", origDst)
			_ = conn.Close()
			return
		}
	}
	sessionStarted := false
	defer func() {
		if hfEngine != nil && !sessionStarted {
			hfEngine.ReleaseSession()
		}
	}()

	// 3. Allocate Stream ID
	streamID, err := c.getNextStreamID()
	if err != nil {
		log.Printf("[Client-PEP] Failed to allocate stream ID: %v", err)
		_ = conn.Close()
		return
	}

	log.Printf("[Client-PEP] Intercepted connection to %s. Routing via Server-PEP %s (StreamID=%d)", origDst, serverPEPStr, streamID)

	// 4. Register connect channel
	ch := make(chan error, 1)
	c.muConnect.Lock()
	c.pendingConnects[streamID] = ch
	c.muConnect.Unlock()

	// 5. Send CONNECT packet periodically until acknowledged or timeout
	connectPkt := &protocol.Packet{
		Type:     protocol.TypeConnect,
		StreamID: streamID,
		Addr:     origDst,
	}
	buf, err := protocol.Marshal(connectPkt)
	if err != nil {
		log.Printf("[Client-PEP] Marshal connect error: %v", err)
		_ = conn.Close()
		c.muConnect.Lock()
		delete(c.pendingConnects, streamID)
		c.muConnect.Unlock()
		return
	}

	// Start a ticker to retransmit CONNECT packet
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()

	// Overall handshake timeout
	handshakeTimeout := time.After(15 * time.Second)

	// Send initial CONNECT
	_, _ = c.udpConn.WriteTo(buf, serverPEPAddr)

	for {
		select {
		case connErr := <-ch:
			if connErr != nil {
				log.Printf("[Client-PEP] Connection error from Server-PEP for StreamID=%d: %v", streamID, connErr)
				_ = conn.Close()
				return
			}
			goto handshakeSucceeded

		case <-ticker.C:
			// Retransmit CONNECT unless lower-layer link is paused (REQ-LNK-02..04)
			if hfEngine != nil && hfEngine.Link.ShouldSuppressRetransmission() {
				hfEngine.Metrics.ARQRetransSuppressed.Add(1)
				continue
			}
			_, _ = c.udpConn.WriteTo(buf, serverPEPAddr)

		case <-handshakeTimeout:
			log.Printf("[Client-PEP] Handshake timeout from Server-PEP for StreamID=%d after 15s", streamID)
			_ = conn.Close()
			c.muConnect.Lock()
			delete(c.pendingConnects, streamID)
			c.muConnect.Unlock()
			return
		}
	}

handshakeSucceeded:

	// 7. Handshake succeeded, instantiate session
	sess := NewSession(c.ctx, streamID, conn, serverPEPAddr, c.udpConn, false, c.mtu, c.bandwidth, c.fecK, c.fecM)
	if hfEngine != nil {
		policy := buildSessionPolicy(origDst, routeRule, hfEngine.Config)
		sess.EnableHF(hfEngine, policy)
		// Synchronize stream context policy with Server-PEP (REQ-TRN-03)
		if entry, ok := hfEngine.Contexts.Get(streamID); ok {
			sess.sendPacketDirect(&protocol.Packet{
				Type:         protocol.TypeCtxSync,
				StreamID:     streamID,
				ContextEpoch: entry.Epoch,
				ContextFlags: entry.EncodeFlags(),
				Addr:         entry.OrigDst,
			})
		}
	}
	sessionStarted = true

	c.mu.Lock()
	c.sessions[streamID] = sess
	c.mu.Unlock()

	sess.Start()
}

func buildSessionPolicy(origDst string, rule config.RouteConfig, cfg hf.Config) SessionHFPolicy {
	prio := hf.PriorityNormal
	if rule.Priority != "" {
		prio = hf.ParsePriority(rule.Priority)
	}
	ttl := cfg.QoS[prio].TTL
	if rule.TTL != "" {
		if parsed, err := time.ParseDuration(rule.TTL); err == nil && parsed > 0 {
			ttl = parsed
		}
	}
	boundary := cfg.SecurityBoundary
	if rule.SecurityBoundary != "" {
		boundary = hf.ParseSecurityBoundary(rule.SecurityBoundary)
	}
	enableComp := cfg.Compression.Enabled && !rule.DisableCompression
	enableDelta := cfg.Delta.Enabled
	if rule.EnableDelta {
		enableDelta = true
	}
	cacheTTL := cfg.Cache.DefaultTTL
	if rule.CacheTTL != "" {
		if parsed, err := time.ParseDuration(rule.CacheTTL); err == nil && parsed > 0 {
			cacheTTL = parsed
		}
	}
	return SessionHFPolicy{
		OrigDst:           origDst,
		Priority:          prio,
		TTL:               ttl,
		Boundary:          boundary,
		EnableCompression: enableComp,
		EnableDelta:       enableDelta,
		CacheTTL:          cacheTTL,
	}
}

func (c *ClientPEP) udpDemuxLoop() {
	buf := make([]byte, 2048)
	for {
		select {
		case <-c.ctx.Done():
			return
		default:
		}

		n, rAddr, err := c.udpConn.ReadFrom(buf)
		if err != nil {
			c.mu.RLock()
			stopped := c.stopped
			c.mu.RUnlock()
			if stopped {
				return
			}
			log.Printf("[Client-PEP] UDP read error: %v", err)
			continue
		}

		if c.hfEngine != nil {
			c.hfEngine.Metrics.HFRxFrames.Add(1)
			//nolint:gosec
			c.hfEngine.Metrics.HFRxBytes.Add(uint64(n))
		}

		pkt, err := protocol.Unmarshal(buf[:n])
		if err != nil {
			log.Printf("[Client-PEP] Failed to unmarshal UDP frame: %v", err)
			continue
		}

		// Handle handshake response directly
		if pkt.Type == protocol.TypeConnAck || pkt.Type == protocol.TypeConnErr {
			c.muConnect.Lock()
			ch, ok := c.pendingConnects[pkt.StreamID]
			if ok {
				delete(c.pendingConnects, pkt.StreamID)
				if pkt.Type == protocol.TypeConnAck {
					ch <- nil
				} else {
					ch <- fmt.Errorf("remote connection failed: %s", pkt.Addr)
				}
			}
			c.muConnect.Unlock()
			continue
		}

		// Dispatch to session
		c.mu.RLock()
		sess, ok := c.sessions[pkt.StreamID]
		c.mu.RUnlock()

		if !ok {
			if c.hfEngine != nil && pkt.Type == protocol.TypeData {
				c.hfEngine.Contexts.MarkResyncRequested(pkt.StreamID)
				if reqBuf, mErr := protocol.Marshal(&protocol.Packet{
					Type:         protocol.TypeCtxSyncReq,
					StreamID:     pkt.StreamID,
					ContextEpoch: 0,
					ResyncReason: protocol.ResyncReasonUnknownStream,
				}); mErr == nil {
					_, _ = c.udpConn.WriteTo(reqBuf, rAddr)
				}
			}
			continue
		}

		//nolint:gosec
		sess.RecordRx(uint64(n))

		switch pkt.Type {
		case protocol.TypeData:
			sess.HandleDataPacket(pkt)
		case protocol.TypeNak:
			sess.HandleNak(pkt)
		case protocol.TypeNakBatch:
			sess.HandleNakBatch(pkt)
		case protocol.TypeLqr:
			sess.HandleLQR(pkt)
		case protocol.TypeCtxSyncReq:
			sess.HandleCtxSyncReq(pkt)
		case protocol.TypeCtxSync:
			sess.HandleCtxSync(pkt)
		case protocol.TypeClose:
			sess.HandleClose()
		case protocol.TypeReset:
			log.Printf("[Client-PEP] Received RESET for StreamID=%d, closing session", pkt.StreamID)
			sess.Close()
			c.mu.Lock()
			delete(c.sessions, pkt.StreamID)
			c.mu.Unlock()
		}
	}
}

func (c *ClientPEP) cleanupLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.mu.Lock()
			now := time.Now()
			for id, sess := range c.sessions {
				if sess.IsClosed() || now.Sub(sess.GetLastActive()) > c.idleTimeout {
					log.Printf("[Client-PEP] Session StreamID=%d finished or idle timeout. Cleaning up.", id)
					sess.Close()
					delete(c.sessions, id)
				}
			}
			c.mu.Unlock()
		}
	}
}

// UpdateRouter thread-safely updates the routing configuration (e.g., after SIGHUP).
func (c *ClientPEP) UpdateRouter(newRouter *config.Router) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.router = newRouter
	log.Println("[Client-PEP] Routing table updated successfully.")
}

// LocalAddr returns the TCP transparent proxy port listener address.
func (c *ClientPEP) LocalAddr() net.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.tcpListener == nil {
		return nil
	}
	return c.tcpListener.Addr()
}

// GetSessions returns a snapshot copy of all active client-side proxy sessions.
func (c *ClientPEP) GetSessions() map[uint16]*Session {
	c.mu.RLock()
	defer c.mu.RUnlock()
	res := make(map[uint16]*Session)
	for k, v := range c.sessions {
		res[k] = v
	}
	return res
}

// GetNodeInfo returns configuration and runtime metadata for this Client-PEP node.
func (c *ClientPEP) GetNodeInfo() NodeInfo {
	c.mu.RLock()
	router := c.router
	hfEnabled := c.hfEngine != nil
	tcpLn := c.tcpListener
	udpConn := c.udpConn
	c.mu.RUnlock()

	listenAddr := c.listenAddr
	if tcpLn != nil && tcpLn.Addr() != nil {
		listenAddr = tcpLn.Addr().String()
	}
	var udpAddr string
	if udpConn != nil && udpConn.LocalAddr() != nil {
		udpAddr = udpConn.LocalAddr().String()
	}

	var routes []RouteSummary
	if router != nil {
		for _, r := range router.ListRoutes() {
			routes = append(routes, RouteSummary{
				OriginalDst: r.OriginalDst,
				ServerPEP:   r.ServerPEP,
				Priority:    r.Priority,
				Boundary:    r.SecurityBoundary,
			})
		}
	}

	return NodeInfo{
		Mode:             "client",
		ListenAddr:       listenAddr,
		UDPAddr:          udpAddr,
		MTU:              c.mtu,
		BandwidthBps:     c.bandwidth,
		FECK:             c.fecK,
		FECM:             c.fecM,
		IdleTimeoutSec:   int(c.idleTimeout.Seconds()),
		HFEnabled:        hfEnabled,
		ConfiguredRoutes: routes,
	}
}
