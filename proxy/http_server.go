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
	"encoding/json"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"tcp-pep-go/hf"
)

// HFEngineProvider is an optional interface implemented by PEP instances with HF-IP support.
type HFEngineProvider interface {
	GetHFEngine() *hf.Engine
}

// HTTPServer implements the built-in HTTP/HTTPS server to expose live PEP statistics as JSON.
type HTTPServer struct {
	addr     string
	peps     []PEPInstance
	certFile string
	keyFile  string
	server   *http.Server
	ln       net.Listener
}

// NewHTTPServer instantiates a new HTTPServer monitoring daemon.
func NewHTTPServer(addr string, certFile, keyFile string, peps ...PEPInstance) *HTTPServer {
	return &HTTPServer{
		addr:     addr,
		certFile: certFile,
		keyFile:  keyFile,
		peps:     peps,
	}
}

// Start listens on the configured address and runs the HTTP request multiplexer.
func (s *HTTPServer) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.addr = ln.Addr().String()

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleStats)
	mux.HandleFunc("/stats", s.handleStats)
	mux.HandleFunc("/metrics/hf", s.handleHFMetrics)
	mux.HandleFunc("/link", s.handleLinkControl)

	s.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 0, // Keep default, but can be configured if needed
	}

	go func() {
		log.Printf("[HTTPServer] Starting HTTP monitoring server on %s (TLS=%t)", s.addr, s.certFile != "" && s.keyFile != "")
		var serveErr error
		if s.certFile != "" && s.keyFile != "" {
			serveErr = s.server.ServeTLS(ln, s.certFile, s.keyFile)
		} else {
			serveErr = s.server.Serve(ln)
		}
		if serveErr != nil && !strings.Contains(serveErr.Error(), "use of closed network connection") {
			log.Printf("[HTTPServer] Server stopped with error: %v", serveErr)
		}
	}()

	return nil
}

// Stop shut down the embedded HTTP server and closes its TCP listener socket.
func (s *HTTPServer) Stop() {
	if s.server != nil {
		_ = s.server.Close()
	}
	if s.ln != nil {
		_ = s.ln.Close()
	}
}

// Addr returns the resolved local address (host:port) the embedded server is listening on.
func (s *HTTPServer) Addr() string {
	return s.addr
}

func (s *HTTPServer) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	allStats := make(map[uint16]SessionStats)
	for _, pep := range s.peps {
		for id, sess := range pep.GetSessions() {
			allStats[id] = sess.GetMonitorStats()
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(allStats); err != nil {
		log.Printf("[HTTPServer] Failed to encode JSON: %v", err)
	}
}

func (s *HTTPServer) firstHFEngine() *hf.Engine {
	for _, pep := range s.peps {
		if provider, ok := pep.(HFEngineProvider); ok {
			if eng := provider.GetHFEngine(); eng != nil {
				return eng
			}
		}
	}
	return nil
}

// handleHFMetrics exposes HF-IP PEP bandwidth reduction, discard, and link state metrics (REQ-OBS-01).
func (s *HTTPServer) handleHFMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	eng := s.firstHFEngine()
	if eng == nil {
		http.Error(w, "HF engine not enabled", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(eng.Metrics.Snapshot()); err != nil {
		log.Printf("[HTTPServer] Failed to encode HF metrics JSON: %v", err)
	}
}

type linkControlPayload struct {
	EffectiveBps *int            `json:"effective_bps,omitempty"`
	Modulation   string          `json:"modulation,omitempty"`
	SNR          float64         `json:"snr_db,omitempty"`
	ARQState     *hf.ARQState    `json:"arq_state,omitempty"`
	ARQInFlight  int             `json:"arq_in_flight,omitempty"`
	ARQMaxWindow *int            `json:"arq_max_window,omitempty"`
	DuplexState  *hf.DuplexState `json:"duplex_state,omitempty"`
	TXOppBytes   int             `json:"tx_opp_bytes,omitempty"`
	TXOppMs      int             `json:"tx_opp_ms,omitempty"`
	ALEState     *hf.ALEState    `json:"ale_state,omitempty"`
	ALEChannel   string          `json:"ale_channel,omitempty"`
}

// handleLinkControl inspects (GET) or updates (POST) live HF link / ARQ / Half-Duplex / ALE state (REQ-LNK-01..04).
func (s *HTTPServer) handleLinkControl(w http.ResponseWriter, r *http.Request) {
	eng := s.firstHFEngine()
	if eng == nil {
		http.Error(w, "HF engine not enabled", http.StatusNotFound)
		return
	}

	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(eng.Link.Snapshot()); err != nil {
			log.Printf("[HTTPServer] Failed to encode link state JSON: %v", err)
		}
	case http.MethodPost:
		var req linkControlPayload
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid JSON payload", http.StatusBadRequest)
			return
		}
		if req.EffectiveBps != nil {
			eng.Link.UpdateRate(*req.EffectiveBps, req.Modulation, req.SNR)
		}
		if req.ARQState != nil {
			maxWin := -1
			if req.ARQMaxWindow != nil {
				maxWin = *req.ARQMaxWindow
			}
			eng.Link.SetARQState(*req.ARQState, req.ARQInFlight, maxWin)
		}
		if req.DuplexState != nil {
			eng.Link.SetDuplexState(*req.DuplexState, req.TXOppBytes, time.Duration(req.TXOppMs)*time.Millisecond)
		}
		if req.ALEState != nil {
			eng.Link.SetALEState(*req.ALEState, req.ALEChannel)
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(eng.Link.Snapshot()); err != nil {
			log.Printf("[HTTPServer] Failed to encode updated link state JSON: %v", err)
		}
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}
