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
	"context"
	"sync"
)

// Engine wires together all HF-IP PEP subsystems (Metrics, ContextTable, AdaptiveCompressor,
// LocalCache, LinkController, and Priority Scheduler) for a ClientPEP or ServerPEP instance.
type Engine struct {
	Config     Config
	Metrics    *Metrics
	Contexts   *ContextTable
	Compressor *AdaptiveCompressor
	Cache      *LocalCache
	Link       *LinkController
	Scheduler  *Scheduler

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
}

// NewEngine constructs a fully initialized HF Engine from cfg.
func NewEngine(cfg Config) *Engine {
	metrics := NewMetrics()
	contexts := NewContextTable(metrics)
	compressor := NewAdaptiveCompressor(cfg.Compression, metrics)
	cache := NewLocalCache(cfg.Cache, metrics)
	link := NewLinkController(cfg.Link, metrics)
	scheduler := NewScheduler(cfg, link, metrics)

	return &Engine{
		Config:     cfg,
		Metrics:    metrics,
		Contexts:   contexts,
		Compressor: compressor,
		Cache:      cache,
		Link:       link,
		Scheduler:  scheduler,
	}
}

// Start launches the HF link-aware priority scheduler loop.
func (e *Engine) Start(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.started {
		return
	}
	subCtx, cancel := context.WithCancel(ctx)
	e.cancel = cancel
	e.started = true
	go e.Scheduler.Run(subCtx)
}

// Stop terminates the HF scheduler loop.
func (e *Engine) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.started {
		return
	}
	e.started = false
	if e.cancel != nil {
		e.cancel()
	}
	e.Scheduler.Stop()
}

// TryAcquireSession enforces the configured concurrent session ceiling (REQ-RES-01).
// Returns true if a session slot was acquired, false if the limit has been reached.
func (e *Engine) TryAcquireSession() bool {
	maxSess := e.Config.Resources.MaxSessions
	if maxSess <= 0 {
		e.Metrics.ActiveSessions.Add(1)
		return true
	}
	for {
		cur := e.Metrics.ActiveSessions.Load()
		if int(cur) >= maxSess {
			e.Metrics.RejectedSessions.Add(1)
			return false
		}
		if e.Metrics.ActiveSessions.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// ReleaseSession decrements the active session counter.
func (e *Engine) ReleaseSession() {
	for {
		cur := e.Metrics.ActiveSessions.Load()
		if cur <= 0 {
			return
		}
		if e.Metrics.ActiveSessions.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}
