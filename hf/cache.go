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
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

type cacheEntry struct {
	key       string
	response  []byte
	expiresAt time.Time
	size      int64
}

// LocalCache provides bounded-memory surrogate/cache responses for periodic polling
// and repeated resource requests on the client side, avoiding HF transmissions (REQ-PLD-04, REQ-RES-01).
type LocalCache struct {
	mu           sync.Mutex
	cfg          CacheConfig
	metrics      *Metrics
	entries      map[string]*cacheEntry
	order        []string // FIFO eviction order
	currentBytes int64
}

// NewLocalCache initializes a new bounded LocalCache.
func NewLocalCache(cfg CacheConfig, metrics *Metrics) *LocalCache {
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 1 * 1024 * 1024
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = 10 * time.Second
	}
	return &LocalCache{
		cfg:     cfg,
		metrics: metrics,
		entries: make(map[string]*cacheEntry),
	}
}

func makeCacheKey(dst string, req []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(dst))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(req)
	return hex.EncodeToString(h.Sum(nil))
}

// Lookup searches for a valid, non-expired cached response for (dst, req).
// Automatically bypassed if cache is disabled or encryptedBypass is true (REQ-SEC-01).
func (lc *LocalCache) Lookup(dst string, req []byte, encryptedBypass bool, now time.Time) ([]byte, bool) {
	if !lc.cfg.Enabled || encryptedBypass || len(req) == 0 {
		return nil, false
	}

	key := makeCacheKey(dst, req)

	lc.mu.Lock()
	defer lc.mu.Unlock()

	entry, ok := lc.entries[key]
	if !ok {
		if lc.metrics != nil {
			lc.metrics.CacheMisses.Add(1)
		}
		return nil, false
	}

	if now.After(entry.expiresAt) {
		lc.removeLocked(key)
		if lc.metrics != nil {
			lc.metrics.CacheMisses.Add(1)
		}
		return nil, false
	}

	if lc.metrics != nil {
		lc.metrics.CacheHits.Add(1)
		lc.metrics.CacheSavedBytes.Add(uint64(len(req) + len(entry.response)))
	}

	resp := make([]byte, len(entry.response))
	copy(resp, entry.response)
	return resp, true
}

// Store saves a request-response mapping with the specified TTL (or DefaultTTL if <= 0),
// evicting oldest entries if MaxBytes would be exceeded.
func (lc *LocalCache) Store(dst string, req, resp []byte, ttl time.Duration, encryptedBypass bool, now time.Time) {
	if !lc.cfg.Enabled || encryptedBypass || len(req) == 0 || len(resp) == 0 {
		return
	}
	if ttl <= 0 {
		ttl = lc.cfg.DefaultTTL
	}
	entrySize := int64(len(resp))
	if entrySize > lc.cfg.MaxBytes {
		return
	}

	key := makeCacheKey(dst, req)

	lc.mu.Lock()
	defer lc.mu.Unlock()

	if _, exists := lc.entries[key]; exists {
		lc.removeLocked(key)
	}

	// Evict expired or oldest entries until there is room
	for lc.currentBytes+entrySize > lc.cfg.MaxBytes && len(lc.order) > 0 {
		oldest := lc.order[0]
		lc.removeLocked(oldest)
	}

	copied := make([]byte, len(resp))
	copy(copied, resp)
	lc.entries[key] = &cacheEntry{
		key:       key,
		response:  copied,
		expiresAt: now.Add(ttl),
		size:      entrySize,
	}
	lc.order = append(lc.order, key)
	lc.currentBytes += entrySize
}

func (lc *LocalCache) removeLocked(key string) {
	if entry, ok := lc.entries[key]; ok {
		lc.currentBytes -= entry.size
		delete(lc.entries, key)
	}
	for i, k := range lc.order {
		if k == key {
			lc.order = append(lc.order[:i], lc.order[i+1:]...)
			break
		}
	}
}

// CurrentBytes returns the current memory footprint of cached responses.
func (lc *LocalCache) CurrentBytes() int64 {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return lc.currentBytes
}
