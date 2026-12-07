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

package config

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// RouteConfig represents a routing rule mapping an original destination address
// (either a host IP, IP:port, or CIDR block) to a corresponding Server-PEP UDP address,
// with optional HF-IP PEP per-route QoS, TTL, security boundary, and optimization policies.
type RouteConfig struct {
	OriginalDst        string `yaml:"original_dst"`
	ServerPEP          string `yaml:"server_pep"`
	Priority           string `yaml:"priority,omitempty"`            // "control", "position", "normal", "bulk"
	TTL                string `yaml:"ttl,omitempty"`                 // Go duration string, e.g. "5s"
	SecurityBoundary   string `yaml:"security_boundary,omitempty"`   // "red" or "black"
	DisableCompression bool   `yaml:"disable_compression,omitempty"` // true to bypass compression
	EnableDelta        bool   `yaml:"enable_delta,omitempty"`        // true to enable delta transfer
	CacheTTL           string `yaml:"cache_ttl,omitempty"`           // Go duration string for local proxy cache
}

// Config represents the top-level YAML configuration structure containing route definitions.
type Config struct {
	Routes []RouteConfig `yaml:"routes"`
}

type subnetRoute struct {
	ipNet *net.IPNet
	rule  RouteConfig
}

// Router maintains the matching tables (exact matches and subnet matches) for routing decisions.
type Router struct {
	mu           sync.RWMutex
	exactMatches map[string]RouteConfig
	subnets      []subnetRoute
}

// LoadConfig reads the YAML configuration file from path, parses the routing table,
// and returns an initialized Router instance.
func LoadConfig(path string) (*Router, error) {
	//nolint:gosec
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}

	router := &Router{
		exactMatches: make(map[string]RouteConfig),
	}

	for _, r := range cfg.Routes {
		if strings.Contains(r.OriginalDst, "/") {
			_, ipNet, err := net.ParseCIDR(r.OriginalDst)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR route %s: %w", r.OriginalDst, err)
			}
			router.subnets = append(router.subnets, subnetRoute{
				ipNet: ipNet,
				rule:  r,
			})
		} else {
			router.exactMatches[r.OriginalDst] = r
		}
	}

	return router, nil
}

// LookupRule queries the routing tables for the given destination address (host:port or host)
// and returns the full matched RouteConfig. Returns an error if no match is found.
func (r *Router) LookupRule(destAddr string) (RouteConfig, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	// 1. Exact match (host:port or host)
	if rule, ok := r.exactMatches[destAddr]; ok {
		return rule, nil
	}

	// Try splitting host and port
	host, _, err := net.SplitHostPort(destAddr)
	if err == nil {
		if rule, ok := r.exactMatches[host]; ok {
			return rule, nil
		}
	} else {
		host = destAddr
	}

	// 2. Subnet match
	ip := net.ParseIP(host)
	if ip != nil {
		for _, subnet := range r.subnets {
			if subnet.ipNet.Contains(ip) {
				return subnet.rule, nil
			}
		}
	}

	return RouteConfig{}, fmt.Errorf("no route found for destination %s", destAddr)
}

// Lookup queries the routing tables for the given destination address (host:port or host)
// and returns the target Server-PEP UDP address. Returns an error if no match is found.
func (r *Router) Lookup(destAddr string) (string, error) {
	rule, err := r.LookupRule(destAddr)
	if err != nil {
		return "", err
	}
	return rule.ServerPEP, nil
}

// ListRoutes returns a deterministic snapshot of all configured exact and subnet routes.
func (r *Router) ListRoutes() []RouteConfig {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	routes := make([]RouteConfig, 0, len(r.exactMatches)+len(r.subnets))
	for _, rule := range r.exactMatches {
		routes = append(routes, rule)
	}
	for _, sub := range r.subnets {
		routes = append(routes, sub.rule)
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].OriginalDst != routes[j].OriginalDst {
			return routes[i].OriginalDst < routes[j].OriginalDst
		}
		return routes[i].ServerPEP < routes[j].ServerPEP
	})
	return routes
}
