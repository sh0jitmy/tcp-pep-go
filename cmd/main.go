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

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"tcp-pep-go/config"
	"tcp-pep-go/hf"
	"tcp-pep-go/obs"
	"tcp-pep-go/proxy"
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("[PEP Main] %v", err)
	}
}

func run() error {
	mode := flag.String("mode", "client", "PEP mode: client or server")
	listenAddr := flag.String("listen", ":10080", "TCP transparent proxy listen address (client) or UDP listen address (server)")
	routesPath := flag.String("routes", "routes.yaml", "Path to routing table YAML config (client mode only)")
	mtu := flag.Int("mtu", 1200, "Link MTU size (100-1500)")
	bandwidth := flag.Int("bandwidth", 128000, "Link bandwidth in bps (e.g. 128000 for 128kbps, 0 to disable shaper)")
	fecK := flag.Int("fec-k", 10, "FEC Data Shards K")
	fecM := flag.Int("fec-m", 3, "FEC Parity Shards M")
	idleTimeoutSec := flag.Int("idle-timeout", 300, "Idle session timeout in seconds")
	redisAddr := flag.String("redis-addr", "127.0.0.1:6379", "Embedded Redis monitoring server address (empty to disable; default loopback-only)")
	redisTLS := flag.Bool("redis-tls", false, "Enable TLS 1.2+ for embedded Redis monitoring server (shares TLS manager)")
	httpAddr := flag.String("http-addr", "127.0.0.1:8080", "Embedded HTTP/HTTPS monitoring server address (empty to disable; default loopback-only)")
	httpCert := flag.String("http-cert", "", "Path to external TLS certificate file (.crt) for HTTPS monitoring (hot-reloadable)")
	httpKey := flag.String("http-key", "", "Path to external TLS private key file (.key) for HTTPS monitoring (hot-reloadable)")
	httpTLSAuto := flag.Bool("http-tls-auto", true, "Auto-generate and auto-renew RSA (>= 3072-bit) self-signed TLS cert for on-premise HTTPS when -http-cert/-http-key are unset")
	httpTLSDir := flag.String("http-tls-dir", "", "Directory to persist auto-generated TLS cert/key (0600) across restarts")
	httpTLSHosts := flag.String("http-tls-hosts", "", "Comma-separated extra DNS names or IP addresses for auto-generated TLS cert SANs")
	httpTLSKeyBits := flag.Int("http-tls-key-bits", 3072, "RSA key size in bits for auto-generated TLS certificates (minimum 3072, e.g. 3072 or 4096)")
	authFilePath := flag.String("api-key-file", "", "Path to multi-key API key file (supports overlapping keys, read:/admin: scopes, hot-reload on SIGHUP/mtime)")
	authFileAutoInit := flag.Bool("api-key-auto-init", true, "Auto-generate an initial 256-bit API key file (0600) when -api-key-file does not exist")
	allowInsecureMonitor := flag.Bool("allow-insecure-monitor", false, "Allow non-loopback monitor endpoints without TLS and API key authentication (not recommended)")
	pprofEnable := flag.Bool("pprof-enable", false, "Enable RoleAdmin-protected /debug/pprof/* profiling on the monitoring server")

	// Structured logging & rotation flags
	logFile := flag.String("log-file", "", "Path to rotating log file (empty writes to stderr only)")
	logFormat := flag.String("log-format", "json", "Log format: json or text")
	logLevel := flag.String("log-level", "info", "Log level: debug, info, warn, or error")
	logMaxSizeMB := flag.Int("log-max-size-mb", 50, "Maximum log file size in MiB before rotating")
	logMaxBackups := flag.Int("log-max-backups", 5, "Maximum number of rotated log files to keep")
	logMaxAgeDays := flag.Int("log-max-age-days", 30, "Maximum age in days to retain rotated log files")
	logCompress := flag.Bool("log-compress", true, "Gzip-compress rotated log files")
	logAlsoStderr := flag.Bool("log-also-stderr", false, "Duplicate logs to stderr when -log-file is set")

	// OpenTelemetry (OTLP/HTTP) flags
	otelEndpoint := flag.String("otel-endpoint", "", "OpenTelemetry OTLP/HTTP collector endpoint (e.g. 127.0.0.1:4318 or https://otel.local:4318; falls back to OTEL_EXPORTER_OTLP_ENDPOINT)")
	otelServiceName := flag.String("otel-service-name", "tcp-pep-go", "OpenTelemetry service.name resource attribute")
	otelInsecure := flag.Bool("otel-insecure", false, "Use plain HTTP for OTLP/HTTP export (e.g. localhost collector)")
	otelExportInterval := flag.Duration("otel-export-interval", 15*time.Second, "OpenTelemetry periodic metric export interval")

	// HF-IP PEP flags
	hfEnable := flag.Bool("hf-enable", false, "Enable HF-IP PEP optimizations (coalescing, adaptive compression, delta, QoS/TTL, link/ALE control)")
	hfBoundary := flag.String("hf-boundary", "red", "Security boundary mode: red (cleartext) or black (ciphertext bypass)")
	hfCoalesceMs := flag.Int("hf-coalesce-ms", 60, "HF payload coalescing max hold time in ms (0 to disable)")
	hfCompress := flag.Bool("hf-compress", true, "Enable adaptive payload compression in HF mode")
	hfDelta := flag.Bool("hf-delta", true, "Enable stateful delta transfer in HF mode")
	hfCache := flag.Bool("hf-cache", false, "Enable client-side local surrogate cache in HF mode")
	hfHalfDuplex := flag.Bool("hf-half-duplex", false, "Enable half-duplex TX opportunity scheduling in HF mode")
	maxSessions := flag.Int("max-sessions", 64, "Maximum concurrent PEP sessions in HF mode")
	maxBufferBytes := flag.Int64("max-buffer-bytes", 2*1024*1024, "Maximum total HF queue buffer bytes")

	flag.Parse()

	logCtrl, err := obs.InitLogger(obs.LogConfig{
		Format:       *logFormat,
		Level:        *logLevel,
		FilePath:     *logFile,
		AlsoStderr:   *logAlsoStderr,
		MaxSizeBytes: int64(*logMaxSizeMB) * 1024 * 1024,
		MaxBackups:   *logMaxBackups,
		MaxAgeDays:   *logMaxAgeDays,
		Compress:     *logCompress,
	})
	if err != nil {
		return fmt.Errorf("logger initialization failed: %w", err)
	}
	defer func() { _ = logCtrl.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	telemetry, err := obs.InitOTel(ctx, obs.OTelConfig{
		ServiceName:    *otelServiceName,
		Endpoint:       *otelEndpoint,
		Insecure:       *otelInsecure,
		ExportInterval: *otelExportInterval,
	})
	if err != nil {
		return fmt.Errorf("OpenTelemetry initialization failed: %w", err)
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		if err := telemetry.Shutdown(shutCtx); err != nil {
			slog.Warn("OpenTelemetry shutdown error", slog.Any("error", err))
		}
	}()

	var hfEngine *hf.Engine
	if *hfEnable {
		hfCfg := hf.DefaultConfig()
		hfCfg.SecurityBoundary = hf.ParseSecurityBoundary(*hfBoundary)
		hfCfg.Coalesce.Enabled = *hfCoalesceMs > 0
		hfCfg.Coalesce.MaxHoldTime = time.Duration(*hfCoalesceMs) * time.Millisecond
		hfCfg.Compression.Enabled = *hfCompress
		hfCfg.Delta.Enabled = *hfDelta
		hfCfg.Cache.Enabled = *hfCache
		hfCfg.Link.InitialBps = *bandwidth
		hfCfg.Link.HalfDuplex = *hfHalfDuplex
		hfCfg.Link.MTU = *mtu
		hfCfg.Resources.MaxSessions = *maxSessions
		hfCfg.Resources.MaxTotalBufferBytes = *maxBufferBytes
		hfEngine = hf.NewEngine(hfCfg)
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	idleTimeout := time.Duration(*idleTimeoutSec) * time.Second

	log.Printf("[PEP Main] Starting in %s mode (MTU=%d, Bandwidth=%d bps, FEC K=%d, M=%d)", *mode, *mtu, *bandwidth, *fecK, *fecM)

	var clientPEP *proxy.ClientPEP
	var serverPEP *proxy.ServerPEP

	switch *mode {
	case "client":
		// Load routing config
		router, err := config.LoadConfig(*routesPath)
		if err != nil {
			return fmt.Errorf("failed to load routes from %s: %w", *routesPath, err)
		}
		log.Printf("[PEP Main] Loaded routing config from %s", *routesPath)

		clientPEP = proxy.NewClientPEP(ctx, *listenAddr, router, *mtu, *bandwidth, *fecK, *fecM, idleTimeout)
		if hfEngine != nil {
			clientPEP.SetHFEngine(hfEngine)
		}
		if err := clientPEP.Start(); err != nil {
			return fmt.Errorf("client-PEP start failed: %w", err)
		}
		defer clientPEP.Stop()

	case "server":
		serverPEP = proxy.NewServerPEP(ctx, *listenAddr, *mtu, *bandwidth, *fecK, *fecM, idleTimeout)
		if hfEngine != nil {
			serverPEP.SetHFEngine(hfEngine)
		}
		if err := serverPEP.Start(); err != nil {
			return fmt.Errorf("server-PEP start failed: %w", err)
		}
		defer serverPEP.Stop()

	default:
		return fmt.Errorf("invalid mode: %s. Must be 'client' or 'server'", *mode)
	}

	// Initialize monitoring security components (API key auth & on-premise auto-managed TLS)
	monitorAuth, err := initMonitorAuth(*authFilePath, *authFileAutoInit)
	if err != nil {
		return fmt.Errorf("monitor auth initialization failed: %w", err)
	}

	var monitorTLS *proxy.TLSManager
	needTLS := (*httpAddr != "" && (*httpCert != "" || *httpKey != "" || *httpTLSAuto)) || (*redisAddr != "" && *redisTLS)
	if needTLS {
		var extraHosts []string
		if *httpTLSHosts != "" {
			extraHosts = strings.Split(*httpTLSHosts, ",")
		}
		monitorTLS, err = proxy.NewTLSManager(proxy.TLSConfig{
			CertFile:       *httpCert,
			KeyFile:        *httpKey,
			AutoSelfSigned: *httpTLSAuto,
			AutoDir:        *httpTLSDir,
			ExtraHosts:     extraHosts,
			KeyBits:        *httpTLSKeyBits,
		})
		if err != nil {
			return fmt.Errorf("monitor TLS initialization failed: %w", err)
		}
		defer monitorTLS.Close()
	}

	// Fail-closed guard: non-loopback monitoring endpoints must use TLS + API key authentication
	// unless -allow-insecure-monitor is explicitly provided.
	if !*allowInsecureMonitor {
		if *httpAddr != "" && !proxy.IsLoopbackListenAddr(*httpAddr) {
			if monitorTLS == nil || !monitorAuth.Enabled() {
				return fmt.Errorf("refusing to expose HTTP monitor on non-loopback address %s without TLS and API key authentication (configure TCP_PEP_API_KEY or -api-key-file, or pass -allow-insecure-monitor)", *httpAddr)
			}
		}
		if *redisAddr != "" && !proxy.IsLoopbackListenAddr(*redisAddr) {
			if !*redisTLS || monitorTLS == nil || !monitorAuth.Enabled() {
				return fmt.Errorf("refusing to expose Redis monitor on non-loopback address %s without -redis-tls and API key authentication (or pass -allow-insecure-monitor)", *redisAddr)
			}
		}
	}

	if *redisAddr != "" {
		var pepInst proxy.PEPInstance
		if *mode == "client" {
			pepInst = clientPEP
		} else {
			pepInst = serverPEP
		}
		redisServer := proxy.NewRedisServer(*redisAddr, pepInst)
		redisServer.SetAuthenticator(monitorAuth)
		redisServer.SetTelemetry(telemetry)
		if *redisTLS && monitorTLS != nil {
			redisServer.SetTLSManager(monitorTLS)
		}
		if err := redisServer.Start(); err != nil {
			log.Printf("[PEP Main] Embedded Redis server failed to start: %v", err)
		} else {
			defer redisServer.Stop()
		}
	}

	var httpServer *proxy.HTTPServer
	if *httpAddr != "" {
		var pepInst proxy.PEPInstance
		if *mode == "client" {
			pepInst = clientPEP
		} else {
			pepInst = serverPEP
		}
		httpServer = proxy.NewHTTPServer(*httpAddr, "", "", pepInst)
		httpServer.SetAuthenticator(monitorAuth)
		httpServer.SetTelemetry(telemetry)
		if *pprofEnable {
			httpServer.EnablePprof()
		}
		if monitorTLS != nil {
			httpServer.SetTLSManager(monitorTLS)
		}
		if err := httpServer.Start(); err != nil {
			log.Printf("[PEP Main] Embedded HTTP server failed to start: %v", err)
		} else {
			defer httpServer.Stop()
		}
	}

	// Wait for OS signals
	for {
		sig := <-sigChan
		if sig == syscall.SIGHUP {
			if *mode == "client" && clientPEP != nil {
				log.Printf("[PEP Main] SIGHUP received. Reloading routing config from %s...", *routesPath)
				newRouter, err := config.LoadConfig(*routesPath)
				if err != nil {
					log.Printf("[PEP Main] Reload failed: %v. Keeping old routing table.", err)
				} else {
					clientPEP.UpdateRouter(newRouter)
				}
			}
			if monitorAuth != nil {
				if err := monitorAuth.Reload(); err != nil {
					log.Println("[PEP Main] API key reload failed (keeping active keys)")
				} else if monitorAuth.Enabled() {
					log.Printf("[PEP Main] Reloaded %d monitoring API key(s).", monitorAuth.KeyCount())
				}
			}
			if monitorTLS != nil {
				if err := monitorTLS.Reload(); err != nil {
					log.Printf("[PEP Main] TLS certificate reload failed (keeping active cert): %v", err)
				} else {
					obs.Audit(ctx, "tls_cert_reloaded", slog.String("fingerprint_sha256", monitorTLS.FingerprintSHA256()))
				}
			}
			if err := logCtrl.Reopen(); err != nil {
				log.Printf("[PEP Main] Log file reopen failed: %v", err)
			} else if *logFile != "" {
				slog.Info("reopened log file on SIGHUP", slog.String("log_file", *logFile))
			}
		} else {
			log.Printf("[PEP Main] Received signal %v, shutting down...", sig)
			break
		}
	}
	return nil
}

func initMonitorAuth(keyFile string, autoInit bool) (*proxy.APIKeyAuthenticator, error) {
	var staticKeys []string
	if v := strings.TrimSpace(os.Getenv("TCP_PEP_API_KEY")); v != "" {
		staticKeys = append(staticKeys, v)
	}
	if v := strings.TrimSpace(os.Getenv("TCP_PEP_API_KEYS")); v != "" {
		for _, part := range strings.Split(v, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				staticKeys = append(staticKeys, trimmed)
			}
		}
	}
	return proxy.NewAPIKeyAuthenticator(proxy.APIKeyConfig{
		StaticKeys: staticKeys,
		KeyFile:    keyFile,
		AutoInit:   autoInit,
	})
}
