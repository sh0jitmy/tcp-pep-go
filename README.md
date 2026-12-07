# TCP-PEP-GO: Adaptive FEC & Hybrid ARQ Accelerator for Ad-hoc Narrowband Networks

> English | [日本語](README_JA.md)

[![Go Reference](https://pkg.go.dev/badge/github.com/sh0jitmy/tcp-pep-go.svg)](https://pkg.go.dev/github.com/sh0jitmy/tcp-pep-go)
[![Go Test Status](https://github.com/sh0jitmy/tcp-pep-go/actions/workflows/test.yml/badge.svg)](https://github.com/sh0jitmy/tcp-pep-go/actions/workflows/test.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/sh0jitmy/tcp-pep-go)](https://goreportcard.com/report/github.com/sh0jitmy/tcp-pep-go)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

TCP-PEP-GO is a high-performance TCP Performance Enhancing Proxy (PEP) daemon written in Go, specifically optimized for high-packet-loss, high-latency, and narrowband wireless ad-hoc networks (including HF-IP links).

It features transparent TCP interception, Reed-Solomon Forward Error Correction (RS-FEC), Hybrid ARQ (NAK-based retransmission), dynamic adaptive parity sizing via Link Quality Reports (LQR), a token-bucket traffic shaper customizable for different MAC layer architectures (CSMA, TDMA, WTRP), an optional HF-IP PEP optimization engine, and hardened on-premise HTTPS/Redis monitoring with OpenTelemetry observability.

## Key Features

1. **Sessionless UDP Encapsulation**: Intercepts TCP streams transparently and wraps them into structured UDP packets with low overhead.
2. **Adaptive Forward Error Correction (Adaptive FEC)**:
   - Encodes data blocks using Reed-Solomon erasure coding ($K$ data shards to $M$ parity shards).
   - Dynamically scales parity shards $M$ down to $0$ on clean links to completely eliminate overhead.
   - Automatically increases parity $M$ up to the maximum configuration limit when packet losses are detected.
3. **Hybrid ARQ (HARQ)**:
   - Instantly triggers target packet NAK retransmissions for missing sequence numbers before waiting for TCP timeouts.
4. **Token-Bucket Traffic Shaper**: Paces packet bursts to prevent congestion and queuing delays at the bottleneck radio link.
5. **Dynamic Routing Config & SIGHUP Reload**: Manages Client-to-Server PEP mappings via CIDR/subnets in a YAML file, with hot-reloading support upon SIGHUP.
6. **HF-IP PEP Optimization Mode (`-hf-enable`)**:
   - Tailored for ultra-narrowband / high-RTT HF-IP links (e.g., 2.4–9.6 kbps, 2–5 s RTT, half-duplex/ALE link-down windows).
   - Provides payload coalescing, adaptive compression with negative-gain bypass, stateful delta encoding, local surrogate cache, QoS priority + TTL queue management, half-duplex TX scheduling, and `red`/`black` security boundary support.
7. **Hardened On-Premise Monitoring (HTTPS + API Key & Redis Auth/TLS)**:
   - Embeds both an HTTPS JSON monitoring/control API (`/stats`, `/metrics/hf`, `/link`, `/healthz`) and a Redis-protocol-compatible RESP server (`127.0.0.1` loopback-only by default).
   - Zero-touch auto-managed RSA (3072-bit+) TLS with automatic renewal, overlapping multi-key API auth (`read:` / `admin:` scopes), fail-closed non-loopback guards, and zero-downtime `SIGHUP` reload.
8. **OpenTelemetry (OTLP/HTTP) & Rotatable Structured Logging**:
   - Exports W3C `traceparent`-correlated traces and PEP/HF/Auth/Runtime metrics over OTLP/HTTP.
   - Emits `log/slog` structured/audit logs with built-in size/backup/age rotation, gzip compression, and `SIGHUP` log reopen.

---

## Documentation

| Document | English | 日本語 |
| :--- | :---: | :---: |
| **Core Architecture & Functional Design** (UDP encapsulation, Adaptive RS-FEC, HARQ, Shaper) | [design.md](design.md) | [design_ja.md](design_ja.md) |
| **HF-IP PEP Design Specification & Traceability Matrix** (FR/NFR, wire extensions, evaluation) | [docs/hf_pep_design_and_traceability.md](docs/hf_pep_design_and_traceability.md) | [docs/hf_pep_design_and_traceability_ja.md](docs/hf_pep_design_and_traceability_ja.md) |

---

## Architecture Overview

```mermaid
graph LR
    App[TCP Client] <-->|TCP Interception| CPEP[Client-PEP]
    CPEP <-->|Paced RS-FEC + HARQ / HF-IP over UDP| SPEP[Server-PEP]
    SPEP <-->|TCP Relay| Srv[Target TCP Server]
    
    Monitor[curl / redis-cli / Dashboard] <-->|HTTPS + API Key / RESP| CPEP
    CPEP -->|OTLP/HTTP Traces & Metrics| OTel[OpenTelemetry Collector]
```

---

## Installation & Build

### Prerequisites
- Go 1.26 or later

### Building the Daemon
Use the provided `Makefile` to build and test:

```bash
# Build the binary
make build

# Run unit and E2E integration tests
make test
```

### Static Analysis, License & Vulnerability Checks
```bash
# Run Apache 2.0 license header check
make license-check

# Run golangci-lint
make lintcheck

# Run staticcheck
make staticcheck

# Run govulncheck dependency vulnerability scans
make vulncheck

# Run all checks and tests together
make check
```

---

## Configuration

In client mode, the mapping of target TCP destinations to their corresponding Server-PEPs is defined in `routes.yaml`:

```yaml
routes:
  # Route specific host
  - original_dst: "192.168.1.100:80"
    server_pep: "10.0.0.2:20000"
  
  # Route subnet
  - original_dst: "172.16.0.0/16"
    server_pep: "10.0.0.3:20000"
```

To reload this routing table dynamically without stopping active proxy connections:
```bash
kill -HUP <PID_OF_TCP_PEP_DAEMON>
```

---

## Command Line Options

The PEP daemon supports the following command-line flags:

| Option | Type | Default | Description |
| :--- | :---: | :---: | :--- |
| `-mode` | string | `client` | PEP operation mode. Either `client` (TCP transparent proxy intercepting) or `server` (UDP listening and TCP termination). |
| `-listen` | string | `:10080` | Listen address. For `client` mode, it is the TCP transparent proxy listen address. For `server` mode, it is the UDP encapsulation listening address. |
| `-routes` | string | `routes.yaml` | Path to the routing table YAML file mapping original TCP destinations to Server-PEP UDP addresses (client mode only). |
| `-mtu` | int | `1200` | Link MTU size (maximum payload size for UDP packets). Allowed range: 100 to 1500. |
| `-bandwidth` | int | `128000` | Link bandwidth limit in bps (e.g., `128000` for 128 kbps). Set to `0` to disable the token-bucket shaper. |
| `-fec-k` | int | `10` | FEC data shards $K$ (number of data packets in one coding block). |
| `-fec-m` | int | `3` | FEC maximum parity shards $M$ (maximum number of parity packets in one block, defining the upper bound for adaptive scaling). |
| `-idle-timeout` | int | `300` | Session idle timeout in seconds before resources are automatically cleaned up. |
| `-redis-addr` | string | `127.0.0.1:6379` | Address of the embedded Redis (RESP) monitoring server (loopback-only by default). Set to empty string to disable. |
| `-redis-tls` | bool | `false` | Enable TLS 1.2+ on the embedded Redis monitoring server (shares TLSManager with HTTPS monitor). |
| `-http-addr` | string | `127.0.0.1:8080` | Address of the embedded HTTP/HTTPS monitoring server (loopback-only by default). Set to empty string to disable. |
| `-http-cert` | string | `""` | Path to external TLS certificate file (.crt) for HTTPS monitoring (supports zero-downtime hot reload). |
| `-http-key` | string | `""` | Path to external TLS private key file (.key) for HTTPS monitoring. Must be provided alongside `-http-cert`. |
| `-http-tls-auto` | bool | `true` | Auto-generate and auto-renew an RSA (>= 3072-bit) self-signed TLS certificate for on-premise HTTPS when `-http-cert`/`-http-key` are unset. |
| `-http-tls-dir` | string | `""` | Directory to persist the auto-generated TLS cert/key (`0600`) across restarts so clients can pin its SHA-256 fingerprint. |
| `-http-tls-hosts` | string | `""` | Comma-separated extra DNS names or IP addresses added to the auto-generated certificate SANs. |
| `-http-tls-key-bits` | int | `3072` | RSA key size in bits for auto-generated TLS certificates (minimum `3072`, e.g. `3072` or `4096`). |
| `-api-key-file` | string | `""` | Path to multi-key API key file (supports overlapping keys, `read:`/`admin:` scopes, SIGHUP/mtime hot reload). Env vars `TCP_PEP_API_KEY` / `TCP_PEP_API_KEYS` are also supported. |
| `-api-key-auto-init` | bool | `true` | Auto-generate a 256-bit API key file (`0600`) on first startup when `-api-key-file` does not exist. |
| `-allow-insecure-monitor` | bool | `false` | Allow binding monitoring endpoints to non-loopback addresses without TLS and API key authentication (not recommended). |
| `-pprof-enable` | bool | `false` | Enable `admin`-scoped, HTTPS-protected `/debug/pprof/*` endpoints on the private monitoring mux. |
| `-log-file` | string | `""` | Path to rotating structured log file (`0600`). Empty writes to stderr only. |
| `-log-format` | string | `json` | Structured log format (`json` or `text`) via `log/slog` with automatic `trace_id`/`span_id` and `log_type="audit"` tagging. |
| `-log-level` | string | `info` | Minimum log level (`debug`, `info`, `warn`, `error`). |
| `-log-max-size-mb` | int | `50` | Maximum log file size in MiB before rotation. |
| `-log-max-backups` | int | `5` | Maximum number of rotated backup log files to retain. |
| `-log-max-age-days` | int | `30` | Maximum retention age in days for rotated log files. |
| `-log-compress` | bool | `true` | Gzip-compress rotated log backup files. |
| `-log-also-stderr` | bool | `false` | Duplicate log output to stderr when `-log-file` is configured. |
| `-otel-endpoint` | string | `""` | OpenTelemetry OTLP/HTTP collector endpoint (e.g. `127.0.0.1:4318` or `https://otel.internal:4318`; falls back to `OTEL_EXPORTER_OTLP_ENDPOINT`). |
| `-otel-service-name` | string | `tcp-pep-go` | OpenTelemetry `service.name` resource attribute. |
| `-otel-insecure` | bool | `false` | Use plain HTTP for OTLP/HTTP export (e.g., localhost collector). |
| `-otel-export-interval` | duration | `15s` | Periodic OpenTelemetry metric export interval. |
| `-hf-enable` | bool | `false` | Enable HF-IP PEP optimizations (coalescing, adaptive compression, delta transfer, QoS/TTL, link/ALE control). |
| `-hf-boundary` | string | `red` | Security boundary mode in HF mode: `red` (cleartext optimization) or `black` (ciphertext bypass). |
| `-hf-coalesce-ms` | int | `60` | Maximum hold time in ms for HF payload coalescing (`0` to disable). |
| `-hf-compress` | bool | `true` | Enable adaptive payload compression with negative-gain bypass in HF mode. |
| `-hf-delta` | bool | `true` | Enable stateful delta transfer in HF mode. |
| `-hf-cache` | bool | `false` | Enable client-side local surrogate cache in HF mode. |
| `-hf-half-duplex` | bool | `false` | Enable half-duplex TX opportunity scheduling in HF mode. |
| `-max-sessions` | int | `64` | Maximum concurrent PEP sessions in HF mode. |
| `-max-buffer-bytes` | int64 | `2097152` | Maximum total HF queue buffer size in bytes (default: 2 MiB). |

---

## Usage

### 1. Server-PEP Mode
Start the PEP daemon on the server side (near the target destination):
```bash
./tcp-pep-daemon \
  -mode server \
  -listen :20000 \
  -mtu 1200 \
  -bandwidth 128000 \
  -fec-k 5 \
  -fec-m 2
```

### 2. Client-PEP Mode
Start the PEP daemon on the client side (intercepting transparently redirected TCP traffic):
```bash
./tcp-pep-daemon \
  -mode client \
  -listen :10080 \
  -routes routes.yaml \
  -mtu 1200 \
  -bandwidth 128000 \
  -fec-k 5 \
  -fec-m 2 \
  -redis-addr 127.0.0.1:6379 \
  -http-addr 127.0.0.1:8080
```

---

## Real-time Monitoring via Built-in HTTP/HTTPS Interface

The Client-PEP and Server-PEP daemons spin up a hardened embedded HTTPS server (bound to `127.0.0.1:8080` by default with TLS 1.2+ enabled via `-http-tls-auto=true`).

### On-Premise Low-Maintenance Security Design
- **Zero-Touch Auto-Managed TLS**: When `-http-cert`/`-http-key` are omitted, an RSA 3072-bit (configurable up to 8192-bit via `-http-tls-key-bits`, e.g., `4096`) self-signed certificate is generated automatically and renewed in the background before expiry with zero downtime. Pass `-http-tls-dir` to persist the cert/key (`0600`) across restarts so clients can pin the logged SHA-256 fingerprint. External certs from an internal CA are hot-reloaded on `SIGHUP` or file modification.
- **Overlapping Multi-Key API Auth (Zero-Downtime Rollover)**: Provide API keys via `TCP_PEP_API_KEY` or `-api-key-file` (auto-initialized with `0600` permissions if missing). Multiple keys can be active simultaneously for painless rotation without forced expiry; optional `read:` / `admin:` prefixes separate read-only monitoring from `POST /link` control, and repeated failures are rate-limited (`429`).
- **Fail-Closed Exposure Guard**: Binding `-http-addr` or `-redis-addr` to a non-loopback address requires both TLS and API key authentication unless `-allow-insecure-monitor` is explicitly passed.

### 1. Option A (Recommended, Zero-Maintenance): Auto-Managed HTTPS + API Key
No external `openssl` commands needed—certificates and API key files are auto-generated (`0600`) on first boot and auto-renewed 30 days before expiration without restarting:
```bash
./tcp-pep-daemon -mode client -routes routes.yaml \
  -http-addr 0.0.0.0:8443 \
  -http-tls-dir /var/lib/tcp-pep/tls \
  -http-tls-hosts "pep.internal,192.168.10.5" \
  -api-key-file /var/lib/tcp-pep/api.keys
```
Copy `/var/lib/tcp-pep/tls/monitor.crt` to monitoring clients to verify TLS strictly without `-k`:
```bash
$ curl --cacert /var/lib/tcp-pep/tls/monitor.crt \
    -H "Authorization: Bearer <API_KEY>" \
    https://192.168.10.5:8443/stats

$ curl --cacert /var/lib/tcp-pep/tls/monitor.crt \
    -H "X-API-Key: <API_KEY>" \
    https://192.168.10.5:8443/metrics/hf
```
Zero-downtime API key rotation:
```bash
# 1. Append the new key (both old and new keys are valid simultaneously)
echo "admin:<NEW_API_KEY>" >> /var/lib/tcp-pep/api.keys
kill -HUP <PID>

# 2. After migrating clients, remove the old key line and reload
kill -HUP <PID>
```

### 2. Option B: Private CA / `openssl` Certificate Generation & Hot Reload
If you prefer issuing certificates from an on-premise private CA with SANs (RSA 3072-bit or higher):
```bash
# 1. Create a private CA (one-time, RSA 4096-bit)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out ca.key
openssl req -x509 -new -nodes -key ca.key -sha384 -days 3650 \
  -subj "/CN=tcp-pep-onprem-ca" -out ca.crt

# 2. Generate server key & CSR (RSA 3072-bit; use 4096 for stronger keys)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out server.key
openssl req -new -key server.key -subj "/CN=pep.internal" -out server.csr

# 3. Sign server certificate with SANs
cat <<'EOF' > san.ext
subjectAltName = DNS:localhost,DNS:pep.internal,IP:127.0.0.1,IP:192.168.10.5
extendedKeyUsage = serverAuth
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 825 -sha256 -extfile san.ext

chmod 600 server.key ca.key
```
Start the daemon with `-http-cert`/`-http-key`, and reload updated certificates without downtime via `SIGHUP`:
```bash
./tcp-pep-daemon -mode client -routes routes.yaml \
  -http-addr 0.0.0.0:8443 \
  -http-cert /etc/tcp-pep/server.crt \
  -http-key /etc/tcp-pep/server.key \
  -api-key-file /etc/tcp-pep/api.keys

# Verify with private CA certificate
curl --cacert ca.crt -H "Authorization: Bearer <API_KEY>" https://192.168.10.5:8443/stats

# Zero-downtime reload after replacing cert/key files
kill -HUP <PID>
```

### 3. Option C: Localhost-Only Plain HTTP (Reverse Proxy / SSH Tunnel)
When placing `tcp-pep-daemon` behind a local reverse proxy (Nginx/Envoy) or accessing it via SSH port forwarding, plain HTTP remains available on loopback (`127.0.0.1`) via `-http-tls-auto=false` (non-loopback plain HTTP is blocked by fail-closed default):
```bash
./tcp-pep-daemon -mode client -routes routes.yaml \
  -http-addr 127.0.0.1:8080 -http-tls-auto=false

# Example: access securely from an admin host over SSH port forwarding
ssh -L 18080:127.0.0.1:8080 user@pep-host
curl http://127.0.0.1:18080/stats
```

### 4. JSON Response Example
```json
{
  "1": {
    "stream_id": 1,
    "mode": "client",
    "target_addr": "127.0.0.1:8080",
    "cur_m": 0,
    "fec_k": 5,
    "fec_m": 2,
    "tx_bytes": 109840,
    "rx_bytes": 109840,
    "tx_packets": 110,
    "rx_packets": 110,
    "tx_retransmissions": 0,
    "losses": 0,
    "consecutive_ok": 12,
    "last_active": "2026-05-23T22:31:49Z"
  }
}
```

### 5. OpenTelemetry (OTLP/HTTP) & Rotatable Structured Logging
- **OpenTelemetry Export**: Configure `-otel-endpoint` (or `OTEL_EXPORTER_OTLP_ENDPOINT`) to export W3C `traceparent`-correlated HTTP traces and PEP/HF/Auth/Runtime metrics over OTLP/HTTP (`/v1/traces`, `/v1/metrics`) to any OpenTelemetry Collector.
- **Structured Audit Logging & Built-in Rotation**: Configure `-log-file` to emit `log/slog` JSON logs (`0600`) with built-in size rotation, backup count/age pruning, gzip compression, and `SIGHUP` file reopen compatibility with external `logrotate`. Security/control events carry `"log_type":"audit"` plus `trace_id`/`span_id` for Fluent Bit / SIEM routing.
- **Healthz & Protected `pprof`**: `GET /healthz` exposes liveness/uptime, and `-pprof-enable` exposes `/debug/pprof/*` strictly behind HTTPS + `admin` API key scope.
```bash
./tcp-pep-daemon -mode client -routes routes.yaml -hf-enable \
  -http-addr 0.0.0.0:8443 \
  -http-tls-dir /var/lib/tcp-pep/tls \
  -api-key-file /var/lib/tcp-pep/api.keys \
  -log-file /var/log/tcp-pep/daemon.log \
  -log-format json -log-max-size-mb 50 -log-max-backups 7 -log-max-age-days 30 \
  -otel-endpoint https://otel-collector.internal:4318 \
  -pprof-enable
```

### 6. Built-in HTMX Real-Time Web Dashboard (`/ui`)
Open `https://<monitor-addr>/ui` (or `http://127.0.0.1:8080/ui` on loopback) in any browser to inspect live PEP telemetry with zero external CDN or Node.js dependencies (HTMX and CSS are compiled directly into the single Go binary via `//go:embed` for air-gapped environments):
- **1-Second Traffic & Retransmission Telemetry**: Live TX/RX bytes/sec, bps, packets/sec, HARQ retransmissions/sec, retransmission ratio, adaptive FEC `cur_m / max_m`, daemon runtime stats, and pure server-rendered 60-second SVG sparkline charts (auto-refreshing every 1s via HTMX).
- **Server ↔ Client PEP Tunnel Connections**: Aggregates all active UDP tunnel peers alongside configured standby routes from `routes.yaml` with per-peer throughput, retransmission rates, and health badges (`CONNECTED` / `DEGRADED` / `LOSSY` / `STANDBY`).
- **Active Sessions**: Live-filterable table (`?q=`) of all held streams showing target TCP endpoint, peer PEP UDP address, 1-second & cumulative throughput, FEC `(K, cur_m / M)`, HARQ retransmissions, LQR losses, and idle age.
- **HF-IP PEP Panel & Admin Link Control**: Displays HF bandwidth savings, coalescing/compression/delta/cache/QoS counters, live radio link/ARQ/ALE state, and an `admin`-scoped HTMX control form (`POST /ui/actions/link`).
- **API Key Session Login**: When API key authentication is enabled, `/ui` redirects unauthenticated browsers to `/ui/login` and issues an ephemeral `HttpOnly; SameSite=Strict; Secure` session cookie backed by `read:` / `admin:` RBAC. Full aggregated telemetry is also available as JSON at `GET /api/monitor`.

---

## Real-time Monitoring via Built-in Redis Interface

The Client-PEP daemon spins up a lightweight embedded Redis-protocol compatible server (`127.0.0.1:6379` by default; pass `-redis-addr ""` to disable). When API key authentication is configured, Redis `AUTH` is automatically enforced, and `-redis-tls` enables TLS 1.2+ using the shared `TLSManager`.

You can query live session statistics, adaptive parity statuses, and network traffic volume directly using `redis-cli`:

### Querying active stream IDs
```bash
$ redis-cli SMEMBERS tcp-pep:active_streams
1) "1"
2) "2"
```

### Querying individual session statistics
```bash
$ redis-cli HGETALL tcp-pep:session:1
 1) "stream_id"
 2) "1"
 3) "mode"
 4) "client"
 5) "target_addr"
 6) "127.0.0.1:8080"
 7) "cur_m"               # Current adaptive parity size (M)
 8) "0"
 9) "fec_k"
10) "5"
11) "fec_m"
12) "2"
13) "tx_bytes"            # Accumulated transmitted bytes (UDP)
14) "109840"
15) "rx_bytes"            # Accumulated received bytes (UDP)
16) "109840"
17) "tx_packets"
18) "110"
19) "rx_packets"
20) "110"
21) "losses"              # Last reported packet loss count from LQR
22) "0"
23) "consecutive_ok"      # Consecutive error-free blocks
24) "12"
25) "last_active"
26) "2026-05-23T22:31:49Z"
```

### Checking server keys
```bash
$ redis-cli KEYS "*"
1) "tcp-pep:active_streams"
2) "tcp-pep:session:1"
```

---

## License

This project is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full license text.
