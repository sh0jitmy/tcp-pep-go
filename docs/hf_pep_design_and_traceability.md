# HF-IP PEP Design Specification, Traceability Matrix & Evaluation Report

> English | [日本語](hf_pep_design_and_traceability_ja.md)

This document details the architecture, implementation modules, protocol extensions, requirements traceability matrix (Section 5), and emulation evaluation results for the **HF-IP Performance Enhancing Proxy (PEP)** built on `tcp-pep-go` for ultra-narrowband, high-latency, high-error-rate, half-duplex, and 3G/4G ALE (Automatic Link Establishment) HF radio environments (3–30 MHz).

---

## 1. System Architecture & Module Overview

Extending `tcp-pep-go` (transparent TCP termination + RS-FEC + HARQ + embedded HTTPS/Redis monitoring) with full backward compatibility, the **`hf/` package** and protocol extensions add HF-specific payload optimization, security boundary enforcement, QoS scheduling, and lower-layer link/ALE coordination.

```mermaid
flowchart LR
    subgraph North["Northbound (LAN/WAN / RED or BLACK)"]
        App[Endpoint / Application / VPN]
    end

    subgraph CPEP["Client-PEP (HF Mode)"]
        TCPTerm["Local TCP Termination\n(MaxSessions Cap)"]
        Cache["Local Cache /\nSurrogate Responder (hf/cache.go)"]
        Coal["Payload Coalescer\n(hf/coalescer.go)"]
        Pipe["HF Pipeline\nBoundary Check -> Delta -> Adaptive Comp\n(hf/security, delta, compression, pipeline)"]
        Ctx["Header Context &\nEpoch Resync (hf/context.go)"]
        Sched["Priority Preemption,\nTTL & Overflow Scheduler\n(hf/qos.go)"]
        LinkCtrl["Link / ARQ / Half-Duplex /\n3G-4G ALE Controller (hf/link.go)"]
        Obs["Observability\nHTTPS /metrics/hf, /link, OTel & Redis\n(hf/metrics.go, obs/)"]
    end

    subgraph South["Southbound (HF Link / STANAG 5066 / 3G-4G ALE)"]
        HF["HF Modem / Subnet / Emulator"]
    end

    App <-->|TCP| TCPTerm
    TCPTerm <--> Cache
    Cache --> Coal --> Pipe --> Sched
    Ctx <--> Pipe
    LinkCtrl <--> Sched
    Sched <-->|6B Header + 2B HF Envelope| HF
    Obs -.-> Sched
    Obs -.-> LinkCtrl
```

### Module Inventory
| Module | File(s) | Responsibility |
| :--- | :--- | :--- |
| Protocol Extensions | [protocol/header.go](../protocol/header.go) | `TypeCtxSync (0x8)`, `TypeCtxSyncReq (0x9)`, `TypeNakBatch (0xA)`, and 6-byte compact `DATA` header |
| Route Policy | [config/config.go](../config/config.go) | Per-route YAML priority, TTL, security boundary, compression/delta/cache policies (`LookupRule`) |
| HF Config & Types | [hf/config.go](../hf/config.go) | Priority classes (`P0`–`P3`), security boundary (`red`/`black`), resource caps, default presets |
| Security Boundary | [hf/security.go](../hf/security.go) | BLACK-side bypass and automatic TLS/SSH/high-entropy ciphertext detection |
| Context & Resync | [hf/context.go](../hf/context.go) | `StreamID` + 4-bit `Epoch` context table, mismatch detection, epoch rotation resync |
| Payload Coalescing | [hf/coalescer.go](../hf/coalescer.go) | Small-packet batching up to `MaxBytes` or `MaxHoldTime` with transparent unpack |
| Adaptive Compression | [hf/compression.go](../hf/compression.go) | Pooled raw DEFLATE with min-size, min-gain threshold, and ciphertext fast bypass |
| Delta Transfer | [hf/delta.go](../hf/delta.go) | 4-byte anchor COPY/INSERT delta encoding and reference-ID desync detection (`ErrDeltaDesync`) |
| Local Surrogate Cache | [hf/cache.go](../hf/cache.go) | Bounded-memory TTL cache for periodic polling (auto-bypassed in BLACK boundary) |
| Unified Pipeline | [hf/pipeline.go](../hf/pipeline.go) | 2-byte HF payload envelope (`[Epoch(4b)|Flags(4b)][RefID(8b)]`) encode/decode |
| Link / ALE Control | [hf/link.go](../hf/link.go) | Dynamic effective bitrate tracking, ARQ coordination, half-duplex TX Opp, 3G/4G ALE switchover |
| QoS Scheduler | [hf/qos.go](../hf/qos.go) | 4-class strict priority queue, preemption, pre-TX TTL discard, priority/freshness overflow drop |
| Metrics & Engine | [hf/metrics.go](../hf/metrics.go), [hf/engine.go](../hf/engine.go) | Bandwidth reduction, coalescing, discard, ARQ/ALE counters, and `MaxSessions` enforcement |
| Proxy & CLI Integration | [proxy/session.go](../proxy/session.go), [proxy/client.go](../proxy/client.go), [proxy/server.go](../proxy/server.go), [proxy/http_server.go](../proxy/http_server.go), [proxy/redis_server.go](../proxy/redis_server.go), [cmd/main.go](../cmd/main.go) | HF engine wiring, ACK/LQR suppression, batched NAKs, HTTPS `/metrics/hf` & `/link`, Redis hash, CLI flags |
| Evaluation & Emulator | [protocol/header_test.go](../protocol/header_test.go), [hf/hf_test.go](../hf/hf_test.go), [e2e/hf_emulator.go](../e2e/hf_emulator.go), [e2e/hf_eval_test.go](../e2e/hf_eval_test.go) | Unit tests for every REQ, HF link emulator, and full E2E verification suite |

---

## 2. Protocol Frame Extensions (HF Mode)

1. **Compact Data Frame (`REQ-TRN-03`)**:
   - Base Header (2B) + Data Header (4B) = **6B** (**85% header reduction** vs. 40B raw IPv4 + TCP).
   - HF Payload Envelope (2B): `[Epoch (4b) | Flags (4b)] [RefID (8b)]`
     - `Flags`: `bit0=Compressed`, `bit1=Delta`, `bit2=Coalesced`, `bit3=EncryptedBypass`.
2. **ACK Suppression & Batched NAK Frame (`REQ-TRN-02`)**:
   - Suppresses standalone `LQR` / ACK frames on clean links when `M=0` (`AckSuppressedCount`).
   - Aggregates multiple missing `SeqNum` values and optional `LQR` feedback into a single **`TypeNakBatch (0xA)`** frame.
3. **Context Resynchronization Control Frames (`REQ-TRN-04`)**:
   - Emits **`TypeCtxSyncReq (0x9)`** on unknown `StreamID`, `Epoch` mismatch, delta desync, or decode error.
   - Peer advances strictly past both epochs (`RotateEpochPast`), resets stateful codecs, and sends **`TypeCtxSync (0x8)`** at highest priority (`P0`).

---

## 3. Requirements Traceability Matrix & Verification Results (Section 5)

All tests were verified with `go test -v -race ./...`, `make lintcheck`, `make staticcheck`, `make vulncheck`, and `make license-check`.

| REQ ID | Priority | Design Specification | Implementation | Test Case(s) | Pass/Fail Criterion | Measured Result |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| **REQ-TRN-01** | Must | Split-TCP local termination (zero raw TCP over HF link) | `proxy/client.go`, `proxy/server.go`, `proxy/session.go` | `TestHF_E2E_REQ_TRN_01_02_LocalTerminationAndAckSuppression` | Local TCP termination on both ends, PEP frames only on HF link, 100% integrity | **PASS** (100% integrity, 0 raw TCP packets) |
| **REQ-TRN-02** | Must | Standalone ACK/LQR suppression & `TypeNakBatch` aggregation | `protocol/header.go`, `proxy/session.go` | `TestHF_E2E_REQ_TRN_01_02_LocalTerminationAndAckSuppression` | 0 standalone LQRs when clean (`M=0`); 0 individual NAKs & `NAK_BATCH > 0` on loss | **PASS** (0 standalone LQRs, 5 suppressed; lossy `NAK_BATCH=5`, 0 single NAKs) |
| **REQ-TRN-03** | Must | 12-bit `StreamID` + 4-bit `Epoch` context header compression | `protocol/header.go`, `hf/context.go`, `hf/pipeline.go` | `TestHFPacketMarshalUnmarshal`, `TestREQ_TRN_03_04_ContextAndResync` | Fixed 6B DATA header (85% reduction vs. 40B IPv4/TCP) | **PASS** (6B DATA header; destination sent once on `CONNECT`) |
| **REQ-TRN-04** | Must | Automatic context resync on epoch/stream/delta mismatch | `hf/context.go`, `proxy/session.go`, `proxy/server.go` | `TestREQ_TRN_03_04_ContextAndResync`, `TestHF_E2E_REQ_TRN_03_04_ContextResync` | Automatic `CTX_SYNC_REQ` -> `CTX_SYNC` recovery after forced epoch drift | **PASS** (`CTX_SYNC_REQ=1`, `CTX_SYNC=2`, clean recovery in ~60 ms) |
| **REQ-PLD-01** | Must | Payload coalescing by `MaxBytes` & `MaxHoldTime` | `hf/coalescer.go`, `proxy/session.go` | `TestREQ_PLD_01_Coalescing`, `TestHF_E2E_REQ_PLD_01_02_03_BandwidthReduction` | Coalescing ratio >= 2.0x with 100% unpack integrity | **PASS** (unit 3.0x; E2E telemetry **2.36x**) |
| **REQ-PLD-02** | Should | Pooled raw DEFLATE adaptive compression + bypass | `hf/compression.go`, `hf/pipeline.go` | `TestREQ_PLD_02_AdaptiveCompression`, `TestHF_E2E_REQ_PLD_01_02_03_BandwidthReduction` | >50% compression on structured text; bypass on small/random/encrypted data | **PASS** (all 4 paths verified; 6 E2E compressions applied) |
| **REQ-PLD-03** | Should | 4B-anchor COPY/INSERT delta encoding + RefID sync | `hf/delta.go`, `hf/pipeline.go` | `TestREQ_PLD_03_DeltaTransfer`, `TestHF_E2E_REQ_PLD_01_02_03_BandwidthReduction` | Delta size <= 35% on periodic updates; total wire reduction vs. raw TCP/IP >= 70% | **PASS** (30 telemetry msgs: raw TCP/IP 8,340B -> HF **919B**, **89.0% reduction**, **84.5%** vs. app payload) |
| **REQ-PLD-04** | May | Client-PEP local TTL-bounded surrogate cache | `hf/cache.go`, `proxy/session.go` | `TestREQ_PLD_04_LocalCache`, `TestHF_E2E_REQ_PLD_04_LocalProxyCache` | 0 HF frames sent for repeated polls 2–10 within TTL | **PASS** (9/10 local cache hits, **0 extra HF frames**, 900B saved) |
| **REQ-LNK-01** | Must | Dynamic effective bitrate & waveform/SNR pacing | `hf/link.go`, `hf/qos.go`, `proxy/http_server.go` | `TestREQ_LNK_01_02_03_04_LinkARQHalfDuplexALE`, `TestHF_E2E_REQ_LNK_01_02_03_04_LinkAndALEControl` | Immediate pacing update on runtime rate changes (9600 -> 1200 -> 4800 bps) | **PASS** (dynamic `POST /link` verified, `RateUpdates=2`) |
| **REQ-LNK-02** | Must | Lower-layer ARQ coordination & duplicate retrans suppression | `hf/link.go`, `hf/qos.go`, `proxy/session.go` | `TestREQ_LNK_01_02_03_04_LinkARQHalfDuplexALE` | Suppress upper-layer duplicate retransmissions while `ARQRetransmitting`/`ARQAckPending` | **PASS** (`ARQRetransSuppressed >= 1`, `ARQStateTransitions >= 2`) |
| **REQ-LNK-03** | Must | Half-duplex TX/RX & TX Opportunity gating + timer pause | `hf/link.go`, `hf/qos.go`, `proxy/session.go` | `TestREQ_LNK_01_02_03_04_LinkARQHalfDuplexALE`, `TestHF_E2E_REQ_LNK_01_02_03_04_LinkAndALEControl` | Hold queue & pause timers during `DuplexRX`; send within granted TX Opp budget | **PASS** (held during RX, transmitted upon 512B TX Opp grant) |
| **REQ-LNK-04** | Should | 3G/4G ALE channel switch hold & priority resumption | `hf/link.go`, `hf/qos.go` | `TestREQ_LNK_01_02_03_04_LinkARQHalfDuplexALE`, `TestHF_E2E_REQ_LNK_01_02_03_04_LinkAndALEControl` | Hold TX during `ALESwitching`; resume `P0` -> `P3` upon `ALELinked` | **PASS** (held during blackout, resumed `[CTRL, BULK]` order) |
| **REQ-QOS-01** | Must | 4-class strict priority queue & preemption (`P0`–`P3`) | `hf/qos.go`, `config/config.go` | `TestREQ_QOS_01_02_03_PriorityPreemptionTTLOverflow`, `TestHF_E2E_REQ_QOS_01_02_03_PreemptionAndTTL` | `P0` emergency preempts queued `P3` bulk at next frame boundary | **PASS** (order `[BULK-0 EMERGENCY-0 BULK-1..5]`, `Preemptions=1`) |
| **REQ-QOS-02** | Must | Per-class TTL enforcement & pre-TX stale discard | `hf/qos.go` | `TestREQ_QOS_01_02_03_PriorityPreemptionTTLOverflow`, `TestHF_E2E_REQ_QOS_01_02_03_PreemptionAndTTL` | Expired `P1` position frames never transmitted; drop metrics incremented | **PASS** (`STALE-POS` sent 0 times, `TTLDrops=1 (100B)`) |
| **REQ-QOS-03** | Must | Priority & freshness-based queue overflow drop policy | `hf/qos.go` | `TestREQ_QOS_01_02_03_PriorityPreemptionTTLOverflow` | Drop oldest lowest-priority items on cap; protect high-priority & fresh items | **PASS** (oldest `P3` evicted for `P0`; buffer <= cap) |
| **REQ-SEC-01** | Must | Security boundary compliance (`black` + TLS/SSH/entropy bypass) | `hf/security.go`, `hf/pipeline.go`, `hf/cache.go` | `TestREQ_SEC_01_SecurityBoundary`, `TestHF_E2E_REQ_SEC_01_BlackBoundary` | 0 compression, 0 delta, 0 cache ops in BLACK mode; 100% integrity | **PASS** (`EncryptionBypassCount=2 (606B)`, 0 comp/delta/cache) |
| **REQ-RES-01** | Must | Concurrent session limit, per-class & global buffer caps | `hf/engine.go`, `hf/qos.go`, `hf/cache.go`, `hf/compression.go` | `TestREQ_RES_01_SessionLimits`, `TestHF_E2E_REQ_RES_01_OBS_01_LimitsAndMetrics` | Reject connections beyond `MaxSessions`; buffer strictly <= `MaxTotalBufferBytes` | **PASS** (`MaxSessions=1` rejected 2nd session, `RejectedSessions=1`) |
| **REQ-OBS-01** | Must | Bandwidth, coalescing, discard & ARQ/ALE metrics export | `hf/metrics.go`, `proxy/http_server.go`, `proxy/redis_server.go`, `obs/otel.go` | `TestHF_E2E_REQ_RES_01_OBS_01_LimitsAndMetrics`, `TestE2E_MonitorSecurity_HTTPSAndRedis` | Full metrics accessible via HTTPS `GET /metrics/hf`, Redis `tcp-pep:hf_metrics`, and OTel OTLP/HTTP | **PASS** (verified via HTTPS JSON, Redis hash, and OTLP collector) |

---

## 4. HF Mode Deployment & Usage Examples

### CLI Startup
```bash
# Server-PEP (HF mode; FEC K=1, M=0 when paired with lower-layer STANAG 5066 ARQ)
./tcp-pep-daemon -mode server -listen :20000 -bandwidth 4800 -fec-k 1 -fec-m 0 \
  -hf-enable -hf-boundary red -http-addr 127.0.0.1:8081

# Client-PEP (HF mode with 60ms coalescing, adaptive compression, delta, half-duplex, hardened HTTPS + API key)
./tcp-pep-daemon -mode client -listen :10080 -routes routes.yaml -bandwidth 4800 -fec-k 1 -fec-m 0 \
  -hf-enable -hf-boundary red -hf-coalesce-ms 60 -hf-compress -hf-delta -hf-half-duplex \
  -max-sessions 32 -max-buffer-bytes 2097152 \
  -http-addr 0.0.0.0:8443 -http-tls-dir /var/lib/tcp-pep/tls -api-key-file /var/lib/tcp-pep/api.keys
```

### Per-Route Policy Example (`routes.yaml`)
```yaml
routes:
  - original_dst: "192.168.10.10:5000"
    server_pep: "10.0.0.2:20000"
    priority: "position"
    ttl: "5s"
    security_boundary: "red"
    enable_delta: true
  - original_dst: "192.168.10.20:443"
    server_pep: "10.0.0.2:20000"
    priority: "normal"
    ttl: "30s"
    security_boundary: "black"
    disable_compression: true
```

### Runtime Monitoring & Link Control API (HTTPS + API Key)
```bash
# Query HF optimization metrics (read or admin API key)
curl --cacert /var/lib/tcp-pep/tls/monitor.crt \
  -H "Authorization: Bearer <API_KEY>" \
  https://127.0.0.1:8443/metrics/hf

# Notify 3G/4G ALE channel switch start (admin API key required)
curl --cacert /var/lib/tcp-pep/tls/monitor.crt \
  -X POST -H "Authorization: Bearer <ADMIN_API_KEY>" \
  https://127.0.0.1:8443/link \
  -d '{"ale_state":"switching","ale_channel":"CH-07"}'

# Notify ALE relink + 2400 bps effective rate + TX opportunity grant
curl --cacert /var/lib/tcp-pep/tls/monitor.crt \
  -X POST -H "Authorization: Bearer <ADMIN_API_KEY>" \
  https://127.0.0.1:8443/link \
  -d '{"ale_state":"linked","ale_channel":"CH-07","effective_bps":2400,"duplex_state":"tx","tx_opp_bytes":1024,"tx_opp_ms":3000}'
```
