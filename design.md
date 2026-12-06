# Functional Design Specification: TCP PEP (TCP Accelerator) for Narrowband & Wireless Ad-hoc Networks

> English | [日本語](design_ja.md)

This document specifies the functional design of a distributed, general-purpose **TCP Performance Enhancing Proxy (PEP)** using **sessionless UDP encapsulation + Forward Error Correction (FEC) + Hybrid ARQ (HARQ)**, tailored for wireless ad-hoc networks characterized by dynamic topologies, frequent transient link outages, high packet loss, high latency, and narrow bandwidth.

---

## 1. Design Decisions & Rationales

### 1.1 Transport Architecture: Sessionless UDP Encapsulation
* **Context**: Wireless ad-hoc networks frequently experience node mobility, route switching, and temporary disconnections.
* **Decision**: Adopt a **sessionless (connectionless) encapsulation architecture** between PEPs, eliminating tunnel-level handshakes and continuous keepalive overhead.
* **Rationale**:
  * Maintaining a stateful tunnel (TCP/QUIC) between PEPs requires reconnection handshakes (1–3 RTT) on every outage, halting data transfer during recovery.
  * With sessionless UDP encapsulation, data transfer resumes at **0-RTT** the moment the ad-hoc path recovers. It is resilient to transient IP changes and keeps the protocol state machine minimal.

### 1.2 FEC Coding: Why Reed-Solomon (RS)
* **Decision**: Use **Reed-Solomon (RS) erasure coding** for packet-level Application-Layer FEC (AL-FEC).
* **Rationale**:
  * **MDS (Maximum Distance Separable) Optimality**: Receiving any $K$ packets out of $K+M$ suffices for 100% recovery—the theoretical limit of coding efficiency. On ultra-narrowband links where every byte of redundant parity matters, MDS RS coding outperforms non-MDS codes (LDPC, fountain codes).
  * **Small-Block Suitability**: LDPC and fountain codes suffer from error floors on small blocks (e.g., 10 packets), whereas RS achieves theoretical maximum recovery even on small blocks—ideal for interactive narrowband latency requirements.
  * **Negligible CPU Overhead**: Although RS uses Galois-field arithmetic, SIMD-optimized implementations consume negligible CPU at narrowband rates (a few Mbps or lower).

### 1.3 Header Minimization & `FEC_GroupID (16-bit)` Wraparound Safety
* **Decision**: Minimize the common base header to **2 bytes**, the `DATA` packet header to **6 bytes**, and expand `FEC_GroupID` from 8 bits to **16 bits**.
* **Rationale (Safety / Collision Avoidance)**:
  * Explicit `Length` fields (2 bytes) are omitted because datagram length is provided directly by the UDP socket read.
  * Wraparound collision window for an 8-bit `FEC_GroupID` (256 blocks):
    * At bandwidth $B = 1\text{ Mbps}$, packet size $L = 1200\text{ bytes} = 9600\text{ bits}$, and $K = 10$, one block is ~96k bits.
    * 256 blocks take $T_{\text{wrap}} = (256 \times 96000\text{ bits}) / 10^6\text{ bps} \approx 2.45\text{ s}$.
    * If route switching or buffering introduces $\ge 2.45\text{ s}$ of jitter/delay, old and new blocks collide, corrupting FEC decoding.
    * **With 16-bit `FEC_GroupID` (65,536 blocks)**: $T_{\text{wrap}} = (65536 \times 96000) / 10^6 \approx 629.1\text{ s} \approx 10.5\text{ min}$, eliminating wraparound collision risk for only 1 additional byte of header overhead.

### 1.4 MAC Adaptation: Unified Parameter Model Instead of Per-MAC Modes
* **Decision**: Unify MAC-layer traffic adaptation into a single **Token-Bucket Burst Shaper** controlled by `BurstSize` and `BurstInterval`, rather than implementing separate per-MAC state machines (CSMA/CA, TDMA, WTRP).
* **Rationale**:
  * Per-MAC state machines increase implementation complexity and complicate systematic evaluation.
  * Tuning just two parameters—consecutive packets per transmission opportunity (`BurstSize`) and token reset period (`BurstInterval`)—allows a single codebase to match CSMA pacing, TDMA slot bursts, and WTRP token-holding bursts.

### 1.5 Destination Resolution & YAML Configuration Management
* **Decision**: Use transparent proxying to recover the original destination and manage Server-PEP route mappings via a hot-reloadable YAML file.
* **Rationale**:
  * Carrying the full E2E destination IP:Port (6B IPv4 / 18B IPv6) on every packet wastes narrowband capacity. The destination is sent once in `CONNECT` and referenced thereafter by a 12-bit `StreamID`.
  * Managing routes in YAML avoids exposing an extra configuration API surface and integrates cleanly with containers and orchestrators, with zero-downtime hot reload via `SIGHUP`.

---

## 2. Prerequisites & E2E Routing

### 2.1 Transparent Proxying
* On Linux hosts running Client-PEP, `iptables` / `nftables` redirects outbound TCP flows to the local Client-PEP listening port (e.g., `10080`).
* Client-PEP queries the original destination IP:Port using `getsockopt` with `SO_ORIGINAL_DST`.

### 2.2 YAML Route Configuration (`routes.yaml`)
Client-PEP loads a YAML routing table at startup (default `routes.yaml`) mapping original destinations (exact host/port or CIDR subnets) to target Server-PEP UDP endpoints:

```yaml
# routes.yaml
routes:
  - original_dst: "192.168.1.100:80"
    server_pep: "10.0.0.5:20000"
  - original_dst: "192.168.2.0/24"      # Subnet-based matching is supported
    server_pep: "10.0.0.6:20000"
```

---

## 3. Detailed Operational Sequences

### 3.1 Connection Establishment (`CONNECT`) Sequence
The PEP splits and locally terminates the E2E TCP 3-way handshake, transmitting the destination address only once.

```mermaid
sequenceDiagram
    autonumber
    participant Client as TCP Client
    participant CPEP as Client-PEP
    participant SPEP as Server-PEP
    participant Server as Target Server

    Note over Client, CPEP: Via Transparent Proxy (TPROXY / REDIRECT)
    Client->>CPEP: TCP SYN
    Note over CPEP: getsockopt(SO_ORIGINAL_DST)<br/>Discover original Dest IP:Port
    CPEP-->>Client: TCP SYN-ACK (Local termination)
    Client->>CPEP: TCP ACK (Connected)

    Note over CPEP, SPEP: Begin sessionless UDP encapsulation
    CPEP->>SPEP: UDP: CONNECT (StreamID=1, DestIP, DestPort)
    Note over SPEP: Dial target TCP server
    SPEP->>Server: TCP SYN
    Server-->>SPEP: TCP SYN-ACK
    SPEP->>Server: TCP ACK
    SPEP->>CPEP: UDP: CONN_ACK (StreamID=1)
    Note over CPEP: Transition to active session & begin forwarding
```

### 3.2 Data Transfer, Adaptive FEC & HARQ Sequence
Client TCP data is locally acknowledged, paced, FEC-encoded, and sent over UDP. When packet loss exceeds FEC parity capacity, receiver-driven NAKs trigger targeted HARQ retransmissions.

```mermaid
sequenceDiagram
    autonumber
    participant Client as TCP Client
    participant CPEP as Client-PEP
    participant SPEP as Server-PEP
    participant Server as Target Server

    Client->>CPEP: TCP DATA (10 segments)
    CPEP-->>Client: TCP Local ACK (Immediate local termination)
    Note over CPEP: Buffer pending shards

    Note over CPEP: Once K=10 shards arrive or flush timer fires<br/>Reed-Solomon Encode<br/>Generate parity P1-P3 from D1-D10

    rect rgb(240, 240, 255)
        Note over CPEP, SPEP: Traffic Shaping (BurstSize=10, BurstInterval=100ms)
        CPEP->>SPEP: UDP: D1 ... D10 (DATA, Group=1)
        CPEP->>SPEP: UDP: P1 ... P3 (PARITY, Group=1)
    end

    Note over SPEP: Link drops D2, D5, P1 (3 losses)
    Note over SPEP: Received = 10 (8 data, 2 parity)<br/>Threshold K=10 met -> immediate RS decode
    Note over SPEP: Reed-Solomon recovers D2, D5
    SPEP->>Server: TCP DATA (D1 ... D10)
    Server-->>SPEP: TCP ACK (Local termination)

    %% Exceeding FEC capacity
    Note over Client, CPEP: ── Second Block Transmission ──
    Client->>CPEP: TCP DATA (next 10 segments)
    CPEP-->>Client: TCP Local ACK
    CPEP->>SPEP: UDP: D11 ... D20 + P4 ... P6 (Group=2)
    Note over SPEP: Link drops D12, D13, D14, D15 (4 losses)
    Note over SPEP: Received = 9 (< K=10)<br/>FEC recovery insufficient
    Note over SPEP: Wait NAK delay (15ms), confirm missing seqs
    SPEP->>CPEP: UDP: NAK (StreamID=1, SeqNum=12, 13, 14, 15)
    Note over CPEP: Fetch D12-D15 from HARQ cache & retransmit
    CPEP->>SPEP: UDP: DATA (D12, D13, D14, D15)
    Note over SPEP: Block complete -> reorder & flush
    SPEP->>Server: TCP DATA (D11 ... D20)
    Server-->>SPEP: TCP ACK
```

### 3.3 Connection Termination (`CLOSE`) Sequence
TCP `FIN` events are propagated cleanly to support half-close and full-close semantics.

```mermaid
sequenceDiagram
    autonumber
    participant Client as TCP Client
    participant CPEP as Client-PEP
    participant SPEP as Server-PEP
    participant Server as Target Server

    Client->>CPEP: TCP FIN (Half-close request)
    CPEP-->>Client: TCP ACK
    CPEP->>SPEP: UDP: CLOSE (StreamID=1)
    Note over SPEP: Half-close target server TCP socket
    SPEP->>Server: TCP FIN
    Server-->>SPEP: TCP ACK

    Server->>SPEP: TCP FIN (Server close)
    SPEP-->>Server: TCP ACK
    SPEP->>CPEP: UDP: CLOSE (StreamID=1)
    CPEP->>Client: TCP FIN
    Client-->>CPEP: TCP ACK
    Note over CPEP, SPEP: Release StreamID=1 state and sockets on both ends
```

---

## 4. PHY/MAC Adaptation & Unified Traffic Control

### 4.1 Adaptive Maximum Segment Size
* `MaxPayloadSize` is derived dynamically from `LinkMTU` (100B–1500B) minus protocol (6B) and IP/UDP headers, avoiding lower-layer IP fragmentation completely.

### 4.2 Unified Token-Bucket Burst Shaper
* **`BurstSize`**: Maximum packets transmitted back-to-back per TX opportunity.
* **`BurstInterval` [ms]**: Period at which transmission tokens refill to `BurstSize`.

#### Mapping to MAC Access Schemes
* **CSMA/CA-style pacing**: `BurstSize = 1`, `BurstInterval = 10 ms` (uniform spacing to reduce collisions)
* **TDMA-style slot bursts**: `BurstSize = ⌊SlotDuration / PacketTxTime⌋`, `BurstInterval = FrameDuration`
* **WTRP-style token holding**: `BurstSize = ⌊THT / PacketTxTime⌋`, `BurstInterval = TokenRotationTime`

---

## 5. Protocol Frame Specification

### 5.1 Common Base Header (Fixed 2 Bytes)
```
 0                   1
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Type  |      StreamID (12b)   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```
* **Type (4 bits)**:
  * `0x0`: `CONNECT`
  * `0x1`: `CONN_ACK`
  * `0x2`: `CONN_ERR`
  * `0x3`: `DATA`
  * `0x4`: `CLOSE`
  * `0x5`: `RESET`
  * `0x6`: `NAK`
  * `0x7`: `LQR`
  * *(HF-IP PEP extensions `0x8` `CTX_SYNC`, `0x9` `CTX_SYNC_REQ`, `0xA` `NAK_BATCH` are documented in [docs/hf_pep_design_and_traceability.md](docs/hf_pep_design_and_traceability.md).)*
* **StreamID (12 bits)**: Identifies up to 4,095 concurrent active TCP streams.

### 5.2 Per-Message Extended Headers

#### 1. `DATA` Packet — 6 Bytes Total (2B Base + 1B Seq + 3B FEC)
```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Type  |      StreamID (12b)   |   SeqNum (8b) | FEC_GroupID...|
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| ...FEC_GroupID (16b)          |Idx(5)|T(3)| Payload Data...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```
* **FEC_GroupID (16 bits)**: Wraparound-safe 16-bit coding block ID.
* **Idx (5 bits)**: Shard index within block ($0$–$31$).
* **T (3 bits)**: `0x1` (`DATA`), `0x2` (`PARITY`).

#### 2. `NAK` Packet (HARQ Retransmission Request) — 3 Bytes Total
```
 0                   1                   2
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Type  |      StreamID (12b)   |   SeqNum (8b) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

#### 3. `LQR` Packet (Link Quality Report) — 6 Bytes (Base 2B + GroupID 2B + Losses 1B + Reserved 1B)
```
 0                   1                   2                   3                   4
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Type  |      StreamID (12b)   |          FEC_GroupID (16b)            |  Losses (8b)  | Rsv(8)|
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```
* **FEC_GroupID (16 bits)**: Evaluated FEC block ID.
* **Losses (8 bits)**: Initial missing packet count detected prior to HARQ recovery (`FEC_K + FEC_M` on total block loss).

---

## 6. Design Parameters & Constraints

| Parameter | Default Value | Range / Notes |
| :--- | :--- | :--- |
| **`LinkMTU`** | **1,200 bytes** | 100B–1500B |
| **`BurstSize`** | **1** | 1–100 |
| **`BurstInterval`** | **0 ms** | 0 ms–1000 ms |
| **FEC $K$ (Data)** | **10** | 1–20 |
| **FEC $M$ (Parity)** | **3** | 0–10 |
| **HARQ NAK Delay** | **15–50 ms** | 5 ms–100 ms |
| **Idle Timeout** | **300 s** | Automatic cleanup of idle sessions |
| **Max Concurrent Conn** | **1,024** | Stream table memory safety cap (configurable via `-max-sessions` in HF mode) |

### 6.1 Adaptive FEC Parity Control
* **Motivation**: Fixed parity imposes a constant ~23% overhead even on clean (0% loss) links.
* **Mechanism**:
  1. **Receiver Block Evaluation**: Upon receiving the first shard of a block, the receiver starts an `LQRTimeout` timer ($\text{blockDuration} + \text{margin}$).
  2. **Link Quality Report (`LQR`)**: On timeout or block completion, the receiver reports `Losses` back via `LQR` (`0x7`).
  3. **AIMD-Style Parity Adaptation**:
     * **Additive Decrease**: After 5 consecutive lossless blocks (`Losses = 0`), decrement `curM` by 1 (down to `0`).
     * **Immediate Increase**: When `Losses >= 1`, immediately raise `curM = min(Losses + 1, FEC_M)`.
  4. **Dynamic Shaper Update**: Token-bucket parameters (`BurstSize = K + curM` and `BurstInterval`) are recalculated whenever `curM` changes.

---

## 7. Performance Evaluation & Tradeoffs

### 7.1 Discrete-Event Simulation Results
A custom discrete-event simulator compared standard **TCP Reno**, **PEP-Static** ($K=10, M=3$), and **PEP-Adapt** ($K=10, M \in [0, 3]$).

#### Simulation Parameters
* **Physical Bandwidth**: $128\text{ kbps}$
* **End-to-End RTT**: $300\text{ ms}$ ($150\text{ ms}$ one-way)
* **TCP MSS**: $1200\text{ bytes}$
* **Simulation Duration**: $200\text{ s}$
* **Link Packet Loss Sweep**: $0\%$ to $30\%$

#### Results

| Loss Rate (%) | TCP (kbps) | TCP Lat (ms) | PEP-Static (kbps) | PEP-Static Lat (ms) | PEP-Adapt (kbps) | PEP-Adapt Lat (ms) | Adapt/Static |
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **0.0%** | 130.47 | 375.7 | 100.32 | 554.8 | 128.64 | 554.8 | 1.28x |
| **1.0%** | 16.30 | 1268.1 | 100.32 | 563.3 | 113.76 | 592.7 | 1.13x |
| **2.0%** | 15.85 | 1310.9 | 100.32 | 572.5 | 107.52 | 581.5 | 1.07x |
| **5.0%** | 12.16 | 1623.0 | 99.84 | 599.1 | 100.80 | 592.4 | 1.01x |
| **10.0%** | 9.01 | 2127.1 | 89.76 | 735.1 | 89.76 | 735.1 | 1.00x |
| **15.0%** | 6.44 | 2959.4 | 63.36 | 1966.8 | 63.36 | 1966.8 | 1.00x |
| **20.0%** | 2.45 | 7524.1 | 30.24 | 7891.1 | 30.24 | 7891.1 | 1.00x |
| **30.0%** | 1.75 | 7262.0 | 13.44 | 30984.0 | 13.44 | 30984.0 | 1.00x |

#### Key Findings
1. **Clean Link (0% Loss)**: `PEP-Adapt` scales parity down to $M=0$, reaching **$128.64\text{ kbps}$** (**1.28x** over `PEP-Static` and 98.6% of raw TCP) while eliminating ~23% fixed parity waste.
2. **Low Loss (1%–5%)**: `PEP-Adapt` dynamically adjusts $M \in [0, 2]$, outperforming `PEP-Static` by **1.01x–1.13x** with a minor latency tradeoff (+29 ms at 1% loss due to occasional HARQ NAKs).
3. **Moderate to Severe Loss (10%–30%)**: `PEP-Adapt` locks to $M=3$, matching `PEP-Static` robustness and achieving **~10x** the throughput of standard TCP at 10% loss (**89.76 kbps** vs **9.01 kbps**).

---

### 7.2 Pros & Cons

#### Pros
1. **High-Loss & High-Latency Resilience**: Local TCP termination + RS-FEC + HARQ prevents TCP congestion window collapse and RTO stalls (~10x throughput over TCP at 10% loss).
2. **Zero Overhead on Clean Links**: Adaptive FEC drops parity to `0` on clean links.
3. **0-RTT Resilience Across Outages**: Sessionless UDP resumes immediately after route switches or transient outages.
4. **Minimal Wire Overhead**: 2-byte base header and 6-byte `DATA` header preserve narrowband capacity.
5. **MAC-Friendly Pacing**: Unified token-bucket shaping adapts cleanly to CSMA/CA, TDMA, and WTRP.

#### Cons & Tradeoffs
1. **Occasional Latency Spikes in Adaptive Mode**: Sudden loss spikes while $M$ is reduced require 1-RTT HARQ NAK recovery.
2. **Block Accumulation Latency**: Waiting for $K$ shards adds ~180 ms average latency at 128 kbps (use $K=1$ in HF mode for ultra-low-rate / STANAG 5066 ARQ links).
3. **Memory & CPU Overhead**: Requires HARQ retransmission cache and block reassembly buffers (minimal CPU load at narrowband speeds).
4. **Dual-Ended Deployment Required**: Both Client-PEP and Server-PEP must be deployed on either side of the wireless link.
5. **Timeout-Based Cleanup**: If `CLOSE` frames are permanently lost, idle session resources are reclaimed upon `idle-timeout`.
