# HF-IP向け PEP 設計仕様・トレーサビリティ・評価報告書

> [English](hf_pep_design_and_traceability.md) | 日本語

本ドキュメントは、HF帯（3〜30 MHz）の超狭帯域・高遅延・高誤り率・半二重／ALE（3G/4G）チャネル切替環境を対象とした **HF-IP向け PEP（Performance Enhancing Proxy）** の設計仕様、実装構成、要件トレーサビリティマトリクス（Section 5）、およびエミュレーション評価結果をまとめたものです。

---

## 1. システムアーキテクチャとモジュール構成

既存の `tcp-pep-go`（透過TCP終端 + RS-FEC + HARQ + 内蔵HTTPS/Redis監視）を後方互換性を維持したまま拡張し、HF帯専用の最適化・リンク協調・QoS制御を担う **`hf/` パッケージ** およびプロトコル拡張を導入しました。

```mermaid
flowchart LR
    subgraph North["北側 (LAN/WAN / RED または BLACK)"]
        App[端末 / アプリ / VPN]
    end

    subgraph CPEP["Client-PEP (HF Mode)"]
        TCPTerm["TCPローカル終端\n(MaxSessions上限)"]
        Cache["ローカルキャッシュ/\n代理応答 (hf/cache.go)"]
        Coal["ペイロード集約\n(hf/coalescer.go)"]
        Pipe["HFパイプライン\n暗号化境界検知→差分→適応圧縮\n(hf/security, delta, compression, pipeline)"]
        Ctx["ヘッダ圧縮コンテキスト/\n再同期 (hf/context.go)"]
        Sched["優先度プリエンプション・\nTTL・溢れ破棄スケジューラ\n(hf/qos.go)"]
        LinkCtrl["リンク/ARQ/半二重/ALE制御\n(hf/link.go)"]
        Obs["メトリクス出力\nHTTPS /metrics/hf, /link, OTel & Redis\n(hf/metrics.go, obs/)"]
    end

    subgraph South["南側 (HFリンク / STANAG 5066 / 3G-4G ALE)"]
        HF["HFモデム / サブネット / エミュレータ"]
    end

    App <-->|TCP| TCPTerm
    TCPTerm <--> Cache
    Cache --> Coal --> Pipe --> Sched
    Ctx <--> Pipe
    LinkCtrl <--> Sched
    Sched <-->|6Bヘッダ+2B HFエンベロープ| HF
    Obs -.-> Sched
    Obs -.-> LinkCtrl
```

### 実装ファイル一覧
| モジュール | ファイル | 主な役割 |
| :--- | :--- | :--- |
| プロトコル拡張 | [protocol/header.go](../protocol/header.go) | `TypeCtxSync (0x8)`, `TypeCtxSyncReq (0x9)`, `TypeNakBatch (0xA)` および 6B コンパクトDATAヘッダ |
| ルートポリシー | [config/config.go](../config/config.go) | YAMLルート単位の優先度・TTL・暗号化境界・圧縮/差分/キャッシュ設定（`LookupRule`） |
| HF設定・型定義 | [hf/config.go](../hf/config.go) | 優先度クラス（P0〜P3）、暗号化境界（`red`/`black`）、リソース上限、デフォルト設定 |
| セキュリティ境界 | [hf/security.go](../hf/security.go) | BLACK境界バイパス、TLS/SSH/高エントロピー暗号文自動検知 |
| コンテキスト管理 | [hf/context.go](../hf/context.go) | `StreamID` + 4bit `Epoch` コンテキスト表、不整合検知・エポックローテーション再同期 |
| ペイロード集約 | [hf/coalescer.go](../hf/coalescer.go) | `MaxBytes` / `MaxHoldTime` による小パケット集約（Coalescing）と透過アンパック |
| 適応的圧縮 | [hf/compression.go](../hf/compression.go) | プール化 raw DEFLATE、最小サイズ・圧縮利得閾値・暗号文無圧縮バイパス |
| 差分転送 | [hf/delta.go](../hf/delta.go) | 4バイトアンカーCOPY/INSERT差分符号化、参照IDによる不整合検知（`ErrDeltaDesync`） |
| ローカルキャッシュ | [hf/cache.go](../hf/cache.go) | メモリ上限付きFIFO退避・TTL付き代理応答キャッシュ（BLACK境界自動バイパス） |
| 統合パイプライン | [hf/pipeline.go](../hf/pipeline.go) | 2B HFペイロードエンベロープ（`[Epoch(4b)|Flags(4b)][RefID(8b)]`）による符号化・復号 |
| リンク/ALE制御 | [hf/link.go](../hf/link.go) | 動的実効レート追従、ARQ再送連携、半二重TX Opp、3G/4G ALE切替保留・再開 |
| QoSスケジューラ | [hf/qos.go](../hf/qos.go) | 4クラス厳密優先度キュー、プリエンプション、TTL期限切れ破棄、鮮度/優先度溢れ破棄 |
| メトリクス・統合 | [hf/metrics.go](../hf/metrics.go), [hf/engine.go](../hf/engine.go) | 帯域削減率・集約率・破棄数・状態遷移カウンタ、同時セッション数制限 |
| プロキシ・CLI統合 | [proxy/session.go](../proxy/session.go), [proxy/client.go](../proxy/client.go), [proxy/server.go](../proxy/server.go), [proxy/http_server.go](../proxy/http_server.go), [proxy/redis_server.go](../proxy/redis_server.go), [cmd/main.go](../cmd/main.go) | HFエンジン統合、ACK/LQR抑制・NAKバッチ、`/metrics/hf`・`/link` API、Redisハッシュ、CLIフラグ |
| 評価・エミュレータ | [protocol/header_test.go](../protocol/header_test.go), [hf/hf_test.go](../hf/hf_test.go), [e2e/hf_emulator.go](../e2e/hf_emulator.go), [e2e/hf_eval_test.go](../e2e/hf_eval_test.go) | 全要件の単体テスト、HFリンクエミュレータ、E2E評価スイート |

---

## 2. プロトコル・フレーム仕様（HF拡張）

1. **コンパクトデータフレーム（REQ-TRN-03）**:
   - Base Header（2B）+ Data Header（4B）= **6B**（生 IPv4 20B + TCP 20B = 40B 比で **85% ヘッダ削減**）
   - HF Payload Envelope（2B）: `[Epoch (4b) | Flags (4b)] [RefID (8b)]`
     - `Flags`: `bit0=Compressed`, `bit1=Delta`, `bit2=Coalesced`, `bit3=EncryptedBypass`
2. **ACK抑制・集約制御フレーム（REQ-TRN-02）**:
   - 正常かつ `M=0` 時の単独 `LQR` / ACK を抑制（`AckSuppressedCount` 計上）
   - 欠損発生時は複数 `SeqNum` と任意 `LQR` を 1 フレームに集約した **`TypeNakBatch (0xA)`** を送出
3. **コンテキスト再同期制御フレーム（REQ-TRN-04）**:
   - 未知 `StreamID`、`Epoch` 不一致、デルタ参照不整合、復号失敗時に **`TypeCtxSyncReq (0x9)`** を送信
   - 対向は `RotateEpochPast` で厳密に新しい 4bit Epoch へ更新し、デルタ状態をリセットして **`TypeCtxSync (0x8)`** を最高優先度（`P0`）で返信

---

## 3. 要件トレーサビリティマトリクス & 検証結果（Section 5）

すべてのテストは `go test -v -race ./...`（データ競合検出有効）および `make lintcheck` / `make staticcheck` / `make vulncheck` / `make license-check` で検証済みです。

| 要件ID | 必須度 | 設計仕様項目 | 実装箇所 | 検証テストケース | 合否判定基準 | 実測結果・判定 |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| **REQ-TRN-01** | 必須 | Split-TCP 透過終端（HF区間へ生TCP非送出） | `proxy/client.go`, `proxy/server.go`, `proxy/session.go` | `TestHF_E2E_REQ_TRN_01_02_LocalTerminationAndAckSuppression` | 双方ローカルTCP終端、HF区間はPEPフレームのみ、データ整合性100% | **PASS**（整合性100%、生TCPパケット0） |
| **REQ-TRN-02** | 必須 | 単独ACK/LQR抑制・NAKバッチ集約（`TypeNakBatch`） | `protocol/header.go`, `proxy/session.go` | `TestHF_E2E_REQ_TRN_01_02_LocalTerminationAndAckSuppression` | 正常時単独LQR=0、欠損時個別NAK=0かつ `NAK_BATCH > 0` で復元 | **PASS**（単独LQR=0、抑制=5、欠損時 `NAK_BATCH=5`・個別NAK=0） |
| **REQ-TRN-03** | 必須 | 12bit `StreamID` + 4bit `Epoch` コンテキスト型ヘッダ圧縮 | `protocol/header.go`, `hf/context.go`, `hf/pipeline.go` | `TestHFPacketMarshalUnmarshal`, `TestREQ_TRN_03_04_ContextAndResync` | DATAヘッダ6B固定（IPv4/TCP 40B比 85%削減） | **PASS**（DATAヘッダ=6B、宛先初回のみ送信） |
| **REQ-TRN-04** | 必須 | `Epoch` 不一致・未知Stream・Delta不整合検知と自動再同期 | `hf/context.go`, `proxy/session.go`, `proxy/server.go` | `TestREQ_TRN_03_04_ContextAndResync`, `TestHF_E2E_REQ_TRN_03_04_ContextResync` | 強制エポック破壊後に `CTX_SYNC_REQ`→`CTX_SYNC` で自動復旧し通信継続 | **PASS**（`CTX_SYNC_REQ=1`, `CTX_SYNC=2`、60msで無欠損復旧） |
| **REQ-PLD-01** | 必須 | 同一ストリーム/優先度小パケットの `MaxBytes`/`MaxHoldTime` 集約 | `hf/coalescer.go`, `proxy/session.go` | `TestREQ_PLD_01_Coalescing`, `TestHF_E2E_REQ_PLD_01_02_03_BandwidthReduction` | 集約率 >= 2.0x、アンパック後データ整合性100% | **PASS**（単体集約率3.0x、E2Eテレメトリ集約率 **2.36x**） |
| **REQ-PLD-02** | 推奨 | raw DEFLATE 適応圧縮（サイズ・利得閾値・暗号文無圧縮パス） | `hf/compression.go`, `hf/pipeline.go` | `TestREQ_PLD_02_AdaptiveCompression`, `TestHF_E2E_REQ_PLD_01_02_03_BandwidthReduction` | 定型文50%超圧縮、小データ/乱数/暗号文は無圧縮バイパス | **PASS**（全4パス動作確認、E2E圧縮適用6回） |
| **REQ-PLD-03** | 推奨 | 4Bアンカー COPY/INSERT 差分転送＋参照ID同期 | `hf/delta.go`, `hf/pipeline.go` | `TestREQ_PLD_03_DeltaTransfer`, `TestHF_E2E_REQ_PLD_01_02_03_BandwidthReduction` | 定期更新でデルタ比率 <= 35%、総合削減率(対生TCP/IP) >= 70% | **PASS**（定期テレメトリ30件: 生TCP/IP 8,340B → HF **919B**、**89.0%削減**、アプリペイロード比 **84.5%削減**） |
| **REQ-PLD-04** | 任意 | Client-PEP ローカル代理応答キャッシュ（TTL・上限付き） | `hf/cache.go`, `proxy/session.go` | `TestREQ_PLD_04_LocalCache`, `TestHF_E2E_REQ_PLD_04_LocalProxyCache` | 同一ポーリング10回中、2〜10回目はHF送出フレーム0 | **PASS**（10回中9回キャッシュヒット、HF追加送出 **0フレーム**、900B削減） |
| **REQ-LNK-01** | 必須 | 下位リンク実効ビットレート（bps）・変調/SNR動的追従 | `hf/link.go`, `hf/qos.go`, `proxy/http_server.go` | `TestREQ_LNK_01_02_03_04_LinkARQHalfDuplexALE`, `TestHF_E2E_REQ_LNK_01_02_03_04_LinkAndALEControl` | 実行時レート変更（9600→1200→4800 bps）に即応しペーシング更新 | **PASS**（HTTP `POST /link` 動的変更・`RateUpdates=2` 確認） |
| **REQ-LNK-02** | 必須 | 下位ARQ再送/ACK待ち状態との連携・重複再送抑制 | `hf/link.go`, `hf/qos.go`, `proxy/session.go` | `TestREQ_LNK_01_02_03_04_LinkARQHalfDuplexALE` | `ARQRetransmitting`/`ARQAckPending` 中の上位再送投入を抑制 | **PASS**（`ARQRetransSuppressed >= 1`, `ARQStateTransitions >= 2`） |
| **REQ-LNK-03** | 必須 | 半二重 TX/RX 切替・TX Opp予算連動・RX中タイマ停止 | `hf/link.go`, `hf/qos.go`, `proxy/session.go` | `TestREQ_LNK_01_02_03_04_LinkARQHalfDuplexALE`, `TestHF_E2E_REQ_LNK_01_02_03_04_LinkAndALEControl` | `DuplexRX` 中は送出保留＆タイマ停止、TX Opp付与で予算内送出 | **PASS**（RX中キュー保留、TX Opp 512B付与で即時送出完了） |
| **REQ-LNK-04** | 推奨 | 3G/4G ALE 周波数/チャネル切替時の送出保留と優先キュー再開 | `hf/link.go`, `hf/qos.go` | `TestREQ_LNK_01_02_03_04_LinkARQHalfDuplexALE`, `TestHF_E2E_REQ_LNK_01_02_03_04_LinkAndALEControl` | `ALESwitching` 中は送出保留、`ALELinked` 復旧後に `P0`→`P3` 順で再開 | **PASS**（ブラックアウト中キュー保護、復旧後 `[CTRL BULK]` 優先順再開） |
| **REQ-QOS-01** | 必須 | 4優先度クラス（P0緊急〜P3バルク）厳密優先度＆プリエンプション | `hf/qos.go`, `config/config.go` | `TestREQ_QOS_01_02_03_PriorityPreemptionTTLOverflow`, `TestHF_E2E_REQ_QOS_01_02_03_PreemptionAndTTL` | バルク送出中の次フレーム境界でP0緊急フレームが割り込み送出 | **PASS**（送出順 `[BULK-0 EMERGENCY-0 BULK-1..5]`, `Preemptions=1`） |
| **REQ-QOS-02** | 必須 | データ種別別TTL管理と送信前陳腐化データ破棄 | `hf/qos.go` | `TestREQ_QOS_01_02_03_PriorityPreemptionTTLOverflow`, `TestHF_E2E_REQ_QOS_01_02_03_PreemptionAndTTL` | 期限切れP1位置データが送信されず破棄・メトリクス計上 | **PASS**（期限切れ `STALE-POS` 送出0回、`TTLDrops=1 (100B)`） |
| **REQ-QOS-03** | 必須 | 送信キュー溢れ時の優先度・鮮度ベースドロップポリシー | `hf/qos.go` | `TestREQ_QOS_01_02_03_PriorityPreemptionTTLOverflow` | 上限到達時に低優先度・最古データを破棄し高優先度/最新データを保護 | **PASS**（P0投入時に最古P3を退避、総バッファ常に上限以下） |
| **REQ-SEC-01** | 必須 | 暗号化境界適合（`black` 境界・TLS/SSH/高エントロピー自動バイパス） | `hf/security.go`, `hf/pipeline.go`, `hf/cache.go` | `TestREQ_SEC_01_SecurityBoundary`, `TestHF_E2E_REQ_SEC_01_BlackBoundary` | BLACK境界で圧縮=0・差分=0・キャッシュ=0、整合性100% | **PASS**（`EncryptionBypassCount=2 (606B)`, 圧縮/差分/キャッシュすべて0） |
| **REQ-RES-01** | 必須 | 同時セッション数上限・クラス別/全体バッファ上限・プール再利用 | `hf/engine.go`, `hf/qos.go`, `hf/cache.go`, `hf/compression.go` | `TestREQ_RES_01_SessionLimits`, `TestHF_E2E_REQ_RES_01_OBS_01_LimitsAndMetrics` | `MaxSessions` 超過接続を安全拒否、総バッファ <= `MaxTotalBufferBytes` | **PASS**（`MaxSessions=1` 時に2本目を拒否、`RejectedSessions=1`） |
| **REQ-OBS-01** | 必須 | 帯域削減・集約・破棄・ARQ/ALE遷移メトリクスのHTTP/Redis/OTel出力 | `hf/metrics.go`, `proxy/http_server.go`, `proxy/redis_server.go`, `obs/otel.go` | `TestHF_E2E_REQ_RES_01_OBS_01_LimitsAndMetrics`, `TestE2E_MonitorSecurity_HTTPSAndRedis` | HTTPS `GET /metrics/hf`・Redis `tcp-pep:hf_metrics`・OTel OTLP/HTTP で全項目取得可能 | **PASS**（HTTPS JSON・Redisハッシュ・OTLP Collector すべて検証済み） |

---

## 4. 起動・運用例（HFモード）

### CLI 起動例
```bash
# Server-PEP (HFモード、STANAG 5066等ARQ併用想定で FEC K=1, M=0)
./tcp-pep-daemon -mode server -listen :20000 -bandwidth 4800 -fec-k 1 -fec-m 0 \
  -hf-enable -hf-boundary red -http-addr 127.0.0.1:8081

# Client-PEP (HFモード、集約60ms、適応圧縮+差分有効、半二重有効、最大32セッション、HTTPS+APIキー監視)
./tcp-pep-daemon -mode client -listen :10080 -routes routes.yaml -bandwidth 4800 -fec-k 1 -fec-m 0 \
  -hf-enable -hf-boundary red -hf-coalesce-ms 60 -hf-compress -hf-delta -hf-half-duplex \
  -max-sessions 32 -max-buffer-bytes 2097152 \
  -http-addr 0.0.0.0:8443 -http-tls-dir /var/lib/tcp-pep/tls -api-key-file /var/lib/tcp-pep/api.keys
```

### ルート別ポリシー設定例（`routes.yaml`）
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

### ランタイム制御・監視 API（HTTPS + APIキー）
```bash
# HFメトリクス取得（read / admin キー）
curl --cacert /var/lib/tcp-pep/tls/monitor.crt \
  -H "Authorization: Bearer <API_KEY>" \
  https://127.0.0.1:8443/metrics/hf

# 3G/4G ALE切替開始通知（admin キー必須）
curl --cacert /var/lib/tcp-pep/tls/monitor.crt \
  -X POST -H "Authorization: Bearer <ADMIN_API_KEY>" \
  https://127.0.0.1:8443/link \
  -d '{"ale_state":"switching","ale_channel":"CH-07"}'

# ALEリンク確立 + 実効レート2400bps通知 + TX Opp付与
curl --cacert /var/lib/tcp-pep/tls/monitor.crt \
  -X POST -H "Authorization: Bearer <ADMIN_API_KEY>" \
  https://127.0.0.1:8443/link \
  -d '{"ale_state":"linked","ale_channel":"CH-07","effective_bps":2400,"duplex_state":"tx","tx_opp_bytes":1024,"tx_opp_ms":3000}'
```
