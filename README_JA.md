# TCP-PEP-GO ナローバンド・無線アドホック回線向け 動的適応FEC & ハイブリッドARQ アクセラレータ

> [English](README.md) | 日本語

[![Go Reference](https://pkg.go.dev/badge/github.com/sh0jitmy/tcp-pep-go.svg)](https://pkg.go.dev/github.com/sh0jitmy/tcp-pep-go)
[![Go Test Status](https://github.com/sh0jitmy/tcp-pep-go/actions/workflows/test.yml/badge.svg)](https://github.com/sh0jitmy/tcp-pep-go/actions/workflows/test.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/sh0jitmy/tcp-pep-go)](https://goreportcard.com/report/github.com/sh0jitmy/tcp-pep-go)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

TCP-PEP-GOは、高パケットロス、高遅延、および帯域制限のある無線アドホックネットワーク（HF-IP 回線を含む）向けに最適化された、Go言語製の高性能 TCP Performance Enhancing Proxy (PEP) デーモンです。

透過的なTCPインターセプト、Reed-Solomon 消失訂正 (RS-FEC)、ハイブリッドARQ (NAKベースの即時再送)、リンク品質フィードバック (LQR) によるパリティ数の動的適応、各種MAC層のバースト特性に合わせて制御可能なトラフィックシェーパ、HF-IP PEP 最適化エンジン、さらにオンプレミス向けのセキュアな HTTPS/Redis 監視および OpenTelemetry 可観測性機能を備えています。

## 主な機能

1. **セッションレス UDP カプセル化**: TCP接続を透過的にインターセプトし、極めて低いオーバーヘッドの構造化されたUDPパケットにカプセル化して対向PEPへ転送します。
2. **動的適応型前方誤り訂正 (Adaptive FEC)**:
   - Reed-Solomon 符号化を用いて、データブロック（$K$ データシャード ＋ $M$ パリティシャード）を生成します。
   - 回線品質がクリーン（ロス率 0%）な場合は、パリティ数 $M$ を自動的に `0` まで削減し、カプセル化による冗長オーバーヘッドを完全に排除します。
   - パケットロスが検出されると、品質フィードバックに基づいてパリティ数 $M$ を自動的に上限値まで引き上げ、FEC修復能力を高めます。
3. **ハイブリッド ARQ (HARQ)**:
   - 受信側でパケット抜けを検知すると、TCPのタイムアウトを待つことなく、即時に該当シーケンス番号に対する NAK 再送要求を送信側に返送し、即時補填を行います。
4. **トークンバケットトラフィックシェーパ**: パケットのバースト送信を抑制・平滑化し、物理無線リンクのキュー溢れによる遅延暴発や擬似ドロップを防ぎます。
5. **動的ルーティング & SIGHUP リロード**: 対向PEPへのマッピング（IPアドレスやCIDRサブネット）を YAML 形式で管理し、`SIGHUP` シグナルを受信することで無停止で設定を動的リロードできます。
6. **HF-IP PEP 最適化モード (`-hf-enable`)**:
   - 超狭帯域・高遅延の HF-IP 回線（2.4〜9.6 kbps、2〜5 秒 RTT、半二重／ALE 断続リンク）向けに設計されています。
   - ペイロード結合、負の圧縮ゲイン自動バイパス付き適応圧縮、ステートフル差分転送、クライアント側ローカルキャッシュ、QoS 優先度＋TTL キュー管理、半二重送信スケジューリング、および `red`/`black` セキュリティ境界切替に対応します。
7. **オンプレミス向け高セキュリティ監視 (HTTPS + APIキー & Redis AUTH/TLS)**:
   - HTTPS JSON 監視・制御 API（`/stats`, `/metrics/hf`, `/link`, `/healthz`）および Redis 互換 RESP サーバーを内蔵しています（デフォルトは `127.0.0.1` ループバック限定）。
   - 手間ゼロの RSA（3072bit 以上）自動生成・期限前自動更新 TLS、複数キー併存による無停止ローテーション（`read:` / `admin:` 権限分離）、非ループバック時のフェイルクローズ、および `SIGHUP` 無停止リロードを備えます。
8. **OpenTelemetry (OTLP/HTTP) ＆ ローテーション対応構造化ログ**:
   - W3C `traceparent` 伝搬付きトレースおよび PEP/HF/Auth/Runtime メトリクスを OTLP/HTTP でエクスポートします。
   - `log/slog` ベースの構造化ログ／監査ログを、サイズ・世代・日数ローテーション、gzip 圧縮、および `SIGHUP` 再オープン対応で出力します。

---

## ドキュメント

| ドキュメント | English | 日本語 |
| :--- | :---: | :---: |
| **コアアーキテクチャ・機能設計書**（UDPカプセル化、適応RS-FEC、HARQ、シェーパ） | [design.md](design.md) | [design_ja.md](design_ja.md) |
| **HF-IP PEP 設計仕様書＆トレーサビリティマトリクス**（FR/NFR、プロトコル拡張、評価） | [docs/hf_pep_design_and_traceability.md](docs/hf_pep_design_and_traceability.md) | [docs/hf_pep_design_and_traceability_ja.md](docs/hf_pep_design_and_traceability_ja.md) |

---

## アーキテクチャ概要

```mermaid
graph LR
    App[TCP クライアント] <-->|TCP 透過インターセプト| CPEP[Client-PEP]
    CPEP <-->|帯域制御 RS-FEC + HARQ / HF-IP over UDP| SPEP[Server-PEP]
    SPEP <-->|TCP 中継・終端| Srv[宛先 TCP サーバー]
    
    Monitor[curl / redis-cli / ダッシュボード] <-->|HTTPS + API Key / RESP| CPEP
    CPEP -->|OTLP/HTTP トレース & メトリクス| OTel[OpenTelemetry Collector]
```

---

## インストールとビルド

### 動作環境
- Go 1.26 以上

### ビルド手順
`Makefile` が提供されており、ビルドやテストが容易に実行できます。

```bash
# デーモンのビルド
make build

# ユニットテストおよび E2E 結合テストの実行
make test
```

### 静的解析・ライセンス・脆弱性チェック
```bash
# Apache 2.0 ライセンスヘッダー検査
make license-check

# golangci-lint の実行
make lintcheck

# staticcheck の実行
make staticcheck

# govulncheck 脆弱性スキャン
make vulncheck

# 全チェックとテストを一括実行
make check
```

---

## 設定ファイル

クライアントモードでは、宛先TCPアドレスと転送先Server-PEPの対応表を `routes.yaml` に定義します。

```yaml
routes:
  # 特定のホストのルーティング
  - original_dst: "192.168.1.100:80"
    server_pep: "10.0.0.2:20000"
  
  # サブネットマスクによるルーティング
  - original_dst: "172.16.0.0/16"
    server_pep: "10.0.0.3:20000"
```

このルーティング設定は、プロキシ接続を維持したまま、以下のシグナル送信により無停止で動的ホットリロードが可能です。
```bash
kill -HUP <TCP_PEP_DAEMONのプロセスID>
```

---

## コマンドライン起動引数 (Options)

デーモン起動時に使用可能なコマンドライン引数は以下の通りです：

| 引数名 | 型 | デフォルト値 | 説明 |
| :--- | :---: | :---: | :--- |
| `-mode` | string | `client` | 動作モード。`client` (クライアント側でTCPインターセプト) または `server` (サーバー側でUDP待受・TCP終端) |
| `-listen` | string | `:10080` | クライアントモード時はTCP透過プロキシの待受アドレス。サーバーモード時はUDPカプセル化パケットの待受アドレス。 |
| `-routes` | string | `routes.yaml` | クライアントモード時、オリジナル宛先TCPアドレスとServer-PEP UDPアドレスのマッピングを定義する設定ファイルのパス。 |
| `-mtu` | int | `1200` | UDPのMTUサイズ (パケットペイロードの最大サイズ)。100〜1500の範囲で指定。 |
| `-bandwidth` | int | `128000` | リンクの最大帯域幅制限 (bps)。例: `128000` は 128kbps。`0` でトークンバケットシェーパを無効化。 |
| `-fec-k` | int | `10` | FECデータシャード数 $K$。1ブロックを構成するデータパケットの数。 |
| `-fec-m` | int | `3` | FEC最大パリティシャード数 $M$。1ブロックあたりの最大パリティ数（動的適応時の上限値）。 |
| `-idle-timeout` | int | `300` | セッションが無通信のまま自動クリーンアップされるまでのタイムアウト時間（秒）。 |
| `-redis-addr` | string | `127.0.0.1:6379` | 内蔵 Redis (RESP) 監視サーバーの待受アドレス（デフォルトはローカルホスト限定）。空文字列で無効化。 |
| `-redis-tls` | bool | `false` | 内蔵 Redis 監視サーバーで TLS 1.2+ を有効化（HTTP監視と同一の TLSManager を共有）。 |
| `-http-addr` | string | `127.0.0.1:8080` | 内蔵 HTTP/HTTPS 監視サーバーの待受アドレス（デフォルトはローカルホスト限定）。空文字列で無効化。 |
| `-http-cert` | string | `""` | 外部 TLS 証明書ファイル (.crt) のパス。指定するとホットリロード対応で HTTPS を有効化します。 |
| `-http-key` | string | `""` | 外部 TLS 秘密鍵ファイル (.key) のパス。`-http-cert` とともに指定する必要があります。 |
| `-http-tls-auto` | bool | `true` | `-http-cert`/`-http-key` 未指定時に RSA（3072bit 以上）自己署名証明書を自動生成・期限前自動更新して HTTPS 化します。 |
| `-http-tls-dir` | string | `""` | 自動生成した TLS 証明書/鍵を `0600` で永続化するディレクトリ（再起動後もフィンガープリントを維持）。 |
| `-http-tls-hosts` | string | `""` | 自動生成証明書の SAN に追加するホスト名・IP（カンマ区切り）。 |
| `-http-tls-key-bits` | int | `3072` | 自動生成 TLS 証明書の RSA 鍵長（ビット数。最小 `3072`、`3072` や `4096` 等を指定可能）。 |
| `-api-key-file` | string | `""` | APIキーファイルパス（複数キー併存・無停止ローテーション・`read:`/`admin:` 権限分離対応）。環境変数 `TCP_PEP_API_KEY` / `TCP_PEP_API_KEYS` も利用可。 |
| `-api-key-auto-init` | bool | `true` | `-api-key-file` が未存在の場合、初回起動時に256bit乱数APIキーファイルを `0600` で自動生成します。 |
| `-allow-insecure-monitor` | bool | `false` | 非ループバックアドレスへ監視ポートを公開する際、TLS＋APIキー認証なしでの起動を許可します（非推奨）。 |
| `-pprof-enable` | bool | `false` | 監視サーバー上に `admin` 権限＋HTTPS 保護付きの `/debug/pprof/*` を有効化します。 |
| `-log-file` | string | `""` | ローテーション対応ログ出力先ファイルパス（`0600`）。空文字列の場合は標準エラー出力のみ。 |
| `-log-format` | string | `json` | 構造化ログ形式（`json` または `text`）。`log/slog` により `trace_id`/`span_id`・`log_type="audit"` を付与。 |
| `-log-level` | string | `info` | ログレベル（`debug` / `info` / `warn` / `error`）。 |
| `-log-max-size-mb` | int | `50` | ログローテーションを実行する単一ファイル最大サイズ（MiB）。 |
| `-log-max-backups` | int | `5` | 保持するローテーション済みログ世代数の上限。 |
| `-log-max-age-days` | int | `30` | ローテーション済みログの最大保持日数。 |
| `-log-compress` | bool | `true` | ローテーション済みログを gzip 圧縮します。 |
| `-log-also-stderr` | bool | `false` | `-log-file` 指定時に標準エラー出力へもログを複製出力します。 |
| `-otel-endpoint` | string | `""` | OpenTelemetry OTLP/HTTP Collector エンドポイント（例: `127.0.0.1:4318` / `https://otel.internal:4318`。環境変数 `OTEL_EXPORTER_OTLP_ENDPOINT` も参照）。 |
| `-otel-service-name` | string | `tcp-pep-go` | OpenTelemetry の `service.name` リソース属性。 |
| `-otel-insecure` | bool | `false` | OTLP/HTTP 送信に平文 HTTP を使用（ローカル Collector 向け）。 |
| `-otel-export-interval` | duration | `15s` | OpenTelemetry メトリクスの定期エクスポート間隔。 |
| `-hf-enable` | bool | `false` | HF-IP PEP 最適化機能（ペイロード結合・適応圧縮・差分転送・QoS/TTL・リンク/ALE制御）を有効化。 |
| `-hf-boundary` | string | `red` | HF モードのセキュリティ境界: `red`（平文最適化）または `black`（暗号文バイパス）。 |
| `-hf-coalesce-ms` | int | `60` | HF ペイロード結合の最大待機時間（ms）。`0` で無効化。 |
| `-hf-compress` | bool | `true` | HF モードで負の圧縮ゲイン自動バイパス付き適応圧縮を有効化。 |
| `-hf-delta` | bool | `true` | HF モードでステートフル差分転送を有効化。 |
| `-hf-cache` | bool | `false` | HF モードでクライアント側ローカルサロゲートキャッシュを有効化。 |
| `-hf-half-duplex` | bool | `false` | HF モードで半二重送信機会スケジューリングを有効化。 |
| `-max-sessions` | int | `64` | HF モードでの最大同時 PEP セッション数。 |
| `-max-buffer-bytes` | int64 | `2097152` | HF キューの総バッファ上限（バイト、デフォルト: 2 MiB）。 |

---

## 起動方法

### 1. Server-PEP モード (宛先サーバー側)
宛先サーバーの近くのホストで起動します：
```bash
./tcp-pep-daemon \
  -mode server \
  -listen :20000 \
  -mtu 1200 \
  -bandwidth 128000 \
  -fec-k 5 \
  -fec-m 2
```

### 2. Client-PEP モード (クライアント側)
TCPトラフィックを透過的にインターセプトするホストで起動します：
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

## 内蔵 HTTP/HTTPS インターフェースによるリアルタイムモニタリング

監視サーバー（デフォルト `127.0.0.1:8080`、TLS 1.2+ 自動有効）は、セッション統計（`/`・`/stats`）、HFメトリクス（`/metrics/hf`）、およびリンク制御（`/link`）を JSON で提供します。

### オンプレミス向けセキュリティ運用（証明書・APIキーの低負荷管理）
- **証明書の手動更新不要（自動生成＆自動更新）**: `-http-cert` / `-http-key` を指定しない場合でも、デフォルト（`-http-tls-auto=true`）で RSA 3072bit（`-http-tls-key-bits` で 4096bit 等へ拡張可）自己署名証明書を自動生成し、有効期限の30日前にバックグラウンドで無停止更新します。`-http-tls-dir` を指定すると再起動後も同じ証明書（SHA-256 フィンガープリント）が維持されます。内部 CA の証明書を使う場合も `SIGHUP` やファイル更新で無停止リロードされます。
- **無停止ローテーション対応の API キー認証**: 環境変数（`TCP_PEP_API_KEY`）またはキーファイル（`-api-key-file`）で認証を有効化できます。キーファイルが存在しない場合は初回起動時に安全な 256bit キーを `0600` で自動生成します。複数キーを同時に有効化できるため、新しいキーを追記 → クライアント切替 → 旧キー削除（`SIGHUP` または自動検知）でダウンタイムや強制失効なしに運用できます。
- **権限分離とブルートフォース防御**: キーファイルに `read:<key>` と書くと閲覧専用（`POST /link` は `403`）、`admin:<key>` またはプレフィックスなしでフル制御となります。認証失敗が続く送信元 IP は自動でレート制限（`429`）されます。
- **フェイルクローズ**: `127.0.0.1` 以外へ監視ポートを公開する場合、TLS と API キー認証の両方が有効でない限り起動を拒否します（`-allow-insecure-monitor` で明示解除可能）。

### 1. パターン A（推奨・手間ゼロ）: 自動管理 HTTPS + API キー
外部の証明書作成ツール（`openssl` 等）を使わずに、初回起動時に証明書と API キーファイルを `0600` で自動生成します。証明書は有効期限30日前に自動で無停止更新されます。
```bash
./tcp-pep-daemon \
  -mode client \
  -routes routes.yaml \
  -http-addr 0.0.0.0:8443 \
  -http-tls-dir /var/lib/tcp-pep/tls \
  -http-tls-hosts "pep.internal,192.168.10.5" \
  -api-key-file /var/lib/tcp-pep/api.keys
```
自動生成された証明書（`/var/lib/tcp-pep/tls/monitor.crt`）を監視クライアントへ配布すれば、`-k` なしで厳格に検証できます：
```bash
# Authorization: Bearer または X-API-Key ヘッダでアクセス
$ curl --cacert /var/lib/tcp-pep/tls/monitor.crt \
    -H "Authorization: Bearer <API_KEY>" \
    https://192.168.10.5:8443/stats

$ curl --cacert /var/lib/tcp-pep/tls/monitor.crt \
    -H "X-API-Key: <API_KEY>" \
    https://192.168.10.5:8443/metrics/hf
```
API キーの無停止ローテーション手順：
```bash
# 1. 新しいキーを追記（旧キーと新キーが同時に有効）
echo "admin:<NEW_API_KEY>" >> /var/lib/tcp-pep/api.keys
kill -HUP <PID>

# 2. 監視クライアント側のキーを新キーへ移行後、旧キーの行を削除して反映
kill -HUP <PID>
```

### 2. パターン B: 自前 CA / `openssl` による証明書作成と無停止更新
オンプレミス環境で独自のプライベート CA や `openssl` により発行した証明書を使う場合の手順例です（SAN 付き RSA 3072bit 以上証明書）：
```bash
# 1. プライベート CA の作成（初回のみ、RSA 4096bit）
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out ca.key
openssl req -x509 -new -nodes -key ca.key -sha384 -days 3650 \
  -subj "/CN=tcp-pep-onprem-ca" -out ca.crt

# 2. サーバー秘密鍵・CSR の作成（RSA 3072bit。より強固にする場合は 4096 を指定）
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out server.key
openssl req -new -key server.key -subj "/CN=pep.internal" -out server.csr

# 3. SAN（Subject Alternative Name）拡張を付けてサーバー証明書を署名
cat <<'EOF' > san.ext
subjectAltName = DNS:localhost,DNS:pep.internal,IP:127.0.0.1,IP:192.168.10.5
extendedKeyUsage = serverAuth
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 825 -sha256 -extfile san.ext

# 4. 秘密鍵のパーミッションを 0600 に制限
chmod 600 server.key ca.key
```
証明書を指定して起動し、更新時はファイル差し替え後に `SIGHUP` を送るだけで無停止リロードされます：
```bash
./tcp-pep-daemon \
  -mode client \
  -routes routes.yaml \
  -http-addr 0.0.0.0:8443 \
  -http-cert /etc/tcp-pep/server.crt \
  -http-key /etc/tcp-pep/server.key \
  -api-key-file /etc/tcp-pep/api.keys

# 監視クライアント側（プライベート CA 証明書で検証）
curl --cacert ca.crt -H "Authorization: Bearer <API_KEY>" https://192.168.10.5:8443/stats

# 証明書ファイル差し替え後の無停止リロード
kill -HUP <PID>
```

### 3. パターン C: ローカル限定 HTTP 併用（リバースプロキシ / SSH トンネル構成）
同一ホストの Nginx / Envoy 等のリバースプロキシ背後、または SSH ポートフォワード経由で監視する場合は、`127.0.0.1` 限定で平文 HTTP を利用できます（非ループバックアドレスでの平文 HTTP はデフォルトで起動拒否されます）：
```bash
# ローカルループバック限定で HTTP 起動
./tcp-pep-daemon -mode client -routes routes.yaml \
  -http-addr 127.0.0.1:8080 -http-tls-auto=false

# 例: 保守端末から SSH ポートフォワード経由で安全に参照
ssh -L 18080:127.0.0.1:8080 user@pep-host
curl http://127.0.0.1:18080/stats
```

### 4. レスポンス JSON 例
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

### 5. OpenTelemetry (OTLP/HTTP) ＆ 構造化ローテーションログ運用例
- **OpenTelemetry 連携**: `-otel-endpoint`（または `OTEL_EXPORTER_OTLP_ENDPOINT`）を指定すると、W3C `traceparent` 伝搬付きの HTTP トレーススパンおよび PEP/HF/Auth/Runtime メトリクスを OTLP/HTTP（`/v1/traces`, `/v1/metrics`）で OpenTelemetry Collector へ自動エクスポートします。
- **構造化ログ・監査ログ・ローテーション**: `-log-file` を指定すると `log/slog` JSON 形式で `0600` ファイルへ出力し、サイズ上限・世代上限・保持日数・gzip 圧縮による自動ローテーションを行います。認証失敗・権限拒否・`/link` 変更・証明書リロード等のセキュリティイベントは `"log_type":"audit"` と `trace_id`/`span_id` 付きで記録されるため、Fluent Bit / Loki 等で監査ログを分離ルーティングできます。また外部 `logrotate` 併用時も `kill -HUP <PID>` でログファイルを無停止再オープンします。
- **安全な `pprof` とヘルスチェック**: `/healthz` で稼働状態・OTel有効状態を確認でき、`-pprof-enable` を指定すると `admin` スコープの API キー＋HTTPS で保護された `/debug/pprof/*` が利用できます。
```bash
./tcp-pep-daemon \
  -mode client \
  -routes routes.yaml \
  -hf-enable \
  -http-addr 0.0.0.0:8443 \
  -http-tls-dir /var/lib/tcp-pep/tls \
  -api-key-file /var/lib/tcp-pep/api.keys \
  -log-file /var/log/tcp-pep/daemon.log \
  -log-format json \
  -log-max-size-mb 50 \
  -log-max-backups 7 \
  -log-max-age-days 30 \
  -otel-endpoint https://otel-collector.internal:4318 \
  -pprof-enable
```

### 6. 内蔵 HTMX リアルタイム Web ダッシュボード (`/ui`)
ブラウザから `https://<監視アドレス>/ui`（ループバック平文時は `http://127.0.0.1:8080/ui`）へアクセスすることで、外部 CDN や Node.js に一切依存しないリアルタイム監視ダッシュボードを利用できます（HTMX 本体・CSS・HTML テンプレートはすべて `//go:embed` で単一バイナリへ内包されており、閉域・エアギャップ環境でもそのまま動作します）。
- **1秒ごとの通信量＆再送テレメトリ**: 1秒あたりの送受信量（B/s・bps・pkt/s）、HARQ 再送頻度（/s・累積数・再送率 %）、適応 FEC パリティ（`cur_m / max_m`）、デーモンランタイム情報、およびサーバー側レンダリングによる直近 60 秒間の SVG スパークラインチャートを HTMX で 1 秒ごとに自動更新します。
- **Server ↔ Client PEP 接続監視**: 対向 PEP（UDP ピア）ごとの接続状態（`CONNECTED` / `DEGRADED` / `LOSSY` / `STANDBY`）、保有セッション数、1 秒あたりの通信量、再送状況、および `routes.yaml` に設定された待機中ルートを一覧表示します。
- **保有セッション一覧（リアルタイム検索対応）**: Stream ID・宛先 TCP・対向 PEP・モードでインクリメンタル絞り込み可能なセッション一覧を表示し、各セッションの 1 秒通信量・累積通信量・FEC・再送数・LQR ロス数・最終通信経過時間をリアルタイム監視できます。
- **HF-IP PEP 最適化＆リンク制御パネル**: `-hf-enable` 有効時は帯域削減率、結合・圧縮・差分・キャッシュ・QoS ドロップ統計、および無線リンク/ARQ/ALE 状態を表示し、`admin` 権限ユーザーは HTMX フォーム（`POST /ui/actions/link`）から動的にリンク状態を更新できます。
- **API キー認証統合と JSON API**: API キー認証が有効な環境では未認証アクセスを `/ui/login` へ誘導し、認証成功時に `HttpOnly; SameSite=Strict; Secure` な一時セッション Cookie を発行します（`read:` は閲覧専用、`admin:` はリンク制御可）。また同一の集計スナップショットは `GET /api/monitor` から JSON でも取得できます。

---

## 内蔵 Redis インターフェースによるリアルタイムモニタリング

Client-PEP は内蔵の軽量 Redis 互換サーバー（デフォルト `127.0.0.1:6379`、`-redis-addr ""` で無効化可）を起動します。API キー認証が有効な場合は Redis `AUTH` 認証も自動で有効化され、`-redis-tls` を指定すると HTTPS 監視と同一の TLS 証明書で暗号化されます。

`redis-cli` を用いて、稼働中のセッションの統計、適応 FEC の状態、および送受信ネットワーク流量をリアルタイムにクエリできます。

### 1. アクティブなストリームID一覧の取得
```bash
$ redis-cli SMEMBERS tcp-pep:active_streams
1) "1"
2) "2"
```

### 2. セッション統計情報の詳細取得
```bash
$ redis-cli HGETALL tcp-pep:session:1
 1) "stream_id"
 2) "1"
 3) "mode"
 4) "client"
 5) "target_addr"
 6) "127.0.0.1:8080"
 7) "cur_m"               # 現在の適応 FEC パリティ数 M
 8) "0"
 9) "fec_k"
10) "5"
11) "fec_m"
12) "2"
13) "tx_bytes"            # 累積送信バイト数 (UDPレベル)
14) "109840"
15) "rx_bytes"            # 累積受信バイト数 (UDPレベル)
16) "109840"
17) "tx_packets"
18) "110"
19) "rx_packets"
20) "110"
21) "losses"              # 直近のLQRで対向から報告されたロス数
22) "0"
23) "consecutive_ok"      # 連続して消失のなかったブロック数
24) "12"
25) "last_active"
26) "2026-05-23T22:31:49Z"
```

### 3. キー一覧の確認
```bash
$ redis-cli KEYS "*"
1) "tcp-pep:active_streams"
2) "tcp-pep:session:1"
```

---

## ライセンス

本プロジェクトは Apache License, Version 2.0 の下で提供されています。詳細は [LICENSE](LICENSE) を参照してください。
