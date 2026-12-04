# Passive Scan (PS) アーキテクチャ設計書

- ドキュメント版: 1.1.0
- 最終更新: 2026-11-27
- 対象: 事業ティア T0〜T3 / サポート S0〜S3 / AI 推論 A1〜A3
- 関連ファイル: `.clinerules` / `memory-bank/` / `shared/schemas/`
- 実装状況: Step 1 / 1-B（設計・データ契約のみ。アプリケーションコードは未実装）

## 1. 本書の目的

Passive Scan（PS）は、ドメイン名を入力するだけで、外部から観測できるセキュリティ設定を
診断するパッシブ（受動的）セキュリティ監査サービスである。本書は以下を定義する。

- T0〜T3 の事業・システム全体設計
- 3 つの直交軸（事業ティア T0〜T3 / サポート S0〜S3 / AI 推論 A1〜A3）の独立性
- 20 個のセキュリティチェックと配点（合計 100 点）
- A〜F のグレード判定と 3 つのスコアキャップ
- スキャン結果とルール辞書のデータ契約
- エッジ／オリジン分離、非同期ジョブ、T0 マスキングの設計

本書は実装仕様ではなく設計の正とし、実装は Step 2 以降で段階的に行う。

## 2. 設計原則

| # | 原則 | 内容 |
|---|---|---|
| 1 | パッシブ限定 | 利用するのは DNS、HTTPS/TLS ハンドシェイク、HTTP レスポンスヘッダ、CT ログ、RDAP のみ。ポートスキャン、ブルートフォース、脆弱性攻撃、ペイロード送信は禁止する。 |
| 2 | Zero-LLM Core（T0〜T2） | 20 チェックとスコアリングは 100% 決定論的な Python ロジックで実行する。LLM はスコアリング経路に一切関与しない。 |
| 3 | ゼロタッチ | 人手を介さず非同期ジョブで完結する。1 人会社（OPC）で運用できることを前提とする。 |
| 4 | 無料枠優先 | Cloudflare 無料枠と自宅の Proxmox VM で固定費を最小化する。 |
| 5 | PII 不保持 | スキャン対象はドメイン名のみ。顧客の個人情報を保存しない。 |
| 6 | フェイルソフト | 外部呼び出しは 5 秒でタイムアウトし、失敗は N/A として劣化させる。1 チェックの失敗でジョブ全体を失敗させない。 |

## 3. 事業設計（T0〜T3）

| ティア | 名称 | 対象 | 提供内容 | 課金 |
|---|---|---|---|---|
| T0 | 無料クイック診断 | 1 ドメイン | 全 20 チェックを内部実行し、マスク済みサマリ、グレード、重大な問題トップ 3 を表示。結果は 24 時間キャッシュ。 | 無料（リード獲得フック） |
| T1 | フルレポート | 1 ドメイン | エビデンス全文、ja / en / zh-HK の修復手順、PDF、7 日間の履歴。 | 未決（買い切りまたは年額） |
| T2 | 継続監視 | 複数ドメイン | 定期再スキャン、差分アラート、R2 へのレポート保管、長期履歴。 | 未決（月額） |
| T3 | パートナー共販 | テナント単位 | `tenant_id` によるホワイトラベル、パートナー API、テナント分離。AI サポートは T3 の機能ではなく直交軸（第 13・14 章）。 | 未決 |

T0 は「無料でここまで分かる」という獲得フックであり、T1 へのアップグレードは
データの再取得ではなく**提示権限の解放**だけで成立する（第 9 章）。

事業ティア（T0〜T3）、サポートチャネル（S0〜S3、第 13 章）、AI 推論（A1〜A3、第 14 章）は
互いに直交する。ティアの追加・変更がサポートや AI の経路を変えてはならず、その逆も同様である。
ティア間の依存禁止と feature flag は第 12 章で定義する。

## 4. 全体アーキテクチャ（エッジ／オリジン分離）

```
利用者
  │ HTTPS
  ▼
┌──────────────────── Cloudflare（無料枠） ────────────────────┐
│ Pages（Astro 静的サイト）                                     │
│   └─ Pages Functions / Workers                              │
│        ├─ Turnstile 検証（POST /api/scan）                   │
│        ├─ IP レート制限（KV カウンタ）                        │
│        ├─ 結果キャッシュ参照（KV、TTL 24 時間）               │
│        └─ 内部 API 呼び出し（INTERNAL_API_SECRET で認証）      │
└───────────────────────────┬─────────────────────────────────┘
                            │ Cloudflare Tunnel（cloudflared、アウトバウンドのみ）
┌───────────────────────────▼─────────────────────────────────┐
│ Proxmox VM（Docker Compose）                                 │
│   FastAPI（内部 API のみ）──enqueue──▶ Redis ──▶ ARQ Worker     │
│        ▲                                        │           │
│        └──────────── 結果・状態 ◀────────────────┘           │
│   20 チェック（プラグイン）→ スコアリング → ルール辞書レンダリング │
└───────────────────────────┬─────────────────────────────────┘
                            │ パッシブ参照のみ
                            ▼
              DNS / HTTPS / crt.sh / RDAP
```

### 4.1 エッジ層（Cloudflare Pages + Pages Functions / Workers）

- Astro の静的サイトを Cloudflare Pages で配信する。
- API は Pages Functions（Workers ランタイム）で処理し、無料枠 100,000 リクエスト/日を前提とする。
- **Turnstile**: `POST /api/scan` で必須。トークン検証に失敗した場合は 403 を返す。
- **IP レート制限**: KV のカウンタで実装する（例: 1 IP あたり 10 分に 3 リクエスト。閾値は未決）。
- **結果キャッシュ**: KV に TTL 24 時間で保存する。キーは `sha256(domain)` と `schema_version` の組。
- KV の無料枠は書き込み回数が少ないため、書き込みはジョブ完了時の 1 回のみとし、
  同一ドメインの同時リクエストは実行中ジョブに相乗りさせる（in-flight ロック）。
- オリジンはインターネットに公開しない。Functions からの Tunnel 経由でのみ到達できる。

### 4.2 Cloudflare Tunnel

`cloudflared` が Proxmox VM から Cloudflare へアウトバウンド接続する。
これにより、インバウンドポート開放、固定グローバル IP、証明書管理が不要になる。
オリジンの実 IP は外部に露出しない。

### 4.3 オリジン層（Proxmox VM）

- **FastAPI**: `/internal/*` のみを公開する内部 API。`INTERNAL_API_SECRET` で認証する。
- **Redis**: ARQ のジョブキュー、ジョブ状態、短期キャッシュを担当する。
- **ARQ**: 非同期ワーカー。`WORKER_CONCURRENCY` で並列度を制御する。
- **Docker Compose**: Proxmox VM 上へポータブルにデプロイする（マネージド DB や k8s は使わない）。
- 20 チェックはプラグインとして `backend/app/checks/<category>/` に配置する。

## 5. 非同期ジョブフロー

```
利用者       Pages Functions        FastAPI          Redis / ARQ       20 チェック
  │ POST /api/scan │                   │                  │                 │
  │───────────────▶│ Turnstile・制限    │                  │                 │
  │                │ キャッシュ照会      │                  │                 │
  │                │──POST /internal/scan（署名）──────────▶│                 │
  │                │                   │──enqueue────────▶│                 │
  │                │◀──202 {job_id}────│                  │                 │
  │ GET /api/scan/{job_id}             │                  │──ジョブ実行─────▶│
  │───────────────▶│──GET /internal/...─▶│                  │                 │
  │                │◀──状態・結果───────│                  │◀──20 件の結果────│
  │◀──マスク済み JSON│                   │                  │                 │
```

- 状態遷移: `queued → running → complete`、または `partial`（一部 N/A）、`failed`（インフラ障害のみ）。
- 1 チェックの失敗は `NA` となり、ジョブは継続する。
- 同一正規化ドメインに対して実行中ジョブが存在する場合は、それを再利用する（冪等性）。
- キャッシュヒット時は `cached: true` を返す。

## 6. 20 チェック一覧（合計 100 点）

カテゴリは `mail`（7 件・40 点）、`web`（8 件・35 点）、`domain`（5 件・25 点）の 3 つ。
`CT_*` は証明書透明性ログを使うため、カテゴリは `domain` に含める。
すべてのチェックはパッシブな公開プロトコルのみを使用する。

### 6.1 Mail（7 チェック / 40 点）

| ID | 配点 | 対象プロトコル | 判定概要 | 担当 |
|---|---|---|---|---|
| `MAIL_SPF_EXISTS` | 8 | DNS TXT | `v=spf1` レコードが存在すれば PASS。 | dns_admin |
| `MAIL_SPF_STRICT` | 6 | DNS TXT | `-all` で PASS、`~all` は WARN、`?all` / `+all` は FAIL。 | dns_admin |
| `MAIL_DMARC_EXISTS` | 10 | DNS TXT (`_dmarc`) | DMARC レコードが存在すれば PASS。 | dns_admin |
| `MAIL_DMARC_POLICY` | 6 | DNS TXT (`_dmarc`) | `p=quarantine` / `p=reject` で PASS、`p=none` は WARN。 | dns_admin |
| `MAIL_DKIM_SELECTOR` | 5 | DNS TXT | 既知セレクタの公開鍵が解決すれば PASS。未検出は WARN、解決不可は N/A。 | dns_admin |
| `MAIL_MX_HEALTH` | 3 | DNS MX / A | MX が存在し、ホスト名が解決すれば PASS（SMTP 接続は行わない）。 | dns_admin |
| `MAIL_MTA_STS` | 2 | DNS TXT + HTTPS | `_mta-sts` レコードと `mode: enforce` のポリシーで PASS、`testing` は WARN。 | dns_admin |

### 6.2 Web（8 チェック / 35 点）

| ID | 配点 | 対象プロトコル | 判定概要 | 担当 |
|---|---|---|---|---|
| `WEB_TLS_CERT_VALIDITY` | 10 | TLS | 証明書チェーン、有効期限、ホスト名一致を検証。FAIL はスコアキャップ対象。 | web_vendor |
| `WEB_TLS_PROTOCOL_VERSION` | 4 | TLS | TLS 1.2 以上のみで PASS。TLS 1.0/1.1 は WARN。 | web_vendor |
| `WEB_HSTS_ENABLED` | 6 | HTTP ヘッダ | `max-age` が 15,552,000 秒以上で PASS、短い場合は WARN。 | web_vendor |
| `WEB_CSP_PRESENT` | 5 | HTTP ヘッダ | CSP が存在すれば PASS。`unsafe-inline` のみ等は WARN。 | web_vendor |
| `WEB_SECURITY_HEADERS` | 4 | HTTP ヘッダ | `X-Content-Type-Options`、`X-Frame-Options` または `frame-ancestors`、`Referrer-Policy` を評価。 | web_vendor |
| `WEB_HTTPS_REDIRECT` | 3 | HTTP | `http://` から `https://` へ 301/308 でリダイレクトすれば PASS。 | web_vendor |
| `WEB_SERVER_HEADER_DISCLOSURE` | 2 | HTTP ヘッダ | `Server` ヘッダにバージョン情報がなければ PASS。 | web_vendor |
| `WEB_COOKIE_FLAGS` | 1 | HTTP ヘッダ | `Secure` / `HttpOnly` / `SameSite` の付与を評価。 | web_vendor |

### 6.3 CT & Domain（5 チェック / 25 点）

| ID | 配点 | 対象プロトコル | 判定概要 | 担当 |
|---|---|---|---|---|
| `DOM_RDAP_EXPIRY_LOCK` | 8 | RDAP | 有効期限が 30 日以上先で、かつレジストラロックが有効なら PASS。FAIL はスコアキャップ対象。 | internal_ops |
| `DOM_DNSSEC` | 5 | DNS | DS / DNSKEY が存在し検証可能なら PASS。 | dns_admin |
| `DOM_CAA_POLICY` | 4 | DNS | CAA が存在し、`issue` が制限されていれば PASS。 | dns_admin |
| `DOM_NS_REDUNDANCY` | 3 | DNS | 2 つ以上のネームサーバが 2 つ以上の異なる IP で解決できれば PASS。 | internal_ops |
| `CT_SHADOW_ISSUANCE` | 5 | CT ログ | 想定外の CA 発行や、現行証明書に一致しない有効な証明書がなければ PASS。 | internal_ops |

## 7. スコアリング

### 7.1 判定と加点

| ステータス | 意味 | 加点 |
|---|---|---|
| `PASS` | 推奨設定を満たす | `points_max` 満点 |
| `WARN` | 設定はあるが不十分 | `floor(points_max × 0.5)` |
| `FAIL` | 未設定または危険 | 0 |
| `NA` | 外部要因で判定不能（タイムアウト等） | 0（分母から除外） |

### 7.2 正規化スコア（raw_score）

```
gradable  = [c for c in checks if c.status != "NA"]
raw_score = 0 if not gradable else floor(100 × Σ c.points_earned / Σ c.points_max)
```

`NA` を分母から除外する理由は、crt.sh や RDAP の一時障害によって顧客の評価を
不当に下げないためである。全 20 件が `NA` の場合は採点不能とし、`raw_score = 0`、
ジョブ状態は `partial` として公開しない。

### 7.3 final_score とグレード

```
final_score = min(raw_score, 適用されるキャップ上限の最小値)
```

| グレード | スコア範囲 | 意味 |
|---|---|---|
| A | 90〜100 | 優良。現状維持を推奨。 |
| B | 80〜89 | 良好。軽微な改善余地あり。 |
| C | 60〜79 | 要改善。複数の推奨設定が未適用。 |
| D | 40〜59 | 危険。早急な対応が必要。 |
| F | 0〜39 | 重大。主要な防御が欠落。 |

グレード境界は 3 つのスコアキャップと整合させている（キャップ適用後の 59 は D、69 は C）。

### 7.4 スコアキャップ（3 種）

| キャップ ID | 発動条件 | 上限 | 到達可能な最高グレード |
|---|---|---|---|
| `CAP_WEB_TLS_CERT_VALIDITY_FAIL` | `WEB_TLS_CERT_VALIDITY == FAIL` | 59 | D |
| `CAP_DOM_RDAP_EXPIRY_LOCK_FAIL` | `DOM_RDAP_EXPIRY_LOCK == FAIL` | 59 | D |
| `CAP_MAIL_SPF_DMARC_BOTH_FAIL` | `MAIL_SPF_EXISTS == FAIL` かつ `MAIL_DMARC_EXISTS == FAIL` | 69 | C |

- キャップは独立に評価し、複数該当時は最も厳しい上限（最小値）を採用する。
- 発動したキャップ ID は `summary.applied_caps` に昇順で記録する。
- キャップは `raw_score` を書き換えず、`final_score` にのみ適用する。

### 7.5 決定論の担保

- 現在時刻、乱数、LLM をスコア計算に使用しない（`scanned_at` は記録のみ）。
- 並び順は `points_max` 降順、次に `id` 昇順で固定する。
- 同一入力・同一ルール辞書・同一 `schema_version` であれば、常に同一の結果を返す。
- 端数は `floor` で統一し、実装言語差による揺れを排除する。

## 8. データ契約

| ファイル | 用途 | 形式 |
|---|---|---|
| `shared/schemas/scan_result.schema.json` | 1 ジョブ分のスキャン結果（`CheckResult` を含む） | JSON Schema Draft 2020-12 |
| `shared/schemas/rule_entry.schema.yaml` | ルール辞書 1 エントリ（ja / en / zh-HK） | YAML 形式の JSON Schema |

### 8.1 scan_result の主要フィールド

| フィールド | 型 | 説明 |
|---|---|---|
| `schema_version` | string | 契約バージョン（例 `1.0.0`）。破壊的変更時に更新する。 |
| `job_id` | UUID | ジョブ識別子。 |
| `domain` | string | 正規化済みホスト名（小文字、スキーム・パスなし）。 |
| `tier` | enum | `T0` / `T1` / `T2` / `T3`。 |
| `tenant_id` | string | T3 の共販用。既定値は `default`。 |
| `scanned_at` | ISO 8601 UTC | スキャン完了時刻。 |
| `cached` | boolean | KV キャッシュからの応答かどうか。 |
| `summary` | object | `raw_score`、`final_score`、`grade`、`applied_caps`、`category_scores`、`top_critical_issues`（最大 3 件）。 |
| `checks` | array | 必ず 20 件。各要素は `id`、`category`、`status`、`points_earned`、`points_max`、`assignee_role`、`evidence`、`masked`、`duration_ms`、`error`。 |

不変条件（スキーマで表現できるものはスキーマ、残りはテストで検証する）:

- `checks` の `id` は 20 種の列挙であり、重複しない。
- `points_earned <= points_max`、`PASS` は満点、`FAIL` は 0 点。
- `final_score <= raw_score`、`applied_caps` は重複しない。
- `category_scores` の `max` は 40 / 35 / 25 で固定。

### 8.2 rule_entry の主要フィールド

| フィールド | 説明 |
|---|---|
| `rule_id` | 辞書キー（例 `MAIL-SPF_EXISTS`）。 |
| `check_id` | 対応するチェック ID。 |
| `version` | ルールのバージョン。 |
| `title` / `description` | ja / en / zh-HK の三言語必須。 |
| `business_impact` | `fail` または `warn`（どのステータスで発火するか）。 |
| `vendor_instruction` | 言語ごとに `subject_tag`、`action_summary`、`technical_spec`（Jinja2）、`verification_step`。 |
| `effort_minutes` | 修復工数の目安（1〜480 分）。 |
| `required_context_vars` | `technical_spec` が参照する変数。`evidence` に存在しない場合は `N/A` を描画する。 |

### 8.3 ドメイン固有エビデンスと環境スナップショット（scan_result 2.1.0）

- `app/checks/observations.py` が受動観測を行う（DNS: MX/NS/TXT/`_dmarc`/`_mta-sts`/CAA/DS-DNSKEY、HTTP: ルートの GET と well-known 3 パス、TLS: ハンドシェイクのみ）。DNS 4 秒 / HTTP 5 秒で打ち切り、各プローブは独立に `NA` へ縮退する。SSRF ガード（`validate_target`）を通らないターゲットには一切接続しない。検証 TXT のトークンは常に `<redacted>`。
- `app/checks/pipeline.py` が観測 → 20 チェック判定を決定的に組み立てる（LLM・乱数・時計なし）。`USE_MOCK_SCANNER=true` または `PASSIVE_LOOKUPS_ENABLED=false` では固定 fixture プロファイル（`source="fixture"`）を使い、テストはネットワークに触れない。
- `scan_result` 2.1.0 で `environment`（mail_provider / edge / tls）、`public_evidence`（T0 でも保持）、`summary.passed_highlights`（カテゴリ分散した PASS 3 件）を追加し、`top_critical_issues` もカテゴリのラウンドロビンで選ぶ。

## 9. T0 マスキングと T1 アップグレード

T0 でもオリジンは 20 チェックすべてを実行し、完全な結果（`masked: false`）を生成・保存する。
マスキングは提示層の純粋関数 `apply_tier_view(result, tier, entitlements)` でのみ行い、
保存データやスコアは変更しない。

| フィールド | T0（無料） | T1 以上 |
|---|---|---|
| `id` / `category` / `status` / `points_*` / `assignee_role` | 表示 | 表示 |
| `evidence` | `{"redacted": true}` に置換 | 全文 |
| `error` | 汎用コードのみ | 詳細 |
| `vendor_instruction.technical_spec` | 非表示 | 全文 |
| 修復手順 | 短い要約のみ | ja / en / zh-HK の全文 |
| `top_critical_issues` | 最大 3 件 | 全 FAIL / WARN |
| `masked` | `true` | `false` |

- キャッシュはティア非依存（キーに `tier` を含めない）。同じ結果を T0 と T1 で共有する。
- T1 へのアップグレードは権限（entitlement）の変更のみで、再スキャンは不要。
- `evidence` にはスコア計算に必要な最小限の事実のみを格納し、顧客の PII や内部ホスト名を含めない。

## 10. 非機能要件

| 項目 | 要件 |
|---|---|
| 外部呼び出しタイムアウト | 5 秒（DNS は `lifetime`、HTTP は `httpx.Timeout`）。 |
| ジョブ全体の予算 | `SCAN_TIMEOUT_SECONDS`（既定 60 秒）。超過時は未完了チェックを N/A とする。 |
| リトライ | 冪等な参照のみ最大 2 回。指数バックオフとジッタを付与する。 |
| キャッシュ | Cloudflare KV に 24 時間。キーは `sha256(domain)` と `schema_version` の組。 |
| レート制限 | Turnstile と IP 単位の KV カウンタ。 |
| 冪等性 | 同一ドメインの実行中ジョブを再利用する。 |
| 秘密情報 | ルートに `.env` を置かない。`backend/.env.example` と `frontend/.env.example` のみ。本番は `/etc/secrets/` から注入する。 |
| ログ | ドメイン名は記録可。IP・メールアドレス等の PII と秘密値は記録しない。 |
| 監視 | ジョブ失敗率、チェック別 N/A 率、レイテンシを計測する。 |

## 11. 将来拡張（T1〜T3）

- **T1 フルレポート**: エビデンス全文、三言語の修復手順、PDF、7 日間の履歴。
- **T2 継続監視**: ARQ の cron による定期スキャン、差分検知、メール通知、R2 への保管。
- **T3 パートナー共販**: `tenant_id` によるホワイトラベル、パートナー API、テナント分離。
- **サポート軸（S1〜S3）**: S1 メール AI、S2 Web チャット、S3 WebRTC 音声を、ティアとは独立にリリースする。
- **AI 推論軸（A2〜A3）**: hybrid ルーティング、次にローカル LLM へ移行する。
- チェックの追加・配点変更は `schema_version` のメジャー更新として扱う。

## 12. ティア独立性保証（T0〜T3）

### 12.1 基本原則

各ティアは**単独でリリース可能（independently shippable）**でなければならない。
T0 は T1 の決済基盤なしで完結し、T1 は T2 の監視基盤なしで提供でき、T2 は T3 のテナント基盤を必要としない。
依存方向は常に「上位 → 下位」の一方向とし、下位ティアが上位ティアの API・DB・環境変数を参照してはならない。

| ティア | 単独で提供する価値 | 依存してよいもの | 依存してはならないもの |
|---|---|---|---|
| T0 | 20 チェックのスコア、グレード、重大 3 件、S0 フォーム | スキャンエンジン、KV キャッシュ、S0 | Stripe、T1 請求、アカウント、T2 監視、T3 テナント |
| T1 | フルエビデンス、三言語の修復手順、PDF、7 日履歴 | T0 の結果契約、決済 | T2 監視、T3 テナント |
| T2 | 定期再スキャン、差分通知、R2 保管、長期履歴 | T0/T1 の結果契約 | T3 テナント |
| T3 | ホワイトラベル、パートナー API、テナント分離 | T0〜T2 の結果契約 | （なし） |

- 全ティアで共有してよいのは `scan_result` 契約、チェックレジストリ、スコアリング、ルール辞書のみ。
- 同一 Docker イメージを環境変数だけで T0 専用〜T3 まで起動できる。コード分岐ではなく feature flag で制御する。
- ティアごとに別データベースを持たず、`tenant_id` とフラグで論理分離する（T3 有効時のみテナントを発行）。

### 12.2 T0 の自立した出口（exit / CTA）

T0 は「無料で完結する」ことが仕様であり、以下の導線だけで閉じる。

1. **Free Score**: `final_score`、グレード、カテゴリ別スコア、重大な問題トップ 3 を表示する。
2. **S0 構造化フォーム**: 改善相談、通知希望、ウェイトリスト登録。送信前に FAQ を提示し、
   送信後は決定論的テンプレートで ACK メールを返す（AI なし、第 13 章）。
3. **ウェイトリスト**: T1/T2 の関心登録のみ。購入・請求・アカウント作成には進まない。

- T0 の画面と API は `ENABLE_T1_BILLING` を参照しない。Stripe のキーが未設定でも 200 を返す。
- CTA は「詳細レポートに興味がある」「監視を希望する」の登録に限定する。
- T0 のスキャン結果は T1 のキャッシュを共有するため、アップグレード時に再スキャンは不要（第 9 章）。

### 12.3 ランタイム feature flags

| 環境変数 | 既定 | 有効化する機能 | 無効時の挙動 |
|---|---|---|---|
| `ENABLE_T1_BILLING` | `false` | T1 請求、レポート解錠、PDF、7 日履歴 | T1 API は明示的に 404/503。T0 は影響なし |
| `ENABLE_T2_MONITORING` | `false` | 定期スキャン、差分通知、R2 保管 | cron を登録しない。T0/T1 は影響なし |
| `ENABLE_T3_PARTNER_TENANTS` | `false` | テナント共販、ホワイトラベル、パートナー API | `tenant_id` は `default` 固定。T0〜T2 は影響なし |

- フラグは `backend/.env.example` と `shared/schemas/support_and_ai_config.schema.json` の
  `feature_flags` に対応する（`t1_billing_enabled` など）。
- 既定はすべて `false`。T0 のみでデプロイした場合、T1〜T3 のコードパスは到達不能である。
- フラグは起動時とリクエスト時に評価し、DB マイグレーションを必要としない。

## 13. 直交サポート軸（S0〜S3）

サポートは事業ティアとは**直交**する。任意のティアと任意のサポートレベルを組み合わせられ、
既定は T0 × S0 である。サポートレベルの変更はスキャン結果・スコア・ルール辞書に影響しない。

### 13.1 共通基盤（Support Orchestrator）

- S1〜S3 は同一の **Support Orchestrator**（将来 `backend/app/support/`）を共有する。
- Orchestrator が使えるツールは決定論的な読み取り専用ツールに限定する。
  - スキャン結果の取得（`scan_result` の読み取り）
  - ルール辞書の検索（`shared/rules_dict/`）
  - FAQ の検索
- スコア、`scan_result`、ルール辞書を書き換えるツールは提供しない。
- 回答は YAML ルール + FAQ に厳密に接地（grounding）し、根拠のない断言を禁止する。
- `confidence_threshold`（既定 0.85）未満、または `blocked_intents` 該当時は人間にエスカレーションする。
- `blocked_intents` の既定値: `refund_promise`、`legal_guarantee`、`manual_server_fix`。

### 13.2 レベル定義

| レベル | 入口 | AI | 応答方式 | エスカレーション | 位置づけ |
|---|---|---|---|---|---|
| S0 | Web の構造化フォーム | なし | 決定論的テンプレートメール | メール転送 | 常時利用可能なフォールバック |
| S1 | メール（Cloudflare Email Workers） | あり | 非同期メール返信 | 低信頼・苦情・返金で人間へ | ローカル LLM 移行の第一対象 |
| S2 | 認証済み / スキャン後の Web チャット | あり | SSE ストリーミング | 同一 Orchestrator で人間へ | 同一の決定論ツールを再利用 |
| S3 | ブラウザ WebRTC 音声 | あり | STT → Orchestrator → TTS | 低信頼で人間へ | 電話キャリア不要 |

#### S0 — 構造化フォーム（AI なし）

- 送信前に FAQ を表示し、自己解決を促す（pre-submit deflection）。
- 送信後は決定論的テンプレートで ACK メールを返す。応答時間や返金は約束しない。
- AI 障害時、予算超過時、新規環境の既定レベル。S0 は常に有効で、他のレベルからフォールバックできる。

#### S1 — メール起点の AI サポート

- Cloudflare Email Workers がメールを受信し、署名付きの内部呼び出しで FastAPI に転送する。
- 返信は YAML ルール + FAQ にのみ基づき、根拠のない断言をしない。
- 苦情、返金要求、`confidence_threshold` 未満、`blocked_intents` 該当は自動で人間にエスカレーションする。
- 非同期のためレイテンシ要件は緩く、**ローカル LLM 移行の最初の対象**とする（第 14 章）。

#### S2 — Web テキストチャット

- 認証済み、またはスキャン完了後のセッションから利用する。
- SSE でトークンをストリーミングする。
- S1 と同一の Orchestrator、同一の決定論ツール、同一ルール辞書を使う。専用の推論経路や別プロンプトを増やさない。

#### S3 — ブラウザ WebRTC 音声

- ブラウザとオリジンの間で WebRTC を確立し、STT → Orchestrator → TTS をストリーミングする。
- 電話キャリア、SIP、電話番号の取得に依存しない。
- リアルタイム性のため、ローカル GPU が TTFA < 1.5 秒を満たすまでは cloud / hybrid を既定とする（第 14 章）。

### 13.3 設定

`shared/schemas/support_and_ai_config.schema.json` の `support_channels` で制御する。

| フィールド | 既定 | 説明 |
|---|---|---|
| `active_level` | `S0` | 有効にする最高レベル。S0 は常に利用可能。 |
| `confidence_threshold` | `0.85` | これを下回る回答は人間へエスカレーションする。 |
| `blocked_intents` | 3 種 | AI が約束・実行してはならない意図。 |

環境変数 `SUPPORT_LEVEL` は `active_level` に対応する。

## 14. クラウド→ローカル AI ゲートウェイ戦略（A1〜A3）

### 14.1 抽象化レイヤー

`backend/app/ai_gateway/` を**唯一の AI 出口**とする。アプリケーションコードは
ベンダー固有 SDK を直接 import してはならない。

| 用途 | 内部インターフェース | 備考 |
|---|---|---|
| チャット / 推論 | `POST /v1/chat/completions` | OpenAI 互換スキーマ |
| 音声 STT | `POST /v1/audio/transcriptions` | S3 用アダプタ |
| 音声 TTS | `POST /v1/audio/speech` | S3 用ストリーミングアダプタ |

- ベース URL、API キー、タイムアウトは `ai_gateway` の設定からのみ読む。
- 実装差（クラウド / Ollama / llama.cpp / exo）はアダプタで吸収し、呼び出し側のコードを変えない。
- AI は `scan_result`、スコア、ルール辞書を読み書きできない（第 13 章の読み取り専用ツールのみ）。

### 14.2 3 つのルーティングモード（設定のみで切替）

| モード | ルーティング | フォールバック | 想定用途 |
|---|---|---|---|
| `cloud` | すべてクラウド API | 不要 | 初期運用、S3 音声 |
| `hybrid` | `task_routes` に従いタスク単位で振り分け | ローカル失敗時はクラウド | S1/S2 をローカル、S3 をクラウド |
| `local` | すべてローカル LLM | 設定によりクラウド | 完全ローカル運用、S1 の移行先 |

- `task_routes` のキーは `email_triage`、`email_reply`、`text_chat`、`voice_chat`。
- 値は `local:<model>` または `cloud:<model>`（例: `local:qwen2.5-7b-instruct`）。
- モード切替は環境変数または設定 JSON の再読込のみで、コード変更・再デプロイを必要としない。

### 14.3 サーキットブレーカー

- ローカル呼び出しが `local_timeout_ms`（既定 3000ms）を超える、または接続不能の場合、
  `fallback_to_cloud=true` ならクラウド API へ自動フォールバックする。
- フォールバックはユーザーに透過とし、`ai_fallback` メトリクスとログに記録する。
- 連続失敗時はローカルを一定時間 open（回路開放）し、half-open で再試行する。
- クラウドも失敗した場合のみエラーを返し、S0（フォーム）へ誘導する。
- 20 チェックエンジンは AI ゲートウェイを呼ばないため、AI 障害がスキャンに影響することはない。

### 14.4 配置とセキュリティ

- ローカル推論は私設 LAN または Tailscale 上に配置し、インターネットへ公開しない。
- `LOCAL_AI_BASE_URL`、`CLOUD_AI_BASE_URL`、`CLOUD_AI_API_KEY` は環境変数または `/etc/secrets/` から注入する。
- プロンプトと応答に PII を含めない。ログには本文を残さず、メタデータのみ記録する。
- ベンダー SDK の追加は禁止。HTTP クライアント（httpx）のみを使う。

### 14.5 レイテンシ階層と移行順序

| タスク | 目標 | 既定ルーティング | ローカル移行 |
|---|---|---|---|
| `email_triage` / `email_reply`（S1） | 非同期（分単位） | cloud（移行後 local） | **第一対象**。最初に移行する。 |
| `text_chat`（S2） | 初回トークン < 2 秒 | cloud（移行後 hybrid） | 第 2 段階。 |
| `voice_chat`（S3） | TTFA < 1.5 秒 | cloud / hybrid | 専用 GPU が基準を満たすまで保留。 |

- TTFA（Time To First Audio）は、ブラウザが最初の音声を受信するまでの時間として計測する。
- ローカル GPU のベンチマークはモデル・量子化・同時接続数を固定して記録する。
- どのモードでも、20 チェックとスコアリングは LLM を呼ばない。

## 15. 未決事項（Open Questions）

| # | 項目 | 決定が必要な内容 |
|---|---|---|
| 1 | 料金体系 | T1（買い切り / 年額）と T2（月額）の価格。 |
| 2 | レート制限 | IP あたりの許容回数と再試行間隔。 |
| 3 | 対応ドメイン | IDN（punycode）と対応 TLD の範囲。 |
| 4 | CT ソース | crt.sh 障害時の代替ソース。 |
| 5 | PDF 生成 | T1 レポートの生成方法（サーバー側 / クライアント側）。 |
| 6 | ローカル AI 基盤 | 専用 GPU の調達時期と TTFA < 1.5 秒の達成見込み。 |
| 7 | S1 メール運用 | 受信用ドメイン、SPF/DKIM/DMARC、返信 SLA の定義。 |
