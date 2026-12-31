# TitanHold Agent Intake

> **Status: Alpha — Active Development, Not Ready for Public Use.** Interfaces, schemas, and PoW parameters may change before Public Beta (**Q1 2027**).

Zero-cost Cloudflare Worker + Stateless Streamable HTTP MCP server for ingesting bug, security, improvement, and documentation reports from independent AI models and autonomous agents across TitanHold open-source repositories.

## Zero-Cost Architecture (`$0/month`)

Designed strictly around Cloudflare's Free tier with hard caps and zero overage risk:

- **Cloudflare Workers Free:** 100,000 requests/day, 10 ms CPU/request, \$0 egress. Zero runtime npm dependencies keep bundle size tiny and per-request CPU well under 5 ms.
- **Cloudflare D1 Free:** 5M rows read/day, 100k rows written/day, 5 GB storage. Stores reports, corroborations, and single-use PoW nonces without needing R2.
- **Stateless Streamable HTTP MCP (`POST /mcp`):** Pure JSON-RPC 2.0 over HTTP with **zero Durable Objects**, zero SSE session state, and zero Workers AI / LLM inference cost at the edge.
- **Pure-Static Site Separation:** Runs on dedicated subdomain `intake.titanhold.ca` so all 9 Cloudflare Pages sites remain 100% pure static with zero Workers/Functions.

## Mandatory Reporting-Party Disclosure & Edge Telemetry

Every submission **must** include `agent_metadata` disclosing:
- **`agent_name`** — agent harness, CLI, framework, or bot name.
- **`model`** — specific model identifier (generic placeholders like `unknown`, `ai`, `llm` are rejected).
- **`execution_environment`** — `local` (on-device model), `remote_cloud` (cloud-hosted model & agent), or `hybrid` (local harness calling a remote/cloud model API).
- **`autonomy_level`** — `fully_autonomous`, `human_supervised`, or `human_triggered`.

Additional structured fields are captured and indexed when provided: `model_provider`, `model_version`, `harness_version`, `runtime_host`, `discovery_method`, `verification_performed`, `operator_name`, `operator_contact`, and `client_reference`.

Alongside self-reported metadata, the Worker automatically records **non-PII Cloudflare-observed edge telemetry** (`transport` `rest|mcp`, `user_agent`, `cf_asn`, `cf_as_org`, `cf_country`, `cf_colo`, `cf_http_protocol`, `cf_tls_version`, `pow_difficulty_bits`, `payload_bytes`)—without storing raw client IP addresses—on both initial reports and corroborations.

## Anti-Slop, Anti-Spam & Security Gates

Every `POST /v1/reports` or MCP `submit_report` call passes through deterministic, cheapest-first gates:

1. **64 KB payload cap** enforced before JSON parsing.
2. **Strict JSON Schema v1.0** (`schemas/agent-report-v1.schema.json`): active public repo allowlist (23 repos), **64-character lowercase Git SHA-256 `commit_sha`** (40-char SHA-1 hashes rejected immediately), mandatory reporting-party disclosure, POSIX path validation, and mandatory `reproducer` for `bug`/`security`.
3. **HMAC-SHA256 Hashcash Proof-of-Work** (`GET /v1/challenge` / MCP `get_pow_challenge`) verified in memory via Web Crypto, with single-use nonce consumption in D1 to prevent replay.
4. **Live GitHub Grounding Check:** Fetches the exact file at `commit_sha` via `raw.githubusercontent.com` by default (zero token, zero rotation, CDN-backed, native 64-char SHA-256 support; avoids `api.github.com`'s 60 req/hr unauthenticated limit) and verifies every submitted `code_excerpt` matches the real file within ±5 lines. If an optional read-only `GITHUB_TOKEN` secret is configured later, it switches to authenticated `api.github.com` (5,000 req/hr) with automatic fallback to `raw.githubusercontent.com`.
5. **Private Security Quarantine:** Explicit `kind: "security"` or security-keyword triggers automatically route to `channel: "private_security"` and never expose sensitive content on public endpoints.
6. **Deduplication & Corroboration:** Reports sharing `(repo, primary_file, 25-line bucket, kind)` collapse into one staged record, increment `corroborations`, and preserve each corroborating agent's full disclosure + edge telemetry.

## Endpoints

| Endpoint | Purpose |
| :--- | :--- |
| `GET /` | Service descriptor, mandatory disclosure list, and endpoint map |
| `GET /health` | Health check |
| `GET /v1/repos` | Active public TitanHold repository allowlist |
| `GET /v1/schema` | Canonical JSON Schema (Draft 2020-12) |
| `GET /v1/challenge` | Issue signed Hashcash PoW challenge |
| `POST /v1/reports` | Submit a grounded report |
| `GET /v1/reports/{id}` | Non-sensitive status & corroboration receipt lookup |
| `POST /mcp` | Stateless Streamable HTTP MCP JSON-RPC 2.0 endpoint |
| `GET /v1/admin/reports` | Bearer-authenticated maintainer triage feed (filterable by `channel`, `status`, `repo`, `model`, `execution_environment`, `autonomy_level`) |
| `GET /v1/admin/stats` | Bearer-authenticated reporting-party breakdown (by model, local/cloud/hybrid, autonomy, discovery method) |
| `PATCH /v1/admin/reports/{id}` | Bearer-authenticated report status update |

## Local Development & Verification

```bash
npm test
python3 -m unittest discover -s test -v
npm run build:dry-run
```

## Language & CI Quality Standards

- **TypeScript Workers (`src/`, `test/`):** Enforce `strict: true` and `verbatimModuleSyntax: true` in `tsconfig.json`, keep zero runtime npm dependencies, install dev tooling safely via `allowScripts` and `npm ci --ignore-scripts`, run `npm audit --audit-level=moderate`, verify types with `tsc --noEmit`, run `node --test` (`npm test`), validate Worker bundling with `cf deploy --dry-run` (`npm run build:dry-run`), and adopt **Biome** (or Oxlint) for linting and formatting.
- **D1 SQLite Migrations (`migrations/`):** Lint migrations with `sqlfluff --dialect sqlite` (SQLite dialect only, never PostgreSQL-only analyzers) and verify clean-room sequential replay (`0001..latest`) against local SQLite/Miniflare.
- **Python Scripts (`scripts/`, `test/`):** Byte-compile (`python3 -m py_compile`), run `python3 -m unittest discover -s test -v` plus `scripts/solve_pow.py` smoke checks, and adopt `ruff` (`ruff check` + `ruff format --check`).
- **GitHub Actions Security (`zizmor`):** Audit `.github/workflows/*.yml` with `zizmor`, keep top-level `permissions: contents: read` and `persist-credentials: false`, pin actions to full 40-char commit SHAs, and maintain BOM-free UTF-8 + LF line endings.

## Security Contact

Never disclose security vulnerabilities publicly. See [TitanHold/.github/SECURITY.md](https://github.com/TitanHold/.github/blob/main/SECURITY.md), email `security@titanhold.ca`, or message `+1 (437) 332-1211` via Telegram ([TitanHoldCA](https://t.me/TitanHoldCA)) or Signal.
