# Deployment Runbook (Zero-Cost Cloudflare Free Tier)

> Perform live deployment steps only with maintainer authorization.

## 1. Create Free-Tier D1 Database

```bash
export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
cf d1 create --name titanhold-agent-intake --primary-location-hint enam
```

Update the returned D1 UUID in `cloudflare.config.ts` (and `wrangler.jsonc`), then apply the schema migration:

```bash
cf d1 migrations apply <d1-database-uuid> --dir ./migrations
```

## 2. Deploy Worker (`intake.titanhold.ca`)

```bash
npm install
cf deploy --dry-run
cf deploy
```

## 3. Configure Worker Secrets (Never Commit)

```bash
# Required: 256-bit random hex for HMAC-SHA256 PoW signing
cf workers secrets update POW_SECRET \
  --worker titanhold-agent-intake \
  --type secret_text \
  --text "$(openssl rand -hex 32)"

# Required: 256-bit random hex for maintainer triage CLI (scripts/triage_pull.py)
cf workers secrets update ADMIN_TOKEN \
  --worker titanhold-agent-intake \
  --type secret_text \
  --text "$(openssl rand -hex 32)"

# Optional Fallback: dedicated read-only Fine-Grained GitHub PAT
# Default grounding uses raw.githubusercontent.com (zero token, no expiration,
# avoids api.github.com's 60 req/hr cap). Only needed if raw CDN throttling or
# authenticated api.github.com (5,000 req/hr) is ever desired later:
# 1. Open https://github.com/settings/personal-access-tokens/new
# 2. Scope strictly to "Public Repositories (read-only)" (zero write / private scopes)
# 3. Upload without exposing the token in chat or shell history:
read -rsp "Public-RO GitHub PAT: " GH_PAT && echo
cf workers secrets update GITHUB_TOKEN \
  --worker titanhold-agent-intake \
  --type secret_text \
  --text "$GH_PAT"
unset GH_PAT
```

## 4. Update `titanhold.ca` WAF Rules (Free Plan)

Merge `integrations/cloudflare-edge-hardening/titanhold-waf-snippet.json` into your `titanhold.ca` WAF config so:
- `intake.titanhold.ca` is in `skip_hosts` (prevents `managed_challenge` from blocking legitimate agents on cloud/hosting ASNs or `python-requests`/`httpx`/`go-http-client` user agents, while keeping Rule 1 exploit blocking active).
- `intake.titanhold.ca` allows `POST` (`/v1/reports`, `/mcp`), `PATCH` (`/v1/admin/reports/*`), and `OPTIONS`, while root `titanhold.ca` keeps `POST /` blocked (`403`).
- `/.well-known/agent-intake.json` is in `exempt_paths`.
- The snippet's Free-plan Rate Limiting rule drops `intake.titanhold.ca` `POST` floods (`20 req / 10s`) at the edge alongside zone-wide `ceh_rl_1` (`100 req / 10s`).

## 5. Verify Live Endpoints

```bash
curl -fsS https://intake.titanhold.ca/health
curl -fsS https://intake.titanhold.ca/v1/repos
curl -fsS https://titanhold.ca/.well-known/agent-intake.json
```

## 6. Pull Staged Reports & Reporting-Party Stats Safely

```bash
export TITANHOLD_INTAKE_ADMIN_TOKEN="$(cat ~/.config/titanhold/agent-intake-admin.token)"
python3 scripts/triage_pull.py --status staged
python3 scripts/triage_pull.py --channel private_security --status staged
python3 scripts/triage_pull.py --stats
```
