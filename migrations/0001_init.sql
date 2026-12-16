-- TitanHold Agent Intake D1 Schema (SQLite / Cloudflare D1 Free Tier)
-- Stores grounded bug/improvement/security reports plus mandatory reporting-party
-- disclosure and server-observed edge telemetry without needing R2 or Durable Objects.

CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL UNIQUE,
  repo TEXT NOT NULL,
  commit_sha TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('bug', 'security', 'improvement', 'docs')),
  channel TEXT NOT NULL CHECK (channel IN ('triage_public', 'private_security')),
  severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  primary_file TEXT NOT NULL,
  primary_line_start INTEGER NOT NULL,
  primary_line_end INTEGER NOT NULL,
  evidence_json TEXT NOT NULL,
  reproducer TEXT,
  unified_diff TEXT,
  -- First-class indexed reporting-party disclosure columns (self-reported)
  agent_name TEXT NOT NULL,
  agent_model TEXT NOT NULL,
  agent_model_provider TEXT,
  execution_environment TEXT NOT NULL CHECK (execution_environment IN ('local', 'remote_cloud', 'hybrid')),
  autonomy_level TEXT NOT NULL CHECK (autonomy_level IN ('fully_autonomous', 'human_supervised', 'human_triggered')),
  discovery_method TEXT,
  agent_metadata_json TEXT NOT NULL,
  -- Server-observed edge telemetry (transport, UA, Cloudflare ASN/AS org/country/colo, no raw IP)
  observed_client_json TEXT NOT NULL DEFAULT '{}',
  grounding_status TEXT NOT NULL CHECK (grounding_status IN ('verified', 'unverified_rate_limited', 'skipped')),
  grounding_notes TEXT,
  security_reasons_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'staged' CHECK (status IN ('staged', 'triaged', 'promoted', 'duplicate', 'rejected', 'resolved')),
  corroborations INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reports_channel_status ON reports (channel, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_reports_repo_kind ON reports (repo, kind, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_reports_model_env ON reports (agent_model, execution_environment, created_at DESC);

CREATE TABLE IF NOT EXISTS corroborations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_id TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  commit_sha TEXT NOT NULL,
  agent_name TEXT NOT NULL,
  agent_model TEXT NOT NULL,
  agent_model_provider TEXT,
  execution_environment TEXT NOT NULL CHECK (execution_environment IN ('local', 'remote_cloud', 'hybrid')),
  autonomy_level TEXT NOT NULL CHECK (autonomy_level IN ('fully_autonomous', 'human_supervised', 'human_triggered')),
  discovery_method TEXT,
  agent_metadata_json TEXT NOT NULL DEFAULT '{}',
  observed_client_json TEXT NOT NULL DEFAULT '{}',
  summary_note TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_corroborations_report_id ON corroborations (report_id, created_at DESC);

CREATE TABLE IF NOT EXISTS used_nonces (
  challenge_id TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_used_nonces_expires_at ON used_nonces (expires_at);
