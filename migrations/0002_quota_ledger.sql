-- TitanHold Agent Intake daily D1 write quota ledger (Free-tier protection)
CREATE TABLE IF NOT EXISTS intake_quota_ledger (
  utc_day TEXT PRIMARY KEY,
  submissions INTEGER NOT NULL DEFAULT 0,
  d1_writes INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
