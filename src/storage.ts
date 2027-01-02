import type {
  D1Database,
  GroundingStatus,
  ObservedClientTelemetry,
  PublicStatusRecord,
  ReportChannel,
  ReportStatus,
  ReportSubmission,
  StoredReportRecord,
} from "./types.ts";

const encoder = new TextEncoder();

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(input));
  return toHex(new Uint8Array(digest));
}

export function generateReportId(): string {
  const bytes = new Uint8Array(9);
  crypto.getRandomValues(bytes);
  return `th_${toHex(bytes)}`;
}

/**
 * Deterministic dedup fingerprint grouped by (repo, primary_file, 25-line bucket, kind)
 * so independent models discovering the same bug corroborate one record instead of flooding triage.
 */
export async function computeFingerprint(report: ReportSubmission): Promise<string> {
  const primary = report.evidence[0];
  if (!primary) {
    throw new Error("Report submission missing primary evidence item.");
  }
  const lineBucket = Math.floor((primary.line_start - 1) / 25);
  const raw = `${report.repo}|${primary.file_path}|${lineBucket}|${report.kind}`;
  return sha256Hex(raw);
}

export const MAX_DAILY_SUBMISSIONS = 500;
export const MAX_DAILY_D1_WRITES = 5000;

export async function isNonceUsed(db: D1Database, challengeId: string): Promise<boolean> {
  const row = await db
    .prepare("SELECT 1 AS used FROM used_nonces WHERE challenge_id = ? LIMIT 1")
    .bind(challengeId)
    .first<{ used: number }>();
  return row !== null;
}

export async function reserveIntakeWriteQuota(
  db: D1Database,
  utcDay: string,
  estimatedWrites: number,
  nowIso: string,
): Promise<boolean> {
  const safeWrites = Math.max(1, Math.trunc(estimatedWrites));
  const res = await db
    .prepare(
      `INSERT INTO intake_quota_ledger (utc_day, submissions, d1_writes, updated_at)
       VALUES (?, 1, ?, ?)
       ON CONFLICT(utc_day) DO UPDATE SET
         submissions = intake_quota_ledger.submissions + 1,
         d1_writes = intake_quota_ledger.d1_writes + excluded.d1_writes,
         updated_at = excluded.updated_at
       WHERE intake_quota_ledger.submissions + 1 <= ?
         AND intake_quota_ledger.d1_writes + excluded.d1_writes <= ?`,
    )
    .bind(utcDay, safeWrites, nowIso, MAX_DAILY_SUBMISSIONS, MAX_DAILY_D1_WRITES)
    .run();
  return (res.meta?.changes ?? 0) === 1;
}

/**
 * Atomically records a solved PoW challenge ID as consumed to block replay attacks.
 * Inserts first so replays incur zero extra DELETE writes; cleans up expired nonces
 * opportunistically only after accepting a fresh nonce.
 */
export async function consumeNonce(
  db: D1Database,
  challengeId: string,
  expiresAt: number,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<boolean> {
  const inserted = await db
    .prepare("INSERT OR IGNORE INTO used_nonces (challenge_id, expires_at) VALUES (?, ?)")
    .bind(challengeId, expiresAt)
    .run();

  if ((inserted.meta?.changes ?? 0) !== 1) {
    return false;
  }

  await db.prepare("DELETE FROM used_nonces WHERE expires_at < ?").bind(nowSec).run();
  return true;
}

/**
 * Refunds a freshly consumed PoW challenge ID after a transient upstream grounding
 * outage (HTTP 503) so legitimate callers can retry without re-solving PoW.
 */
export async function refundNonce(db: D1Database, challengeId: string): Promise<void> {
  await db.prepare("DELETE FROM used_nonces WHERE challenge_id = ?").bind(challengeId).run();
}

export interface StoreReportInput {
  report: ReportSubmission;
  observedClient: ObservedClientTelemetry;
  channel: ReportChannel;
  securityReasons: string[];
  groundingStatus: GroundingStatus;
  groundingNotes: string;
}

export interface StoreReportOutcome {
  id: string;
  deduplicated: boolean;
  corroborations: number;
  channel: ReportChannel;
  status: ReportStatus;
  grounding_status: GroundingStatus;
}

interface ExistingReportRow {
  id: string;
  channel: ReportChannel;
  status: ReportStatus;
  grounding_status: GroundingStatus;
  corroborations: number;
  security_reasons_json: string;
}

function mergeSecurityReasons(existingJson: string | null | undefined, incoming: string[]): string[] {
  const merged = new Set<string>();
  if (existingJson) {
    try {
      const parsed = JSON.parse(existingJson);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (typeof item === "string" && item.length > 0) {
            merged.add(item);
          }
        }
      }
    } catch {
      // Ignore corrupted JSON in legacy rows; preserve incoming reasons.
    }
  }
  for (const reason of incoming) {
    if (reason.length > 0) {
      merged.add(reason);
    }
  }
  return Array.from(merged);
}

async function corroborateExistingReport(
  db: D1Database,
  existing: ExistingReportRow,
  input: StoreReportInput,
  nowIso: string,
): Promise<StoreReportOutcome> {
  const { report, observedClient, channel, securityReasons } = input;
  const meta = report.agent_metadata;
  const mergedReasons = mergeSecurityReasons(existing.security_reasons_json, securityReasons);

  const [updateRes] = await db.batch<{
    id: string;
    channel: ReportChannel;
    status: ReportStatus;
    grounding_status: GroundingStatus;
    corroborations: number;
  }>([
    db
      .prepare(
        `UPDATE reports
         SET corroborations = corroborations + 1,
             channel = CASE WHEN channel = 'private_security' OR ? = 'private_security' THEN 'private_security' ELSE 'triage_public' END,
             security_reasons_json = ?,
             updated_at = ?
         WHERE id = ?
         RETURNING id, channel, status, grounding_status, corroborations`,
      )
      .bind(channel, JSON.stringify(mergedReasons), nowIso, existing.id),
    db
      .prepare(
        `INSERT INTO corroborations (
          report_id, commit_sha, agent_name, agent_model, agent_model_provider,
          execution_environment, autonomy_level, discovery_method,
          agent_metadata_json, observed_client_json, summary_note, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        existing.id,
        report.commit_sha,
        meta.agent_name,
        meta.model,
        meta.model_provider ?? null,
        meta.execution_environment,
        meta.autonomy_level,
        meta.discovery_method ?? null,
        JSON.stringify(meta),
        JSON.stringify(observedClient),
        report.title.slice(0, 160),
        nowIso,
      ),
  ]);

  const updated = updateRes?.results?.[0];
  const nextChannel: ReportChannel =
    updated?.channel ??
    (existing.channel === "private_security" || channel === "private_security"
      ? "private_security"
      : "triage_public");
  const nextCorroborations = Number(updated?.corroborations ?? existing.corroborations + 1);

  return {
    id: existing.id,
    deduplicated: true,
    corroborations: nextCorroborations,
    channel: nextChannel,
    status: updated?.status ?? existing.status,
    grounding_status: updated?.grounding_status ?? existing.grounding_status,
  };
}

export async function storeOrCorroborateReport(
  db: D1Database,
  input: StoreReportInput,
  nowIso = new Date().toISOString(),
): Promise<StoreReportOutcome> {
  const { report, observedClient, channel, securityReasons, groundingStatus, groundingNotes } =
    input;
  const fingerprint = await computeFingerprint(report);
  const primary = report.evidence[0];
  if (!primary) {
    throw new Error("Report submission missing primary evidence item.");
  }
  const meta = report.agent_metadata;

  const existing = await db
    .prepare(
      "SELECT id, channel, status, grounding_status, corroborations, security_reasons_json FROM reports WHERE fingerprint = ?",
    )
    .bind(fingerprint)
    .first<ExistingReportRow>();

  if (existing) {
    return corroborateExistingReport(db, existing, input, nowIso);
  }

  const id = generateReportId();
  const insertResult = await db
    .prepare(
      `INSERT OR IGNORE INTO reports (
        id, fingerprint, repo, commit_sha, kind, channel, severity,
        title, summary, primary_file, primary_line_start, primary_line_end,
        evidence_json, reproducer, unified_diff,
        agent_name, agent_model, agent_model_provider,
        execution_environment, autonomy_level, discovery_method,
        agent_metadata_json, observed_client_json,
        grounding_status, grounding_notes, security_reasons_json,
        status, corroborations, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'staged', 1, ?, ?)`,
    )
    .bind(
      id,
      fingerprint,
      report.repo,
      report.commit_sha,
      report.kind,
      channel,
      report.severity,
      report.title,
      report.summary,
      primary.file_path,
      primary.line_start,
      primary.line_end,
      JSON.stringify(report.evidence),
      report.reproducer ?? null,
      report.unified_diff ?? null,
      meta.agent_name,
      meta.model,
      meta.model_provider ?? null,
      meta.execution_environment,
      meta.autonomy_level,
      meta.discovery_method ?? null,
      JSON.stringify(meta),
      JSON.stringify(observedClient),
      groundingStatus,
      groundingNotes,
      JSON.stringify(securityReasons),
      nowIso,
      nowIso,
    )
    .run();

  if ((insertResult.meta?.changes ?? 0) === 0) {
    const raced = await db
      .prepare(
        "SELECT id, channel, status, grounding_status, corroborations, security_reasons_json FROM reports WHERE fingerprint = ?",
      )
      .bind(fingerprint)
      .first<ExistingReportRow>();
    if (raced) {
      return corroborateExistingReport(db, raced, input, nowIso);
    }
  }

  return {
    id,
    deduplicated: false,
    corroborations: 1,
    channel,
    status: "staged",
    grounding_status: groundingStatus,
  };
}

export async function getPublicReportStatus(
  db: D1Database,
  id: string,
): Promise<PublicStatusRecord | null> {
  if (!/^th_[0-9a-f]{18}$/.test(id)) {
    return null;
  }
  return db
    .prepare(
      `SELECT id, repo, kind, channel, status, grounding_status, corroborations, created_at, updated_at
       FROM reports WHERE id = ?`,
    )
    .bind(id)
    .first<PublicStatusRecord>();
}

export async function listAdminReports(
  db: D1Database,
  options: {
    channel?: string;
    status?: string;
    repo?: string;
    model?: string;
    execution_environment?: string;
    autonomy_level?: string;
    limit?: number;
  },
): Promise<StoredReportRecord[]> {
  const clauses: string[] = [];
  const binds: unknown[] = [];

  if (options.channel) {
    clauses.push("channel = ?");
    binds.push(options.channel);
  }
  if (options.status) {
    clauses.push("status = ?");
    binds.push(options.status);
  }
  if (options.repo) {
    clauses.push("repo = ?");
    binds.push(options.repo);
  }
  if (options.model) {
    clauses.push("agent_model = ?");
    binds.push(options.model);
  }
  if (options.execution_environment) {
    clauses.push("execution_environment = ?");
    binds.push(options.execution_environment);
  }
  if (options.autonomy_level) {
    clauses.push("autonomy_level = ?");
    binds.push(options.autonomy_level);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const limit = Math.max(1, Math.min(100, options.limit ?? 25));
  binds.push(limit);

  const res = await db
    .prepare(`SELECT * FROM reports ${where} ORDER BY created_at DESC LIMIT ?`)
    .bind(...binds)
    .all<StoredReportRecord>();

  return res.results;
}

export interface ReportingPartyStats {
  total_reports: number;
  total_corroborations: number;
  by_execution_environment: Array<{ execution_environment: string; count: number }>;
  by_model: Array<{ agent_model: string; agent_model_provider: string | null; count: number }>;
  by_autonomy_level: Array<{ autonomy_level: string; count: number }>;
  by_discovery_method: Array<{ discovery_method: string; count: number }>;
}

export async function getAdminReportingStats(db: D1Database): Promise<ReportingPartyStats> {
  const totals = await db
    .prepare(
      "SELECT COUNT(*) AS total_reports, COALESCE(SUM(corroborations), 0) AS total_corroborations FROM reports",
    )
    .first<{ total_reports: number; total_corroborations: number }>();

  const byEnv = await db
    .prepare(
      "SELECT execution_environment, COUNT(*) AS count FROM reports GROUP BY execution_environment ORDER BY count DESC",
    )
    .all<{ execution_environment: string; count: number }>();

  const byModel = await db
    .prepare(
      "SELECT agent_model, agent_model_provider, COUNT(*) AS count FROM reports GROUP BY agent_model, agent_model_provider ORDER BY count DESC LIMIT 50",
    )
    .all<{ agent_model: string; agent_model_provider: string | null; count: number }>();

  const byAutonomy = await db
    .prepare(
      "SELECT autonomy_level, COUNT(*) AS count FROM reports GROUP BY autonomy_level ORDER BY count DESC",
    )
    .all<{ autonomy_level: string; count: number }>();

  const byDiscovery = await db
    .prepare(
      "SELECT COALESCE(discovery_method, 'unspecified') AS discovery_method, COUNT(*) AS count FROM reports GROUP BY discovery_method ORDER BY count DESC",
    )
    .all<{ discovery_method: string; count: number }>();

  return {
    total_reports: Number(totals?.total_reports ?? 0),
    total_corroborations: Number(totals?.total_corroborations ?? 0),
    by_execution_environment: byEnv.results,
    by_model: byModel.results,
    by_autonomy_level: byAutonomy.results,
    by_discovery_method: byDiscovery.results,
  };
}

const VALID_ADMIN_STATUSES = new Set<ReportStatus>([
  "staged",
  "triaged",
  "promoted",
  "duplicate",
  "rejected",
  "resolved",
]);

export async function updateAdminReportStatus(
  db: D1Database,
  id: string,
  status: string,
  nowIso = new Date().toISOString(),
): Promise<boolean> {
  if (!/^th_[0-9a-f]{18}$/.test(id) || !VALID_ADMIN_STATUSES.has(status as ReportStatus)) {
    return false;
  }
  const result = await db
    .prepare("UPDATE reports SET status = ?, updated_at = ? WHERE id = ?")
    .bind(status, nowIso, id)
    .run();
  return (result.meta?.changes ?? 0) > 0;
}
