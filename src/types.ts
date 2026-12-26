export interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[]; success: boolean }>;
  run<T = Record<string, unknown>>(): Promise<{
    success: boolean;
    results?: T[];
    meta?: { changes?: number };
  }>;
}

export interface D1Database {
  prepare(query: string): D1PreparedStatement;
  batch<T = Record<string, unknown>>(
    statements: D1PreparedStatement[],
  ): Promise<Array<{ success: boolean; results?: T[]; meta?: { changes?: number } }>>;
  exec?(query: string): Promise<unknown>;
}

export interface Env {
  DB: D1Database;
  POW_SECRET: string;
  ADMIN_TOKEN?: string;
  GITHUB_TOKEN?: string;
  POW_DIFFICULTY_BITS?: string;
  POW_TTL_SECONDS?: string;
  MAX_BODY_BYTES?: string;
  GROUNDING_MODE?: "strict" | "best_effort" | "skip";
  GITHUB_ORG?: string;
}

export type ReportKind = "bug" | "security" | "improvement" | "docs";
export type ReportSeverity = "low" | "medium" | "high" | "critical";
export type ReportChannel = "triage_public" | "private_security";
export type ReportStatus = "staged" | "triaged" | "promoted" | "duplicate" | "rejected" | "resolved";
export type GroundingStatus = "verified" | "unverified_rate_limited" | "skipped";

export type ExecutionEnvironment = "local" | "remote_cloud" | "hybrid";
export type AutonomyLevel = "fully_autonomous" | "human_supervised" | "human_triggered";
export type DiscoveryMethod =
  | "static_analysis"
  | "code_review"
  | "fuzzing"
  | "runtime_usage"
  | "test_execution"
  | "doc_audit"
  | "other";

export interface EvidenceItem {
  file_path: string;
  line_start: number;
  line_end: number;
  code_excerpt: string;
}

export interface AgentMetadata {
  agent_name: string;
  model: string;
  execution_environment: ExecutionEnvironment;
  autonomy_level: AutonomyLevel;
  model_provider?: string;
  model_version?: string;
  harness_version?: string;
  runtime_host?: string;
  discovery_method?: DiscoveryMethod;
  verification_performed?: string;
  operator_name?: string;
  operator_contact?: string;
  client_reference?: string;
}

export interface ObservedClientTelemetry {
  transport: "rest" | "mcp";
  user_agent: string | null;
  accept: string | null;
  cf_asn: number | null;
  cf_as_org: string | null;
  cf_country: string | null;
  cf_colo: string | null;
  cf_http_protocol: string | null;
  cf_tls_version: string | null;
  pow_difficulty_bits: number;
  payload_bytes: number;
}

export interface PowProof {
  challenge_token: string;
  nonce: string;
}

export interface ReportSubmission {
  schema_version: "1.0";
  pow: PowProof;
  repo: string;
  commit_sha: string;
  kind: ReportKind;
  severity: ReportSeverity;
  title: string;
  summary: string;
  evidence: EvidenceItem[];
  reproducer?: string;
  unified_diff?: string;
  agent_metadata: AgentMetadata;
}

export interface GroundingResult {
  ok: boolean;
  status: GroundingStatus;
  errorCode?: string;
  errorMessage?: string;
  notes: string;
}

export interface PublicStatusRecord {
  id: string;
  repo: string;
  kind: ReportKind;
  channel: ReportChannel;
  status: ReportStatus;
  grounding_status: GroundingStatus;
  corroborations: number;
  created_at: string;
  updated_at: string;
}

export interface StoredReportRecord extends PublicStatusRecord {
  fingerprint: string;
  commit_sha: string;
  severity: ReportSeverity;
  title: string;
  summary: string;
  primary_file: string;
  primary_line_start: number;
  primary_line_end: number;
  evidence_json: string;
  reproducer: string | null;
  unified_diff: string | null;
  agent_name: string;
  agent_model: string;
  agent_model_provider: string | null;
  execution_environment: ExecutionEnvironment;
  autonomy_level: AutonomyLevel;
  discovery_method: DiscoveryMethod | null;
  agent_metadata_json: string;
  observed_client_json: string;
  grounding_notes: string | null;
  security_reasons_json: string;
}
