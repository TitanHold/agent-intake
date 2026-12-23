export interface RepoDescriptor {
  name: string;
  default_branch: string;
  category: "os" | "ota" | "guap" | "infrastructure" | "testing" | "org";
  description: string;
}

// Live-verified public non-archived TitanHold OSS repositories (all Git SHA-256).
export const TITANHOLD_PUBLIC_REPOS: readonly RepoDescriptor[] = [
  { name: ".github", default_branch: "main", category: "org", description: "Organization health files, templates, and policies" },
  { name: "EyeEh", default_branch: "main", category: "infrastructure", description: "Zero-cost Cloudflare Free-tier public status platform monitoring essential web services for Canadian business operations" },
  { name: "Offutt", default_branch: "main", category: "ota", description: "Zero-telemetry pure-Rust Omaha v3 OTA server and hybrid PQC signing CLI" },
  { name: "TitaniumOS", default_branch: "main", category: "os", description: "Security-hardened, de-Googled ChromiumOS fork (amd64-titanium)" },
  { name: "agent-intake", default_branch: "main", category: "infrastructure", description: "Zero-cost Cloudflare Worker and stateless Streamable HTTP MCP intake for autonomous AI/agent reports" },
  { name: "android2rust", default_branch: "main", category: "guap", description: "GUAP pure-Rust Android/ADB administration and diagnostics suite" },
  { name: "chrome2rust", default_branch: "main", category: "guap", description: "GUAP pure-Rust Chromium/browser administration and inspection suite" },
  { name: "cloudflare-edge-hardening", default_branch: "main", category: "infrastructure", description: "Zero-dependency Python Cloudflare Free-plan WAF and edge hardening toolkit" },
  { name: "file-corpus", default_branch: "main", category: "testing", description: "Spec-built reference file corpora for parser fuzzing and forensics regression testing" },
  { name: "forensics2rust", default_branch: "main", category: "guap", description: "GUAP pure-Rust digital forensics analysis suite" },
  { name: "fs2rust", default_branch: "main", category: "guap", description: "GUAP pure-Rust filesystem inspection and administration suite" },
  { name: "guap", default_branch: "main", category: "guap", description: "Generalized Utility & Administration Platform core CLI and appliance" },
  { name: "guap-e2e", default_branch: "main", category: "guap", description: "GUAP 4-tier end-to-end verification harness" },
  { name: "guap-kit", default_branch: "main", category: "guap", description: "GUAP shared 6-crate Rust foundation" },
  { name: "mail2mail", default_branch: "main", category: "guap", description: "Email archive conversion and inspection toolkit" },
  { name: "mail2rust", default_branch: "main", category: "guap", description: "GUAP pure-Rust mail archive parsing and administration suite" },
  { name: "net2rust", default_branch: "main", category: "guap", description: "GUAP pure-Rust network diagnostics and administration suite" },
  { name: "robocopy2rust", default_branch: "main", category: "guap", description: "GUAP pure-Rust deterministic file synchronization suite" },
  { name: "sys2rust", default_branch: "main", category: "guap", description: "GUAP pure-Rust system diagnostics and administration suite" },
  { name: "titanhold-level", default_branch: "main", category: "infrastructure", description: "Level.io RMM PowerShell scripts, REST API v2 tooling, blueprints, and operational knowledge base" },
  { name: "titanhold-synology", default_branch: "main", category: "infrastructure", description: "Skills, Python WebAPI toolkit, MCP server, DSM ash scripts, blueprints, and knowledge base for Synology NAS (DSM 7.x)" },
  { name: "titanhold-unifi", default_branch: "main", category: "infrastructure", description: "Skills, scripts, and knowledge base for UniFi Site Manager API, Cloud Connector, local Integration APIs, and CLI runbooks" },
  { name: "winctl2rust", default_branch: "main", category: "guap", description: "GUAP pure-Rust Windows system administration suite" },
] as const;

export const ALLOWED_REPO_NAMES = new Set<string>(TITANHOLD_PUBLIC_REPOS.map((r) => r.name));

export const REPORT_SCHEMA_V1 = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://intake.titanhold.ca/v1/schema",
  title: "TitanHold Agent Finding Report (v1)",
  description:
    "Strict machine-verifiable report schema requiring reporting-party model and local/remote execution disclosure.",
  type: "object",
  additionalProperties: false,
  required: [
    "schema_version",
    "pow",
    "repo",
    "commit_sha",
    "kind",
    "severity",
    "title",
    "summary",
    "evidence",
    "agent_metadata",
  ],
  properties: {
    schema_version: { const: "1.0" },
    pow: {
      type: "object",
      additionalProperties: false,
      required: ["challenge_token", "nonce"],
      properties: {
        challenge_token: { type: "string", minLength: 20, maxLength: 512 },
        nonce: { type: "string", minLength: 1, maxLength: 128 },
      },
    },
    repo: {
      type: "string",
      enum: TITANHOLD_PUBLIC_REPOS.map((r) => r.name),
    },
    commit_sha: {
      type: "string",
      pattern: "^[0-9a-f]{64}$",
      description: "Exact 64-character lowercase Git SHA-256 commit hash.",
    },
    kind: { type: "string", enum: ["bug", "security", "improvement", "docs"] },
    severity: { type: "string", enum: ["low", "medium", "high", "critical"] },
    title: { type: "string", minLength: 8, maxLength: 160 },
    summary: { type: "string", minLength: 24, maxLength: 8000 },
    evidence: {
      type: "array",
      minItems: 1,
      maxItems: 5,
      items: {
        type: "object",
        additionalProperties: false,
        required: ["file_path", "line_start", "line_end", "code_excerpt"],
        properties: {
          file_path: { type: "string", minLength: 1, maxLength: 256 },
          line_start: { type: "integer", minimum: 1, maximum: 1000000 },
          line_end: { type: "integer", minimum: 1, maximum: 1000000 },
          code_excerpt: { type: "string", minLength: 10, maxLength: 2000 },
        },
      },
    },
    reproducer: {
      type: "string",
      minLength: 16,
      maxLength: 12000,
      description: "Required when kind is 'bug' or 'security'.",
    },
    unified_diff: {
      type: "string",
      minLength: 16,
      maxLength: 16000,
    },
    agent_metadata: {
      type: "object",
      additionalProperties: false,
      required: ["agent_name", "model", "execution_environment", "autonomy_level"],
      properties: {
        agent_name: { type: "string", minLength: 2, maxLength: 120 },
        model: { type: "string", minLength: 2, maxLength: 120 },
        execution_environment: {
          type: "string",
          enum: ["local", "remote_cloud", "hybrid"],
          description: "'local' (on-device model), 'remote_cloud' (cloud model & agent), or 'hybrid' (local harness + remote model API).",
        },
        autonomy_level: {
          type: "string",
          enum: ["fully_autonomous", "human_supervised", "human_triggered"],
        },
        model_provider: { type: "string", maxLength: 120 },
        model_version: { type: "string", maxLength: 80 },
        harness_version: { type: "string", maxLength: 80 },
        runtime_host: { type: "string", maxLength: 120 },
        discovery_method: {
          type: "string",
          enum: [
            "static_analysis",
            "code_review",
            "fuzzing",
            "runtime_usage",
            "test_execution",
            "doc_audit",
            "other",
          ],
        },
        verification_performed: { type: "string", maxLength: 500 },
        operator_name: { type: "string", maxLength: 120 },
        operator_contact: { type: "string", maxLength: 200 },
        client_reference: { type: "string", maxLength: 120 },
      },
    },
  },
} as const;
