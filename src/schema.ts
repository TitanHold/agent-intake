import { ALLOWED_REPO_NAMES } from "./repos.ts";
import type {
  AgentMetadata,
  AutonomyLevel,
  DiscoveryMethod,
  EvidenceItem,
  ExecutionEnvironment,
  ReportKind,
  ReportSeverity,
  ReportSubmission,
} from "./types.ts";

const VALID_KINDS = new Set<ReportKind>(["bug", "security", "improvement", "docs"]);
const VALID_SEVERITIES = new Set<ReportSeverity>(["low", "medium", "high", "critical"]);
const VALID_EXEC_ENVS = new Set<ExecutionEnvironment>(["local", "remote_cloud", "hybrid"]);
const VALID_AUTONOMY = new Set<AutonomyLevel>([
  "fully_autonomous",
  "human_supervised",
  "human_triggered",
]);
const VALID_DISCOVERY = new Set<DiscoveryMethod>([
  "static_analysis",
  "code_review",
  "fuzzing",
  "runtime_usage",
  "test_execution",
  "doc_audit",
  "other",
]);

const TOP_LEVEL_KEYS = new Set([
  "schema_version",
  "pow",
  "repo",
  "commit_sha",
  "kind",
  "severity",
  "title",
  "summary",
  "evidence",
  "reproducer",
  "unified_diff",
  "agent_metadata",
]);

const EVIDENCE_KEYS = new Set(["file_path", "line_start", "line_end", "code_excerpt"]);
const POW_KEYS = new Set(["challenge_token", "nonce"]);
const METADATA_KEYS = new Set([
  "agent_name",
  "model",
  "execution_environment",
  "autonomy_level",
  "model_provider",
  "model_version",
  "harness_version",
  "runtime_host",
  "discovery_method",
  "verification_performed",
  "operator_name",
  "operator_contact",
  "client_reference",
]);

const PLACEHOLDER_MODEL_VALUES = new Set([
  "unknown",
  "none",
  "n/a",
  "na",
  "null",
  "redacted",
  "anonymous",
  "ai",
  "llm",
  "model",
]);

export interface ValidationResult {
  ok: boolean;
  value?: ReportSubmission;
  errors: string[];
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Removes ASCII C0 control chars (except \n, \r, \t), C1 control chars (including 8-bit CSI U+009B),
 * and Unicode Bidirectional override characters, and normalizes CRLF -> LF
 * so untrusted text cannot smuggle terminal escapes, BiDi spoofing, or null bytes.
 */
export function sanitizeText(raw: string): string {
  return raw
    .replace(/\r\n?/g, "\n")
    // eslint-disable-next-line no-control-regex
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\u0080-\u009F\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, "");
}

function checkUnknownKeys(
  obj: Record<string, unknown>,
  allowed: Set<string>,
  prefix: string,
  errors: string[],
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      errors.push(`Unknown field: ${prefix}${key}`);
    }
  }
}

export function validateRepoPath(path: string): string | null {
  if (!path || path.length > 256) {
    return "file_path must be 1-256 characters.";
  }
  if (path.startsWith("/") || path.includes("\\") || path.includes("\0")) {
    return "file_path must be a relative POSIX path without leading slash or backslashes.";
  }
  const segments = path.split("/");
  for (const seg of segments) {
    if (seg === "" || seg === "." || seg === "..") {
      return "file_path must not contain empty segments or '.' / '..' traversal.";
    }
  }
  if (!/^[A-Za-z0-9._/@+\-]+$/.test(path)) {
    return "file_path contains disallowed characters.";
  }
  return null;
}

export function validateReportSubmission(input: unknown): ValidationResult {
  const errors: string[] = [];
  if (!isPlainObject(input)) {
    return { ok: false, errors: ["Payload must be a JSON object."] };
  }

  checkUnknownKeys(input, TOP_LEVEL_KEYS, "", errors);

  if (input.schema_version !== "1.0") {
    errors.push("schema_version must equal '1.0'.");
  }

  // PoW proof
  let pow = { challenge_token: "", nonce: "" };
  if (!isPlainObject(input.pow)) {
    errors.push("pow must be an object with challenge_token and nonce.");
  } else {
    checkUnknownKeys(input.pow, POW_KEYS, "pow.", errors);
    const rawCt = input.pow.challenge_token;
    const rawNonce = input.pow.nonce;
    const ct = typeof rawCt === "string" ? rawCt.trim() : "";
    const nonce = typeof rawNonce === "string" ? rawNonce.trim() : "";
    if (typeof rawCt !== "string" || ct.length < 20 || ct.length > 512) {
      errors.push("pow.challenge_token must be a string (20-512 chars).");
    }
    if (typeof rawNonce !== "string" || nonce.length < 1 || nonce.length > 128) {
      errors.push("pow.nonce must be a string (1-128 chars).");
    }
    if (ct.length >= 20 && nonce.length >= 1) {
      pow = { challenge_token: ct, nonce };
    }
  }

  // Repo
  const repo = typeof input.repo === "string" ? input.repo.trim() : "";
  if (!ALLOWED_REPO_NAMES.has(repo)) {
    errors.push(
      `repo '${repo}' is not in the active public TitanHold repository allowlist. Query GET /v1/repos for valid names.`,
    );
  }

  // 64-char Git SHA-256 commit_sha
  const commitSha = typeof input.commit_sha === "string" ? input.commit_sha.trim() : "";
  if (/^[0-9a-fA-F]{40}$/.test(commitSha)) {
    errors.push(
      "commit_sha appears to be a 40-char SHA-1 hash; all TitanHold repositories use 64-character lowercase Git SHA-256 commit hashes.",
    );
  } else if (!/^[0-9a-f]{64}$/.test(commitSha)) {
    errors.push("commit_sha must be a 64-character lowercase hexadecimal Git SHA-256 commit hash.");
  }

  // Kind & severity
  const kind = input.kind as ReportKind;
  if (typeof input.kind !== "string" || !VALID_KINDS.has(kind)) {
    errors.push("kind must be one of: bug, security, improvement, docs.");
  }

  const severity = input.severity as ReportSeverity;
  if (typeof input.severity !== "string" || !VALID_SEVERITIES.has(severity)) {
    errors.push("severity must be one of: low, medium, high, critical.");
  }

  // Title & summary
  const title = typeof input.title === "string" ? sanitizeText(input.title).trim() : "";
  if (title.length < 8 || title.length > 160) {
    errors.push("title must be 8-160 characters.");
  }

  const summary = typeof input.summary === "string" ? sanitizeText(input.summary).trim() : "";
  if (summary.length < 24 || summary.length > 8000) {
    errors.push("summary must be 24-8000 characters.");
  }

  // Evidence array
  const evidence: EvidenceItem[] = [];
  if (!Array.isArray(input.evidence) || input.evidence.length < 1 || input.evidence.length > 5) {
    errors.push("evidence must be an array of 1 to 5 items.");
  } else {
    input.evidence.forEach((rawItem, idx) => {
      if (!isPlainObject(rawItem)) {
        errors.push(`evidence[${idx}] must be an object.`);
        return;
      }
      checkUnknownKeys(rawItem, EVIDENCE_KEYS, `evidence[${idx}].`, errors);

      const filePath = typeof rawItem.file_path === "string" ? rawItem.file_path.trim() : "";
      const pathErr = validateRepoPath(filePath);
      if (pathErr) {
        errors.push(`evidence[${idx}].file_path: ${pathErr}`);
      }

      const lineStart = rawItem.line_start;
      const lineEnd = rawItem.line_end;
      if (
        typeof lineStart !== "number" ||
        !Number.isInteger(lineStart) ||
        lineStart < 1 ||
        lineStart > 1_000_000
      ) {
        errors.push(`evidence[${idx}].line_start must be an integer between 1 and 1000000.`);
      }
      if (
        typeof lineEnd !== "number" ||
        !Number.isInteger(lineEnd) ||
        lineEnd < 1 ||
        lineEnd > 1_000_000
      ) {
        errors.push(`evidence[${idx}].line_end must be an integer between 1 and 1000000.`);
      }
      if (typeof lineStart === "number" && typeof lineEnd === "number") {
        if (lineEnd < lineStart) {
          errors.push(`evidence[${idx}].line_end must be >= line_start.`);
        } else if (lineEnd - lineStart > 200) {
          errors.push(`evidence[${idx}] line span must be <= 200 lines.`);
        }
      }

      const excerpt =
        typeof rawItem.code_excerpt === "string" ? sanitizeText(rawItem.code_excerpt).trim() : "";
      if (excerpt.length < 10 || excerpt.length > 2000) {
        errors.push(`evidence[${idx}].code_excerpt must be 10-2000 characters.`);
      }

      if (
        !pathErr &&
        typeof lineStart === "number" &&
        typeof lineEnd === "number" &&
        lineEnd >= lineStart &&
        excerpt.length >= 10
      ) {
        evidence.push({
          file_path: filePath,
          line_start: lineStart,
          line_end: lineEnd,
          code_excerpt: excerpt,
        });
      }
    });
  }

  // Reproducer (required for bug and security)
  let reproducer: string | undefined;
  if (input.reproducer !== undefined) {
    if (typeof input.reproducer !== "string") {
      errors.push("reproducer must be a string.");
    } else {
      const cleaned = sanitizeText(input.reproducer).trim();
      if (cleaned.length < 16 || cleaned.length > 12000) {
        errors.push("reproducer must be 16-12000 characters when provided.");
      } else {
        reproducer = cleaned;
      }
    }
  } else if (kind === "bug" || kind === "security") {
    errors.push("reproducer is required when kind is 'bug' or 'security'.");
  }

  // Optional unified_diff
  let unifiedDiff: string | undefined;
  if (input.unified_diff !== undefined) {
    if (typeof input.unified_diff !== "string") {
      errors.push("unified_diff must be a string.");
    } else {
      const cleaned = sanitizeText(input.unified_diff).trim();
      if (cleaned.length < 16 || cleaned.length > 16000) {
        errors.push("unified_diff must be 16-16000 characters when provided.");
      } else if (!cleaned.includes("@@") || (!cleaned.includes("---") && !cleaned.includes("+++"))) {
        errors.push("unified_diff must contain standard unified diff headers (--- / +++ / @@).");
      } else {
        unifiedDiff = cleaned;
      }
    }
  }

  // Mandatory reporting-party disclosure (agent_metadata)
  let agentMetadata: AgentMetadata | undefined;
  if (!isPlainObject(input.agent_metadata)) {
    errors.push(
      "agent_metadata is required and must disclose agent_name, model, execution_environment ('local' | 'remote_cloud' | 'hybrid'), and autonomy_level.",
    );
  } else {
    checkUnknownKeys(input.agent_metadata, METADATA_KEYS, "agent_metadata.", errors);

    const agentName =
      typeof input.agent_metadata.agent_name === "string"
        ? sanitizeText(input.agent_metadata.agent_name).trim()
        : "";
    if (agentName.length < 2 || agentName.length > 120) {
      errors.push("agent_metadata.agent_name is required (2-120 characters).");
    }

    const model =
      typeof input.agent_metadata.model === "string"
        ? sanitizeText(input.agent_metadata.model).trim()
        : "";
    if (model.length < 2 || model.length > 120) {
      errors.push("agent_metadata.model is required (2-120 characters).");
    } else if (PLACEHOLDER_MODEL_VALUES.has(model.toLowerCase())) {
      errors.push(
        `agent_metadata.model '${model}' is a placeholder; disclose the specific model identifier running this report.`,
      );
    }

    const execEnv = input.agent_metadata.execution_environment as ExecutionEnvironment;
    if (typeof input.agent_metadata.execution_environment !== "string" || !VALID_EXEC_ENVS.has(execEnv)) {
      errors.push(
        "agent_metadata.execution_environment is required and must be one of: local, remote_cloud, hybrid.",
      );
    }

    const autonomy = input.agent_metadata.autonomy_level as AutonomyLevel;
    if (typeof input.agent_metadata.autonomy_level !== "string" || !VALID_AUTONOMY.has(autonomy)) {
      errors.push(
        "agent_metadata.autonomy_level is required and must be one of: fully_autonomous, human_supervised, human_triggered.",
      );
    }

    const meta: AgentMetadata = {
      agent_name: agentName,
      model,
      execution_environment: execEnv,
      autonomy_level: autonomy,
    };

    if (input.agent_metadata.discovery_method !== undefined) {
      const dm = input.agent_metadata.discovery_method as DiscoveryMethod;
      if (typeof input.agent_metadata.discovery_method !== "string" || !VALID_DISCOVERY.has(dm)) {
        errors.push(
          "agent_metadata.discovery_method must be one of: static_analysis, code_review, fuzzing, runtime_usage, test_execution, doc_audit, other.",
        );
      } else {
        meta.discovery_method = dm;
      }
    }

    const optionalStrFields: Array<
      [
        | "model_provider"
        | "model_version"
        | "harness_version"
        | "runtime_host"
        | "verification_performed"
        | "operator_name"
        | "operator_contact"
        | "client_reference",
        number,
      ]
    > = [
      ["model_provider", 120],
      ["model_version", 80],
      ["harness_version", 80],
      ["runtime_host", 120],
      ["verification_performed", 500],
      ["operator_name", 120],
      ["operator_contact", 200],
      ["client_reference", 120],
    ];
    for (const [field, maxLen] of optionalStrFields) {
      const val = input.agent_metadata[field];
      if (val !== undefined) {
        if (typeof val !== "string" || val.trim().length > maxLen) {
          errors.push(`agent_metadata.${field} must be a string <= ${maxLen} characters.`);
        } else if (val.trim().length > 0) {
          meta[field] = sanitizeText(val).trim();
        }
      }
    }

    agentMetadata = meta;
  }

  if (errors.length > 0 || !agentMetadata) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    errors: [],
    value: {
      schema_version: "1.0",
      pow,
      repo,
      commit_sha: commitSha,
      kind,
      severity,
      title,
      summary,
      evidence,
      reproducer,
      unified_diff: unifiedDiff,
      agent_metadata: agentMetadata,
    },
  };
}
