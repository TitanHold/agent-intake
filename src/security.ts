import type { ReportChannel, ReportSubmission } from "./types.ts";

export interface SecurityRoutingResult {
  channel: ReportChannel;
  reasons: string[];
}

const SECURITY_PATTERNS: ReadonlyArray<{ id: string; regex: RegExp }> = [
  { id: "rce", regex: /\b(rce|remote\s+code\s+execution|arbitrary\s+code\s+execution)\b/i },
  { id: "memory_corruption", regex: /\b(buffer\s+overflow|heap\s+overflow|stack\s+overflow|use[- ]after[- ]free|out[- ]of[- ]bounds\s+(read|write)|double\s+free)\b/i },
  { id: "injection", regex: /\b(sql\s+injection|command\s+injection|os\s+injection|shell\s+injection|xss|cross[- ]site\s+scripting|ssrf|csrf)\b/i },
  { id: "path_traversal", regex: /\b(path\s+traversal|directory\s+traversal|zip\s*slip|arbitrary\s+file\s+(read|write|overwrite))\b/i },
  { id: "auth_crypto_bypass", regex: /\b(auth(entication)?\s+bypass|authorization\s+bypass|privilege\s+escalation|signature\s+(bypass|forgery)|timing\s+attack|replay\s+attack|downgrade\s+attack|sandbox\s+escape)\b/i },
  { id: "secret_exposure", regex: /\b(private\s+key\s+leak|credential\s+leak|secret\s+leak|token\s+leak|key\s+extraction)\b/i },
  { id: "vuln_identifier", regex: /\b(cve-\d{4}-\d{4,}|cwe-\d+|zero[- ]day|0[- ]day|vulnerability|exploit(able)?)\b/i },
];

/**
 * Routes any explicitly flagged security finding or security-adjacent bug/improvement
 * into private security staging so potential vulnerabilities never leak publicly.
 */
export function classifyChannel(report: ReportSubmission): SecurityRoutingResult {
  const reasons: string[] = [];

  if (report.kind === "security") {
    reasons.push("explicit_kind:security");
  }

  const corpus = [
    report.title,
    report.summary,
    report.reproducer ?? "",
    report.unified_diff ?? "",
    ...report.evidence.map((e) => e.file_path),
    ...report.evidence.map((e) => e.code_excerpt ?? ""),
  ].join("\n");

  for (const rule of SECURITY_PATTERNS) {
    if (rule.regex.test(corpus)) {
      reasons.push(`keyword:${rule.id}`);
    }
  }

  return {
    channel: reasons.length > 0 ? "private_security" : "triage_public",
    reasons,
  };
}
