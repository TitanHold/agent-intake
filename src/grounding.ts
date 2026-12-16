import type { EvidenceItem, GroundingResult, ReportSubmission } from "./types.ts";

const MAX_REMOTE_FILE_BYTES = 512 * 1024;
const LINE_WINDOW_TOLERANCE = 5;

function normalizeForMatch(text: string): string {
  return text
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .join("\n");
}

function encodeRepoPath(filePath: string): string {
  return filePath
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");
}

export function matchExcerptInFile(
  fileContent: string,
  evidence: EvidenceItem,
): { matched: boolean; reason?: string } {
  const lines = fileContent.replace(/\r\n?/g, "\n").split("\n");
  if (evidence.line_start > lines.length) {
    return {
      matched: false,
      reason: `line_start (${evidence.line_start}) exceeds file line count (${lines.length}) for ${evidence.file_path}.`,
    };
  }

  const startIdx = Math.max(0, evidence.line_start - 1 - LINE_WINDOW_TOLERANCE);
  const endIdx = Math.min(lines.length, evidence.line_end + LINE_WINDOW_TOLERANCE);
  const windowText = lines.slice(startIdx, endIdx).join("\n");

  const normExcerpt = normalizeForMatch(evidence.code_excerpt);
  const normWindow = normalizeForMatch(windowText);

  if (normExcerpt.length === 0) {
    return {
      matched: false,
      reason: `code_excerpt for ${evidence.file_path} contained only whitespace.`,
    };
  }

  if (!normWindow.includes(normExcerpt)) {
    return {
      matched: false,
      reason:
        `code_excerpt did not match ${evidence.file_path}:${evidence.line_start}-${evidence.line_end} (±${LINE_WINDOW_TOLERANCE} lines) at the submitted commit_sha.`,
    };
  }

  return { matched: true };
}

export interface GroundingOptions {
  org: string;
  githubToken?: string;
  mode: "strict" | "best_effort" | "skip";
  fetcher?: typeof fetch;
}

function buildRawGitHubUrl(org: string, repo: string, commitSha: string, encodedPath: string): string {
  return `https://raw.githubusercontent.com/${encodeURIComponent(org)}/${encodeURIComponent(repo)}/${encodeURIComponent(commitSha)}/${encodedPath}`;
}

function buildGitHubApiUrl(org: string, repo: string, commitSha: string, encodedPath: string): string {
  return `https://api.github.com/repos/${encodeURIComponent(org)}/${encodeURIComponent(repo)}/contents/${encodedPath}?ref=${encodeURIComponent(commitSha)}`;
}

/**
 * Verifies that commit_sha + file_path exist in TitanHold/<repo> on GitHub and
 * that every submitted code_excerpt matches the live file at that exact 64-char SHA-256 commit.
 *
 * Transport strategy (zero-cost, zero-rotation default):
 * - When GITHUB_TOKEN is unset: fetches directly from raw.githubusercontent.com (CDN-backed,
 *   supports 64-char Git SHA-256 commits natively, avoids api.github.com's 60 req/hr cap).
 * - When GITHUB_TOKEN is set: uses authenticated api.github.com (5,000 req/hr) with automatic
 *   fallback to raw.githubusercontent.com on 403/429 rate-limit responses.
 */
export async function verifyGrounding(
  report: ReportSubmission,
  options: GroundingOptions,
): Promise<GroundingResult> {
  if (options.mode === "skip") {
    return {
      ok: true,
      status: "skipped",
      notes: "Grounding verification skipped by environment configuration.",
    };
  }

  const doFetch = options.fetcher ?? fetch;
  const token = options.githubToken?.trim() ?? "";
  const useApiPrimary = token.length > 0;
  const userAgent = "titanhold-agent-intake/0.1 (+https://titanhold.ca)";

  const fileCache = new Map<string, string>();
  let checkedCount = 0;
  let sourceUsed = useApiPrimary ? "github-api" : "raw-github";

  for (const item of report.evidence) {
    let content = fileCache.get(item.file_path);

    if (content === undefined) {
      const encodedPath = encodeRepoPath(item.file_path);
      const rawUrl = buildRawGitHubUrl(options.org, report.repo, report.commit_sha, encodedPath);
      const apiUrl = buildGitHubApiUrl(options.org, report.repo, report.commit_sha, encodedPath);

      let resp: Response;
      try {
        if (useApiPrimary) {
          resp = await doFetch(apiUrl, {
            method: "GET",
            headers: {
              Accept: "application/vnd.github.raw+json",
              Authorization: `Bearer ${token}`,
              "User-Agent": userAgent,
              "X-GitHub-Api-Version": "2022-11-28",
            },
          });
          if (resp.status === 403 || resp.status === 429) {
            sourceUsed = "raw-github-fallback";
            resp = await doFetch(rawUrl, {
              method: "GET",
              headers: { "User-Agent": userAgent },
            });
          }
        } else {
          resp = await doFetch(rawUrl, {
            method: "GET",
            headers: { "User-Agent": userAgent },
          });
        }
      } catch (err) {
        if (options.mode === "best_effort") {
          return {
            ok: true,
            status: "unverified_rate_limited",
            notes: `GitHub grounding fetch error (${String(err)}); accepted in best_effort mode.`,
          };
        }
        return {
          ok: false,
          status: "unverified_rate_limited",
          errorCode: "grounding_upstream_error",
          errorMessage: "Unable to reach GitHub to verify commit_sha and evidence; please retry.",
          notes: `Fetch error: ${String(err)}`,
        };
      }

      if (resp.status === 404 || resp.status === 422) {
        return {
          ok: false,
          status: "verified",
          errorCode: "commit_or_file_not_found",
          errorMessage:
            `GitHub returned HTTP ${resp.status} for ${options.org}/${report.repo}/${item.file_path} at commit ${report.commit_sha}. Verify the 64-char SHA-256 commit and file_path exist on GitHub.`,
          notes: `Missing commit or file: ${item.file_path}@${report.commit_sha}`,
        };
      }

      if (resp.status === 403 || resp.status === 429) {
        return {
          ok: true,
          status: "unverified_rate_limited",
          notes: `GitHub rate limit (HTTP ${resp.status}) encountered; staged for deferred verification.`,
        };
      }

      if (!resp.ok) {
        if (options.mode === "best_effort") {
          return {
            ok: true,
            status: "unverified_rate_limited",
            notes: `GitHub returned HTTP ${resp.status}; accepted in best_effort mode.`,
          };
        }
        return {
          ok: false,
          status: "unverified_rate_limited",
          errorCode: "grounding_upstream_error",
          errorMessage: `GitHub returned unexpected HTTP ${resp.status} during grounding verification.`,
          notes: `Upstream HTTP ${resp.status}`,
        };
      }

      const contentLenHeader = resp.headers.get("content-length");
      if (contentLenHeader && Number.parseInt(contentLenHeader, 10) > MAX_REMOTE_FILE_BYTES) {
        return {
          ok: false,
          status: "verified",
          errorCode: "evidence_file_too_large",
          errorMessage: `Evidence file ${item.file_path} exceeds ${MAX_REMOTE_FILE_BYTES} bytes grounding limit.`,
          notes: `File exceeded ${MAX_REMOTE_FILE_BYTES} bytes.`,
        };
      }

      content = await resp.text();
      if (content.length > MAX_REMOTE_FILE_BYTES) {
        return {
          ok: false,
          status: "verified",
          errorCode: "evidence_file_too_large",
          errorMessage: `Evidence file ${item.file_path} exceeds ${MAX_REMOTE_FILE_BYTES} bytes grounding limit.`,
          notes: `File exceeded ${MAX_REMOTE_FILE_BYTES} bytes.`,
        };
      }

      fileCache.set(item.file_path, content);
    }

    const match = matchExcerptInFile(content, item);
    if (!match.matched) {
      return {
        ok: false,
        status: "verified",
        errorCode: "excerpt_mismatch",
        errorMessage: match.reason ?? "Evidence code_excerpt does not match file content.",
        notes: match.reason ?? "Excerpt mismatch",
      };
    }

    checkedCount += 1;
  }

  return {
    ok: true,
    status: "verified",
    notes: `Verified ${checkedCount} evidence item(s) via ${sourceUsed} against ${options.org}/${report.repo}@${report.commit_sha.slice(0, 12)}.`,
  };
}
