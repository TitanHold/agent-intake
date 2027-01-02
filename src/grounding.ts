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

async function cancelBody(resp: Response): Promise<void> {
  try {
    await resp.body?.cancel();
  } catch {
    // Ignore body cancellation errors on already-closed streams.
  }
}

async function readResponseTextBounded(
  resp: Response,
  maxBytes: number,
): Promise<{ ok: true; text: string } | { ok: false }> {
  const contentLenHeader = resp.headers.get("content-length");
  if (contentLenHeader) {
    const parsedLen = Number.parseInt(contentLenHeader, 10);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      await cancelBody(resp);
      return { ok: false };
    }
  }

  if (!resp.body) {
    const text = await resp.text();
    if (new TextEncoder().encode(text).byteLength > maxBytes) {
      return { ok: false };
    }
    return { ok: true, text };
  }

  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let totalBytes = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        return { ok: false };
      }
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    return { ok: true, text };
  } finally {
    reader.releaseLock();
  }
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
      let usedApiForItem = useApiPrimary;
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
            await cancelBody(resp);
            sourceUsed = "raw-github-fallback";
            usedApiForItem = false;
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
        await cancelBody(resp);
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
        await cancelBody(resp);
        if (options.mode === "best_effort") {
          return {
            ok: true,
            status: "unverified_rate_limited",
            notes: `GitHub rate limit (HTTP ${resp.status}) encountered; accepted in best_effort mode.`,
          };
        }
        return {
          ok: false,
          status: "unverified_rate_limited",
          errorCode: "grounding_upstream_error",
          errorMessage: `GitHub grounding temporarily rate-limited (HTTP ${resp.status}); please retry.`,
          notes: `Rate limited HTTP ${resp.status} in strict mode.`,
        };
      }

      if (!resp.ok) {
        await cancelBody(resp);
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

      if (usedApiForItem) {
        // GitHub Contents API with Accept: application/vnd.github.raw+json returns
        // application/vnd.github.raw+json for regular files, but application/json for
        // directories and non-file objects (e.g. submodules). Reject non-file responses.
        const mediaType = (resp.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
        if (mediaType === "application/json") {
          await cancelBody(resp);
          return {
            ok: false,
            status: "verified",
            errorCode: "commit_or_file_not_found",
            errorMessage:
              `Evidence path ${item.file_path} in ${options.org}/${report.repo} at commit ${report.commit_sha} is not a regular file.`,
            notes: `Non-file path rejected: ${item.file_path}@${report.commit_sha}`,
          };
        }
      }

      const bounded = await readResponseTextBounded(resp, MAX_REMOTE_FILE_BYTES);
      if (!bounded.ok) {
        return {
          ok: false,
          status: "verified",
          errorCode: "evidence_file_too_large",
          errorMessage: `Evidence file ${item.file_path} exceeds ${MAX_REMOTE_FILE_BYTES} bytes grounding limit.`,
          notes: `File exceeded ${MAX_REMOTE_FILE_BYTES} bytes.`,
        };
      }
      content = bounded.text;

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
