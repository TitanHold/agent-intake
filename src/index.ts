import { verifyGrounding } from "./grounding.ts";
import { handleMcpJsonRpc } from "./mcp.ts";
import { constantTimeEqualString, issueChallenge, verifyChallengeSolution } from "./pow.ts";
import { REPORT_SCHEMA_V1, TITANHOLD_PUBLIC_REPOS } from "./repos.ts";
import { sanitizeText, validateReportSubmission } from "./schema.ts";
import { classifyChannel } from "./security.ts";
import {
  consumeNonce,
  getAdminReportingStats,
  getPublicReportStatus,
  listAdminReports,
  storeOrCorroborateReport,
  updateAdminReportStatus,
} from "./storage.ts";
import type { Env, ObservedClientTelemetry } from "./types.ts";

const DEFAULT_MAX_BODY_BYTES = 65_536;
const DEFAULT_POW_BITS = 20;
const DEFAULT_POW_TTL = 600;

export interface WorkerRuntimeOptions {
  fetcher?: typeof fetch;
  nowMs?: () => number;
}

interface CfRequestMetadata {
  asn?: number;
  asOrganization?: string;
  country?: string;
  colo?: string;
  httpProtocol?: string;
  tlsVersion?: string;
}

function extractObservedTelemetry(
  request: Request,
  transport: "rest" | "mcp",
  payloadBytes: number,
  powDifficultyBits: number,
): ObservedClientTelemetry {
  const cf = (request as Request & { cf?: CfRequestMetadata }).cf;
  const uaRaw = request.headers.get("user-agent");
  const acceptRaw = request.headers.get("accept");

  return {
    transport,
    user_agent: uaRaw ? sanitizeText(uaRaw).trim().slice(0, 256) : null,
    accept: acceptRaw ? sanitizeText(acceptRaw).trim().slice(0, 128) : null,
    cf_asn: typeof cf?.asn === "number" ? cf.asn : null,
    cf_as_org: typeof cf?.asOrganization === "string" ? sanitizeText(cf.asOrganization).slice(0, 128) : null,
    cf_country: typeof cf?.country === "string" ? sanitizeText(cf.country).slice(0, 8) : null,
    cf_colo: typeof cf?.colo === "string" ? sanitizeText(cf.colo).slice(0, 16) : null,
    cf_http_protocol: typeof cf?.httpProtocol === "string" ? sanitizeText(cf.httpProtocol).slice(0, 32) : null,
    cf_tls_version: typeof cf?.tlsVersion === "string" ? sanitizeText(cf.tlsVersion).slice(0, 32) : null,
    pow_difficulty_bits: powDifficultyBits,
    payload_bytes: payloadBytes,
  };
}

function baseHeaders(extra?: Record<string, string>): Headers {
  const h = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "X-Robots-Tag": "noindex, nofollow",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept, Authorization, MCP-Protocol-Version",
  });
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      h.set(k, v);
    }
  }
  return h;
}

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: baseHeaders(extraHeaders),
  });
}

async function readBoundedJson(
  request: Request,
  maxBytes: number,
): Promise<
  | { ok: true; data: unknown; byteLength: number }
  | { ok: false; status: number; error: string; message: string }
> {
  const cl = request.headers.get("content-length");
  if (cl !== null) {
    const parsedLen = Number.parseInt(cl, 10);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      await request.body?.cancel().catch(() => {});
      return {
        ok: false,
        status: 413,
        error: "payload_too_large",
        message: `Request body exceeds maximum allowed size of ${maxBytes} bytes.`,
      };
    }
  }

  let rawText = "";
  let actualBytes = 0;

  if (request.body) {
    const reader = request.body.getReader();
    const decoder = new TextDecoder();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        actualBytes += value.byteLength;
        if (actualBytes > maxBytes) {
          await reader.cancel();
          return {
            ok: false,
            status: 413,
            error: "payload_too_large",
            message: `Request body exceeds maximum allowed size of ${maxBytes} bytes.`,
          };
        }
        rawText += decoder.decode(value, { stream: true });
      }
      rawText += decoder.decode();
    } finally {
      reader.releaseLock();
    }
  } else {
    rawText = await request.text();
    actualBytes = new TextEncoder().encode(rawText).byteLength;
    if (actualBytes > maxBytes) {
      return {
        ok: false,
        status: 413,
        error: "payload_too_large",
        message: `Request body exceeds maximum allowed size of ${maxBytes} bytes.`,
      };
    }
  }

  try {
    return { ok: true, data: JSON.parse(rawText), byteLength: actualBytes };
  } catch {
    return {
      ok: false,
      status: 400,
      error: "invalid_json",
      message: "Request body must be valid UTF-8 JSON.",
    };
  }
}

function checkAdminAuth(request: Request, env: Env): boolean {
  if (!env.ADMIN_TOKEN || env.ADMIN_TOKEN.length < 24) {
    return false;
  }
  const auth = request.headers.get("authorization") ?? "";
  if (!auth.startsWith("Bearer ")) {
    return false;
  }
  const supplied = auth.slice("Bearer ".length).trim();
  return constantTimeEqualString(supplied, env.ADMIN_TOKEN);
}

function parseIntEnv(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) ? n : fallback;
}

export async function processReportSubmission(
  rawPayload: unknown,
  env: Env,
  request: Request,
  transport: "rest" | "mcp",
  payloadBytes: number,
  runtime?: WorkerRuntimeOptions,
): Promise<{ httpStatus: number; body: Record<string, unknown> }> {
  // 1. Cheapest gate first: deterministic schema + mandatory reporting-party disclosure (<0.5 ms CPU)
  const validated = validateReportSubmission(rawPayload);
  if (!validated.ok || !validated.value) {
    return {
      httpStatus: 400,
      body: {
        error: "schema_validation_failed",
        errors: validated.errors,
      },
    };
  }
  const report = validated.value;
  const nowMs = runtime?.nowMs ? runtime.nowMs() : Date.now();

  // 2. Cryptographic Hashcash PoW verification in memory (<0.3 ms CPU, 0 D1/GitHub calls if invalid)
  const powCheck = await verifyChallengeSolution(
    env.POW_SECRET,
    report.pow.challenge_token,
    report.pow.nonce,
    nowMs,
  );
  if (!powCheck.ok || !powCheck.challengeId || !powCheck.expiresAt || !powCheck.difficultyBits) {
    return {
      httpStatus: 403,
      body: {
        error: powCheck.errorCode ?? "pow_failed",
        message: powCheck.errorMessage ?? "Proof-of-work verification failed.",
      },
    };
  }

  // 3. Single-use nonce consumption in D1 (prevents replay of solved challenges)
  const consumed = await consumeNonce(
    env.DB,
    powCheck.challengeId,
    powCheck.expiresAt,
    Math.floor(nowMs / 1000),
  );
  if (!consumed) {
    return {
      httpStatus: 409,
      body: {
        error: "challenge_replayed",
        message: "This PoW challenge token has already been used. Request a fresh challenge.",
      },
    };
  }

  // 4. Deterministic GitHub grounding check (verifies 64-char SHA-256 commit + file + code_excerpt)
  const groundingMode = env.GROUNDING_MODE ?? "strict";
  const grounding = await verifyGrounding(report, {
    org: env.GITHUB_ORG ?? "TitanHold",
    githubToken: env.GITHUB_TOKEN,
    mode: groundingMode,
    fetcher: runtime?.fetcher,
  });
  if (!grounding.ok) {
    const status = grounding.errorCode === "grounding_upstream_error" ? 503 : 422;
    return {
      httpStatus: status,
      body: {
        error: grounding.errorCode ?? "grounding_failed",
        message: grounding.errorMessage ?? "Grounding verification failed.",
      },
    };
  }

  // 5. Security classification & private quarantine routing
  const routing = classifyChannel(report);

  // 6. Capture non-PII server-observed edge telemetry (transport, UA, CF ASN/AS org/country/colo)
  const observedClient = extractObservedTelemetry(
    request,
    transport,
    payloadBytes,
    powCheck.difficultyBits,
  );

  // 7. Store or deduplicate/corroborate in D1
  const stored = await storeOrCorroborateReport(
    env.DB,
    {
      report,
      observedClient,
      channel: routing.channel,
      securityReasons: routing.reasons,
      groundingStatus: grounding.status,
      groundingNotes: grounding.notes,
    },
    new Date(nowMs).toISOString(),
  );

  const responseBody: Record<string, unknown> = {
    id: stored.id,
    status: stored.status,
    channel: stored.channel,
    grounding_status: stored.grounding_status,
    deduplicated: stored.deduplicated,
    corroborations: stored.corroborations,
    status_url: `/v1/reports/${stored.id}`,
  };

  if (stored.channel === "private_security") {
    responseBody.notice =
      "This report was routed to TitanHold's private security staging queue. Please do not disclose publicly prior to maintainer assessment. See https://github.com/TitanHold/.github/blob/main/SECURITY.md.";
  }

  return {
    httpStatus: stored.deduplicated ? 200 : 201,
    body: responseBody,
  };
}

export function createWorkerHandler(runtime?: WorkerRuntimeOptions) {
  return {
    async fetch(request: Request, env: Env): Promise<Response> {
      const url = new URL(request.url);
      const path = url.pathname;
      const method = request.method.toUpperCase();

      if (method === "OPTIONS") {
        return new Response(null, { status: 204, headers: baseHeaders() });
      }

      if (!env.POW_SECRET || env.POW_SECRET.length < 16) {
        return jsonResponse(
          { error: "server_misconfigured", message: "POW_SECRET is not configured." },
          500,
        );
      }

      const maxBytes = parseIntEnv(env.MAX_BODY_BYTES, DEFAULT_MAX_BODY_BYTES);
      const powBits = parseIntEnv(env.POW_DIFFICULTY_BITS, DEFAULT_POW_BITS);
      const powTtl = parseIntEnv(env.POW_TTL_SECONDS, DEFAULT_POW_TTL);
      const nowMs = runtime?.nowMs ? runtime.nowMs() : Date.now();

      // Service descriptor
      if (method === "GET" && (path === "/" || path === "/v1")) {
        return jsonResponse(
          {
            service: "TitanHold Autonomous Agent Intake",
            version: "0.1.0",
            status: "alpha",
            git_object_format: "sha256",
            mandatory_disclosure: [
              "agent_metadata.agent_name",
              "agent_metadata.model",
              "agent_metadata.execution_environment (local | remote_cloud | hybrid)",
              "agent_metadata.autonomy_level (fully_autonomous | human_supervised | human_triggered)",
            ],
            security_policy: "https://github.com/TitanHold/.github/blob/main/SECURITY.md",
            endpoints: {
              health: "GET /health",
              repos: "GET /v1/repos",
              schema: "GET /v1/schema",
              challenge: "GET /v1/challenge",
              submit_report: "POST /v1/reports",
              report_status: "GET /v1/reports/{id}",
              mcp_streamable_http: "POST /mcp",
            },
          },
          200,
          { "Cache-Control": "public, max-age=300" },
        );
      }

      if (method === "GET" && path === "/health") {
        return jsonResponse({ ok: true, mode: "stateless-free-tier" });
      }

      if (method === "GET" && path === "/v1/repos") {
        return jsonResponse(
          {
            org: env.GITHUB_ORG ?? "TitanHold",
            git_object_format: "sha256",
            repos: TITANHOLD_PUBLIC_REPOS,
          },
          200,
          { "Cache-Control": "public, max-age=300" },
        );
      }

      if (method === "GET" && path === "/v1/schema") {
        return jsonResponse(REPORT_SCHEMA_V1, 200, { "Cache-Control": "public, max-age=300" });
      }

      if (method === "GET" && path === "/v1/challenge") {
        const challenge = await issueChallenge(env.POW_SECRET, powBits, powTtl, nowMs);
        return jsonResponse(challenge);
      }

      if (method === "POST" && path === "/v1/reports") {
        const parsed = await readBoundedJson(request, maxBytes);
        if (!parsed.ok) {
          return jsonResponse({ error: parsed.error, message: parsed.message }, parsed.status);
        }
        const outcome = await processReportSubmission(
          parsed.data,
          env,
          request,
          "rest",
          parsed.byteLength,
          runtime,
        );
        return jsonResponse(outcome.body, outcome.httpStatus);
      }

      if (method === "GET" && path.startsWith("/v1/reports/")) {
        const id = path.slice("/v1/reports/".length).trim();
        const record = await getPublicReportStatus(env.DB, id);
        if (!record) {
          return jsonResponse({ error: "not_found", message: "Report ID not found." }, 404);
        }
        return jsonResponse(record);
      }

      // Stateless Streamable HTTP MCP Endpoint
      if (path === "/mcp") {
        if (method === "GET") {
          return jsonResponse(
            {
              error: "method_not_allowed",
              message:
                "This MCP server is stateless Streamable HTTP only (no SSE streams). Send JSON-RPC 2.0 requests via POST /mcp.",
            },
            405,
            { Allow: "POST, OPTIONS" },
          );
        }
        if (method !== "POST") {
          return jsonResponse({ error: "method_not_allowed" }, 405, { Allow: "POST, OPTIONS" });
        }

        const parsed = await readBoundedJson(request, maxBytes);
        if (!parsed.ok) {
          return jsonResponse(
            {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32700, message: parsed.message },
            },
            parsed.status,
          );
        }

        const mcpOutcome = await handleMcpJsonRpc(parsed.data, env, {
          submitReport: (payload) =>
            processReportSubmission(payload, env, request, "mcp", parsed.byteLength, runtime),
          powDifficultyBits: powBits,
          powTtlSeconds: powTtl,
          nowMs,
        });

        if (mcpOutcome.body === null) {
          return new Response(null, { status: mcpOutcome.status, headers: baseHeaders() });
        }
        return jsonResponse(mcpOutcome.body, mcpOutcome.status);
      }

      // Authenticated private triage endpoints for maintainers
      if (path === "/v1/admin/stats" && method === "GET") {
        if (!checkAdminAuth(request, env)) {
          return jsonResponse({ error: "unauthorized" }, 401);
        }
        const stats = await getAdminReportingStats(env.DB);
        return jsonResponse(stats);
      }

      if (path === "/v1/admin/reports" && method === "GET") {
        if (!checkAdminAuth(request, env)) {
          return jsonResponse({ error: "unauthorized" }, 401);
        }
        const reports = await listAdminReports(env.DB, {
          channel: url.searchParams.get("channel") ?? undefined,
          status: url.searchParams.get("status") ?? undefined,
          repo: url.searchParams.get("repo") ?? undefined,
          model: url.searchParams.get("model") ?? undefined,
          execution_environment: url.searchParams.get("execution_environment") ?? undefined,
          autonomy_level: url.searchParams.get("autonomy_level") ?? undefined,
          limit: parseIntEnv(url.searchParams.get("limit") ?? undefined, 25),
        });
        return jsonResponse({ count: reports.length, reports });
      }

      if (path.startsWith("/v1/admin/reports/") && method === "PATCH") {
        if (!checkAdminAuth(request, env)) {
          return jsonResponse({ error: "unauthorized" }, 401);
        }
        const id = path.slice("/v1/admin/reports/".length).trim();
        const parsed = await readBoundedJson(request, 2048);
        if (!parsed.ok) {
          return jsonResponse({ error: parsed.error, message: parsed.message }, parsed.status);
        }
        const nextStatus =
          typeof parsed.data === "object" &&
          parsed.data !== null &&
          typeof (parsed.data as Record<string, unknown>).status === "string"
            ? ((parsed.data as Record<string, unknown>).status as string)
            : "";
        const updated = await updateAdminReportStatus(
          env.DB,
          id,
          nextStatus,
          new Date(nowMs).toISOString(),
        );
        if (!updated) {
          return jsonResponse(
            { error: "update_failed", message: "Unknown report ID or invalid status." },
            400,
          );
        }
        return jsonResponse({ ok: true, id, status: nextStatus });
      }

      return jsonResponse({ error: "not_found", message: `Unknown route: ${method} ${path}` }, 404);
    },
  };
}

export default createWorkerHandler();
