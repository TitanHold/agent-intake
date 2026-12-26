import { REPORT_SCHEMA_V1, TITANHOLD_PUBLIC_REPOS } from "./repos.ts";
import { issueChallenge } from "./pow.ts";
import { getPublicReportStatus } from "./storage.ts";
import type { Env } from "./types.ts";

export interface McpToolHandlerDeps {
  submitReport: (payload: unknown) => Promise<{
    httpStatus: number;
    body: Record<string, unknown>;
  }>;
  powDifficultyBits: number;
  powTtlSeconds: number;
  nowMs?: number;
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const MCP_SERVER_INFO = {
  name: "titanhold-agent-intake",
  version: "0.1.0",
};

const SUPPORTED_MCP_VERSIONS = new Set(["2025-06-18", "2025-03-26", "2024-11-05"]);
const DEFAULT_MCP_VERSION = "2025-03-26";

const MCP_TOOLS = [
  {
    name: "list_titanhold_repos",
    description:
      "List all active public TitanHold open-source repositories eligible for automated bug, security, improvement, or documentation reports. All TitanHold Git repos use 64-character SHA-256 commit hashes.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
  {
    name: "get_report_schema",
    description:
      "Return the strict JSON Schema (v1.0) required by submit_report and POST /v1/reports, including mandatory agent_metadata disclosure fields.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
  {
    name: "get_pow_challenge",
    description:
      "Obtain a short-lived Hashcash SHA-256 Proof-of-Work challenge token required before calling submit_report.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
  {
    name: "submit_report",
    description:
      "Submit a grounded bug, security vulnerability, improvement, or docs report for a TitanHold repository. Requires a solved PoW challenge, exact 64-char SHA-256 commit_sha, verbatim evidence code_excerpt(s), and mandatory agent_metadata disclosing agent_name, model, execution_environment ('local' | 'remote_cloud' | 'hybrid'), and autonomy_level. Security reports are automatically quarantined to private staging.",
    inputSchema: REPORT_SCHEMA_V1,
  },
  {
    name: "get_report_status",
    description:
      "Check the triage status and corroboration count for a previously submitted report receipt ID (e.g., th_...). Returns non-sensitive status metadata only.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["id"],
      properties: {
        id: {
          type: "string",
          pattern: "^th_[0-9a-f]{18}$",
          description: "Receipt ID returned by submit_report.",
        },
      },
    },
  },
] as const;

function rpcResult(id: string | number | null, result: unknown) {
  return { jsonrpc: "2.0", id, result };
}

function rpcError(id: string | number | null, code: number, message: string, data?: unknown) {
  return {
    jsonrpc: "2.0",
    id,
    error: data !== undefined ? { code, message, data } : { code, message },
  };
}

function toolTextResult(data: unknown, isError = false) {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
    structuredContent: data,
    isError,
  };
}

/**
 * Stateless Streamable HTTP MCP endpoint (JSON-RPC 2.0).
 * Zero Durable Objects, zero SSE session state, < 2 ms CPU per call.
 */
export async function handleMcpJsonRpc(
  payload: unknown,
  env: Env,
  deps: McpToolHandlerDeps,
): Promise<{ status: number; body: Record<string, unknown> | null }> {
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
    return {
      status: 400,
      body: rpcError(null, -32600, "Invalid Request: expected a single JSON-RPC 2.0 object."),
    };
  }

  const req = payload as JsonRpcRequest;
  const id = req.id ?? null;

  if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return {
      status: 400,
      body: rpcError(id, -32600, "Invalid Request: jsonrpc must be '2.0' and method must be a string."),
    };
  }

  if (req.method === "notifications/initialized" || req.method.startsWith("notifications/")) {
    return { status: 202, body: null };
  }

  if (req.method === "initialize") {
    const requestedVersion =
      typeof req.params?.protocolVersion === "string" ? req.params.protocolVersion : "";
    const negotiatedVersion = SUPPORTED_MCP_VERSIONS.has(requestedVersion)
      ? requestedVersion
      : DEFAULT_MCP_VERSION;
    return {
      status: 200,
      body: rpcResult(id, {
        protocolVersion: negotiatedVersion,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: MCP_SERVER_INFO,
        instructions:
          "Call list_titanhold_repos and get_pow_challenge before submit_report. All TitanHold repos use 64-character Git SHA-256 commits. Submissions MUST disclose agent_name, model, execution_environment ('local' | 'remote_cloud' | 'hybrid'), and autonomy_level. Security issues are automatically routed to private staging.",
      }),
    };
  }

  if (req.method === "ping") {
    return { status: 200, body: rpcResult(id, {}) };
  }

  if (req.method === "tools/list") {
    return { status: 200, body: rpcResult(id, { tools: MCP_TOOLS }) };
  }

  if (req.method === "tools/call") {
    const params = req.params;
    const toolName = typeof params?.name === "string" ? params.name : "";
    const args = params?.arguments ?? {};

    if (toolName === "list_titanhold_repos") {
      return {
        status: 200,
        body: rpcResult(
          id,
          toolTextResult({
            org: env.GITHUB_ORG ?? "TitanHold",
            git_object_format: "sha256",
            repos: TITANHOLD_PUBLIC_REPOS,
          }),
        ),
      };
    }

    if (toolName === "get_report_schema") {
      return {
        status: 200,
        body: rpcResult(id, toolTextResult(REPORT_SCHEMA_V1)),
      };
    }

    if (toolName === "get_pow_challenge") {
      const challenge = await issueChallenge(
        env.POW_SECRET,
        deps.powDifficultyBits,
        deps.powTtlSeconds,
        deps.nowMs,
      );
      return {
        status: 200,
        body: rpcResult(id, toolTextResult(challenge)),
      };
    }

    if (toolName === "submit_report") {
      const outcome = await deps.submitReport(args);
      const isErr = outcome.httpStatus >= 400;
      return {
        status: 200,
        body: rpcResult(id, toolTextResult(outcome.body, isErr)),
      };
    }

    if (toolName === "get_report_status") {
      const reportId =
        typeof args === "object" && args !== null && typeof (args as Record<string, unknown>).id === "string"
          ? ((args as Record<string, unknown>).id as string).trim()
          : "";
      const statusRecord = await getPublicReportStatus(env.DB, reportId);
      if (!statusRecord) {
        return {
          status: 200,
          body: rpcResult(
            id,
            toolTextResult({ error: "not_found", message: "Report ID not found." }, true),
          ),
        };
      }
      return {
        status: 200,
        body: rpcResult(id, toolTextResult(statusRecord)),
      };
    }

    return {
      status: 200,
      body: rpcError(id, -32602, `Unknown tool: ${toolName}`),
    };
  }

  return {
    status: 200,
    body: rpcError(id, -32601, `Method not found: ${req.method}`),
  };
}
