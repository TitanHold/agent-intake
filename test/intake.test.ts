import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import test from "node:test";
import { createWorkerHandler } from "../src/index.ts";
import { countLeadingZeroBits, issueChallenge, verifyChallengeSolution } from "../src/pow.ts";
import { TITANHOLD_PUBLIC_REPOS } from "../src/repos.ts";
import type { Env } from "../src/types.ts";
import { createInMemoryD1 } from "./d1_sqlite_shim.ts";

const ROOT = join(import.meta.dirname, "..");
const MIGRATION_PATH = join(ROOT, "migrations", "0001_init.sql");

const TEST_SHA256_COMMIT =
  "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0";
const TEST_SHA1_COMMIT = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";

const SAMPLE_RUST_FILE = [
  "use std::path::{Path, PathBuf};",
  "",
  "pub fn resolve_entry(base: &Path, entry: &str) -> PathBuf {",
  "    // Example code under test",
  "    base.join(entry)",
  "}",
  "",
  "pub fn verify_header(bytes: &[u8]) -> bool {",
  "    bytes.len() >= 16 && &bytes[0..4] == b\"GUAP\"",
  "}",
].join("\n");

async function solvePow(challengeToken: string, difficultyBits: number): Promise<string> {
  const enc = new TextEncoder();
  for (let i = 0; i < 1_000_000; i += 1) {
    const nonce = i.toString(16);
    const digest = await crypto.subtle.digest(
      "SHA-256",
      enc.encode(`${challengeToken}:${nonce}`),
    );
    if (countLeadingZeroBits(new Uint8Array(digest)) >= difficultyBits) {
      return nonce;
    }
  }
  throw new Error("Failed to solve PoW in test budget");
}

function makeMockFetcher(files: Record<string, { status: number; body: string }>): typeof fetch {
  return (async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input.toString();
    const hit = files[url];
    if (!hit) {
      return new Response("Not Found", { status: 404 });
    }
    return new Response(hit.body, { status: hit.status });
  }) as typeof fetch;
}

function makeEnv(overrides: Partial<Env> = {}): Env {
  return {
    DB: createInMemoryD1(MIGRATION_PATH),
    POW_SECRET: "test-secret-key-at-least-32-chars-long-0123456789",
    ADMIN_TOKEN: "test-admin-bearer-token-at-least-32-chars-0123456789",
    POW_DIFFICULTY_BITS: "10",
    POW_TTL_SECONDS: "600",
    MAX_BODY_BYTES: "65536",
    GROUNDING_MODE: "strict",
    GITHUB_ORG: "TitanHold",
    ...overrides,
  };
}

function withCfMetadata(req: Request, cf: Record<string, unknown>): Request {
  Object.defineProperty(req, "cf", { value: cf, enumerable: true });
  return req;
}

function makeValidPayload(
  challengeToken: string,
  nonce: string,
  overrides: Record<string, unknown> = {},
) {
  return {
    schema_version: "1.0",
    pow: { challenge_token: challengeToken, nonce },
    repo: "guap",
    commit_sha: TEST_SHA256_COMMIT,
    kind: "bug",
    severity: "medium",
    title: "verify_header does not validate trailing version bytes",
    summary:
      "When parsing a GUAP header shorter than the declared payload length, verify_header returns true without checking the version field.",
    evidence: [
      {
        file_path: "src/header.rs",
        line_start: 8,
        line_end: 10,
        code_excerpt: "pub fn verify_header(bytes: &[u8]) -> bool {\n    bytes.len() >= 16",
      },
    ],
    reproducer: "cargo test --package guap header::tests::truncated_version",
    agent_metadata: {
      agent_name: "independent-auditor",
      model: "qwen3-32b-q4_k_m",
      execution_environment: "local",
      autonomy_level: "fully_autonomous",
      model_provider: "ollama",
      model_version: "Q4_K_M",
      harness_version: "0.4.2",
      runtime_host: "linux-x86_64",
      discovery_method: "static_analysis",
      verification_performed: "cargo test --workspace",
      operator_name: "Independent OSS Researcher",
    },
    ...overrides,
  };
}

test("zero-cost invariants: no runtime npm dependencies, no Durable Objects, no R2, no Workers AI", () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  assert.deepEqual(pkg.dependencies ?? {}, {});

  const wranglerRaw = readFileSync(join(ROOT, "wrangler.jsonc"), "utf8");
  assert.doesNotMatch(wranglerRaw, /durable_objects/i);
  assert.doesNotMatch(wranglerRaw, /r2_buckets/i);
  assert.doesNotMatch(wranglerRaw, /"ai"\s*:/i);
  assert.match(wranglerRaw, /"workers_dev"\s*:\s*false/);

  const schemaFile = JSON.parse(
    readFileSync(join(ROOT, "schemas", "agent-report-v1.schema.json"), "utf8"),
  );
  assert.deepEqual(
    schemaFile.properties.repo.enum,
    TITANHOLD_PUBLIC_REPOS.map((r) => r.name),
  );
  assert.equal(TITANHOLD_PUBLIC_REPOS.length, 23);
  for (const expectedRepo of [
    "EyeEh",
    "agent-intake",
    "cloudflare-edge-hardening",
    "titanhold-level",
    "titanhold-synology",
    "titanhold-unifi",
  ]) {
    assert.ok(
      schemaFile.properties.repo.enum.includes(expectedRepo),
      `Expected ${expectedRepo} in public repo allowlist`,
    );
  }
  assert.ok(schemaFile.required.includes("agent_metadata"));
  assert.deepEqual(schemaFile.properties.agent_metadata.required, [
    "agent_name",
    "model",
    "execution_environment",
    "autonomy_level",
  ]);
});

test("PoW challenge verifies valid solution, rejects tamper/expiry, and stays well under 10ms CPU", async () => {
  const secret = "unit-test-pow-secret-0123456789abcdef";
  const now = 1_800_000_000_000;
  const ch = await issueChallenge(secret, 10, 300, now);
  const nonce = await solvePow(ch.challenge_token, ch.difficulty_bits);

  const t0 = performance.now();
  const ok = await verifyChallengeSolution(secret, ch.challenge_token, nonce, now + 5_000);
  const elapsedMs = performance.now() - t0;
  assert.equal(ok.ok, true);
  assert.ok(elapsedMs < 10, `Expected <10ms verify time, got ${elapsedMs.toFixed(2)}ms`);

  const tampered = await verifyChallengeSolution(
    secret,
    `${ch.challenge_token.slice(0, -2)}AA`,
    nonce,
    now + 5_000,
  );
  assert.equal(tampered.ok, false);
  assert.equal(tampered.errorCode, "invalid_challenge_signature");

  const expired = await verifyChallengeSolution(
    secret,
    ch.challenge_token,
    nonce,
    now + 305_000,
  );
  assert.equal(expired.ok, false);
  assert.equal(expired.errorCode, "challenge_expired");
});

test("REST API enforces mandatory model & local/cloud disclosure and rejects invalid inputs", async () => {
  const env = makeEnv();
  const handler = createWorkerHandler();

  const chResp = await handler.fetch(new Request("https://intake.titanhold.ca/v1/challenge"), env);
  const ch = (await chResp.json()) as { challenge_token: string; difficulty_bits: number };
  const nonce = await solvePow(ch.challenge_token, ch.difficulty_bits);

  // 1. Missing agent_metadata -> 400
  const missingMeta = makeValidPayload(ch.challenge_token, nonce);
  delete (missingMeta as Record<string, unknown>).agent_metadata;
  const missingMetaResp = await handler.fetch(
    new Request("https://intake.titanhold.ca/v1/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(missingMeta),
    }),
    env,
  );
  assert.equal(missingMetaResp.status, 400);
  const missingMetaBody = (await missingMetaResp.json()) as { errors: string[] };
  assert.ok(missingMetaBody.errors.some((e) => e.includes("execution_environment")));

  // 2. Placeholder model name -> 400
  const placeholderResp = await handler.fetch(
    new Request("https://intake.titanhold.ca/v1/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(
        makeValidPayload(ch.challenge_token, nonce, {
          agent_metadata: {
            agent_name: "mystery-bot",
            model: "unknown",
            execution_environment: "remote_cloud",
            autonomy_level: "fully_autonomous",
          },
        }),
      ),
    }),
    env,
  );
  assert.equal(placeholderResp.status, 400);
  const placeholderBody = (await placeholderResp.json()) as { errors: string[] };
  assert.ok(placeholderBody.errors.some((e) => e.includes("placeholder")));

  // 3. Invalid execution_environment -> 400
  const badLocalityResp = await handler.fetch(
    new Request("https://intake.titanhold.ca/v1/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(
        makeValidPayload(ch.challenge_token, nonce, {
          agent_metadata: {
            agent_name: "bot-x",
            model: "claude-sonnet-4-6",
            execution_environment: "somewhere",
            autonomy_level: "fully_autonomous",
          },
        }),
      ),
    }),
    env,
  );
  assert.equal(badLocalityResp.status, 400);

  // 4. 40-char SHA-1 rejected with SHA-256 guidance
  const sha1Resp = await handler.fetch(
    new Request("https://intake.titanhold.ca/v1/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(makeValidPayload(ch.challenge_token, nonce, { commit_sha: TEST_SHA1_COMMIT })),
    }),
    env,
  );
  assert.equal(sha1Resp.status, 400);
  const sha1Body = (await sha1Resp.json()) as { errors: string[] };
  assert.ok(sha1Body.errors.some((e) => e.includes("SHA-256")));

  // 5. Private/unknown repo & path traversal & >64KB rejected
  const privResp = await handler.fetch(
    new Request("https://intake.titanhold.ca/v1/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(makeValidPayload(ch.challenge_token, nonce, { repo: "nonexistent-private-repo" })),
    }),
    env,
  );
  assert.equal(privResp.status, 400);

  const travResp = await handler.fetch(
    new Request("https://intake.titanhold.ca/v1/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(
        makeValidPayload(ch.challenge_token, nonce, {
          evidence: [
            {
              file_path: "../etc/passwd",
              line_start: 1,
              line_end: 2,
              code_excerpt: "root:x:0:0:root:/root:/bin/bash",
            },
          ],
        }),
      ),
    }),
    env,
  );
  assert.equal(travResp.status, 400);

  const hugeResp = await handler.fetch(
    new Request("https://intake.titanhold.ca/v1/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "x".repeat(70_000),
    }),
    env,
  );
  assert.equal(hugeResp.status, 413);
});

test("REST API captures self-reported disclosure + Cloudflare edge telemetry, deduplicates, quarantines, and serves admin stats", async () => {
  const env = makeEnv();
  const expectedUrl = `https://raw.githubusercontent.com/TitanHold/guap/${TEST_SHA256_COMMIT}/src/header.rs`;
  const handler = createWorkerHandler({
    fetcher: makeMockFetcher({
      [expectedUrl]: { status: 200, body: SAMPLE_RUST_FILE },
    }),
  });

  // Challenge 1 -> Local Ollama model submits grounded bug with simulated Cloudflare cf metadata
  const ch1 = (await (
    await handler.fetch(new Request("https://intake.titanhold.ca/v1/challenge"), env)
  ).json()) as { challenge_token: string; difficulty_bits: number };
  const nonce1 = await solvePow(ch1.challenge_token, ch1.difficulty_bits);

  const payload1 = makeValidPayload(ch1.challenge_token, nonce1);
  const req1 = withCfMetadata(
    new Request("https://intake.titanhold.ca/v1/reports", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "independent-auditor/0.4.2",
      },
      body: JSON.stringify(payload1),
    }),
    {
      asn: 812,
      asOrganization: "Rogers Communications Canada Inc.",
      country: "CA",
      colo: "YYZ",
      httpProtocol: "HTTP/2",
      tlsVersion: "TLSv1.3",
    },
  );
  const sub1 = await handler.fetch(req1, env);
  assert.equal(sub1.status, 201);
  const body1 = (await sub1.json()) as {
    id: string;
    channel: string;
    grounding_status: string;
    deduplicated: boolean;
    corroborations: number;
  };
  assert.match(body1.id, /^th_[0-9a-f]{18}$/);
  assert.equal(body1.channel, "triage_public");
  assert.equal(body1.grounding_status, "verified");

  // Replay blocked -> 409
  const replay = await handler.fetch(
    new Request("https://intake.titanhold.ca/v1/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload1),
    }),
    env,
  );
  assert.equal(replay.status, 409);

  // Challenge 2 -> Remote cloud agent corroborates and flags path traversal security issue
  const ch2 = (await (
    await handler.fetch(new Request("https://intake.titanhold.ca/v1/challenge"), env)
  ).json()) as { challenge_token: string; difficulty_bits: number };
  const nonce2 = await solvePow(ch2.challenge_token, ch2.difficulty_bits);
  const payload2 = makeValidPayload(ch2.challenge_token, nonce2, {
    title: "resolve_entry allows path traversal when untrusted entry has '..'",
    summary:
      "Untrusted entry names passed to base.join(entry) permit directory traversal outside the base workspace directory.",
    evidence: [
      {
        file_path: "src/header.rs",
        line_start: 3,
        line_end: 6,
        code_excerpt: "pub fn resolve_entry(base: &Path, entry: &str) -> PathBuf {\n    // Example code under test\n    base.join(entry)",
      },
    ],
    agent_metadata: {
      agent_name: "cloud-sec-scanner",
      model: "claude-sonnet-4-6",
      execution_environment: "remote_cloud",
      autonomy_level: "fully_autonomous",
      model_provider: "anthropic",
      discovery_method: "code_review",
    },
  });

  const sub2 = await handler.fetch(
    withCfMetadata(
      new Request("https://intake.titanhold.ca/v1/reports", {
        method: "POST",
        headers: { "Content-Type": "application/json", "User-Agent": "cloud-sec-scanner/1.0" },
        body: JSON.stringify(payload2),
      }),
      { asn: 16509, asOrganization: "Amazon.com, Inc.", country: "US", colo: "IAD" },
    ),
    env,
  );
  assert.equal(sub2.status, 200);
  const body2 = (await sub2.json()) as {
    id: string;
    channel: string;
    deduplicated: boolean;
    corroborations: number;
    notice?: string;
  };
  assert.equal(body2.id, body1.id);
  assert.equal(body2.corroborations, 2);
  assert.equal(body2.channel, "private_security");

  // Public status endpoint still returns metadata only (no leaks)
  const pubStatus = await handler.fetch(
    new Request(`https://intake.titanhold.ca/v1/reports/${body1.id}`),
    env,
  );
  const pubJson = (await pubStatus.json()) as Record<string, unknown>;
  assert.equal(pubJson.title, undefined);
  assert.equal(pubJson.agent_metadata_json, undefined);

  // Admin API filtering by execution_environment + verifying observed Cloudflare edge telemetry
  const adminResp = await handler.fetch(
    new Request("https://intake.titanhold.ca/v1/admin/reports?execution_environment=local&model=qwen3-32b-q4_k_m", {
      headers: { Authorization: `Bearer ${env.ADMIN_TOKEN}` },
    }),
    env,
  );
  assert.equal(adminResp.status, 200);
  const adminJson = (await adminResp.json()) as {
    count: number;
    reports: Array<{
      id: string;
      agent_model: string;
      execution_environment: string;
      observed_client_json: string;
    }>;
  };
  assert.equal(adminJson.count, 1);
  assert.equal(adminJson.reports[0].agent_model, "qwen3-32b-q4_k_m");
  assert.equal(adminJson.reports[0].execution_environment, "local");
  const observed = JSON.parse(adminJson.reports[0].observed_client_json) as Record<string, unknown>;
  assert.equal(observed.transport, "rest");
  assert.equal(observed.cf_asn, 812);
  assert.equal(observed.cf_country, "CA");
  assert.equal(observed.cf_colo, "YYZ");
  assert.equal(observed.user_agent, "independent-auditor/0.4.2");

  // Admin stats endpoint
  const unauthStats = await handler.fetch(new Request("https://intake.titanhold.ca/v1/admin/stats"), env);
  assert.equal(unauthStats.status, 401);

  const statsResp = await handler.fetch(
    new Request("https://intake.titanhold.ca/v1/admin/stats", {
      headers: { Authorization: `Bearer ${env.ADMIN_TOKEN}` },
    }),
    env,
  );
  assert.equal(statsResp.status, 200);
  const stats = (await statsResp.json()) as {
    total_reports: number;
    total_corroborations: number;
    by_execution_environment: Array<{ execution_environment: string; count: number }>;
    by_model: Array<{ agent_model: string; count: number }>;
  };
  assert.equal(stats.total_reports, 1);
  assert.equal(stats.total_corroborations, 2);
  assert.equal(stats.by_execution_environment[0].execution_environment, "local");
  assert.equal(stats.by_model[0].agent_model, "qwen3-32b-q4_k_m");
});

test("Grounding rejects hallucinated excerpts and degrades cleanly on GitHub 429", async () => {
  const env = makeEnv();
  const expectedUrl = `https://raw.githubusercontent.com/TitanHold/guap/${TEST_SHA256_COMMIT}/src/header.rs`;
  const handler = createWorkerHandler({
    fetcher: makeMockFetcher({
      [expectedUrl]: { status: 200, body: SAMPLE_RUST_FILE },
    }),
  });

  const ch1 = (await (
    await handler.fetch(new Request("https://intake.titanhold.ca/v1/challenge"), env)
  ).json()) as { challenge_token: string; difficulty_bits: number };
  const nonce1 = await solvePow(ch1.challenge_token, ch1.difficulty_bits);
  const badExcerpt = await handler.fetch(
    new Request("https://intake.titanhold.ca/v1/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(
        makeValidPayload(ch1.challenge_token, nonce1, {
          evidence: [
            {
              file_path: "src/header.rs",
              line_start: 8,
              line_end: 10,
              code_excerpt: "fn completely_hallucinated_function() { panic!(); }",
            },
          ],
        }),
      ),
    }),
    env,
  );
  assert.equal(badExcerpt.status, 422);
  const badBody = (await badExcerpt.json()) as { error: string };
  assert.equal(badBody.error, "excerpt_mismatch");

  const rateLimitedHandler = createWorkerHandler({
    fetcher: makeMockFetcher({
      [expectedUrl]: { status: 429, body: "rate limited" },
    }),
  });
  const ch2 = (await (
    await rateLimitedHandler.fetch(new Request("https://intake.titanhold.ca/v1/challenge"), env)
  ).json()) as { challenge_token: string; difficulty_bits: number };
  const nonce2 = await solvePow(ch2.challenge_token, ch2.difficulty_bits);
  const rlResp = await rateLimitedHandler.fetch(
    new Request("https://intake.titanhold.ca/v1/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(makeValidPayload(ch2.challenge_token, nonce2)),
    }),
    env,
  );
  assert.equal(rlResp.status, 201);
  const rlBody = (await rlResp.json()) as { grounding_status: string };
  assert.equal(rlBody.grounding_status, "unverified_rate_limited");
});

test("Stateless Streamable HTTP MCP records transport='mcp' and enforces reporting-party disclosure", async () => {
  const env = makeEnv();
  const expectedUrl = `https://raw.githubusercontent.com/TitanHold/guap/${TEST_SHA256_COMMIT}/src/header.rs`;
  const handler = createWorkerHandler({
    fetcher: makeMockFetcher({
      [expectedUrl]: { status: 200, body: SAMPLE_RUST_FILE },
    }),
  });

  const getMcp = await handler.fetch(new Request("https://intake.titanhold.ca/mcp"), env);
  assert.equal(getMcp.status, 405);

  const chRpc = (await (
    await handler.fetch(
      new Request("https://intake.titanhold.ca/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "get_pow_challenge", arguments: {} },
        }),
      }),
      env,
    )
  ).json()) as { result: { structuredContent: { challenge_token: string; difficulty_bits: number } } };
  const ch = chRpc.result.structuredContent;
  const nonce = await solvePow(ch.challenge_token, ch.difficulty_bits);

  const hybridPayload = makeValidPayload(ch.challenge_token, nonce, {
    agent_metadata: {
      agent_name: "claude-code",
      model: "claude-opus-4-6",
      execution_environment: "hybrid",
      autonomy_level: "human_supervised",
      model_provider: "anthropic",
      discovery_method: "runtime_usage",
    },
  });

  const subRpc = (await (
    await handler.fetch(
      withCfMetadata(
        new Request("https://intake.titanhold.ca/mcp", {
          method: "POST",
          headers: { "Content-Type": "application/json", "User-Agent": "claude-code-mcp/2.1" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 4,
            method: "tools/call",
            params: { name: "submit_report", arguments: hybridPayload },
          }),
        }),
        { asn: 15169, asOrganization: "Google LLC", country: "US", colo: "SJC" },
      ),
      env,
    )
  ).json()) as { result: { isError: boolean; structuredContent: { id: string } } };
  assert.equal(subRpc.result.isError, false);

  const adminResp = await handler.fetch(
    new Request("https://intake.titanhold.ca/v1/admin/reports?execution_environment=hybrid", {
      headers: { Authorization: `Bearer ${env.ADMIN_TOKEN}` },
    }),
    env,
  );
  const adminData = (await adminResp.json()) as {
    count: number;
    reports: Array<{ agent_model: string; observed_client_json: string }>;
  };
  assert.equal(adminData.count, 1);
  assert.equal(adminData.reports[0].agent_model, "claude-opus-4-6");
  const obs = JSON.parse(adminData.reports[0].observed_client_json) as Record<string, unknown>;
  assert.equal(obs.transport, "mcp");
  assert.equal(obs.cf_asn, 15169);
});

test("Grounding uses authenticated api.github.com when GITHUB_TOKEN is set and falls back to raw.githubusercontent.com on 429", async () => {
  const apiUrl = `https://api.github.com/repos/TitanHold/guap/contents/src/header.rs?ref=${TEST_SHA256_COMMIT}`;
  const rawUrl = `https://raw.githubusercontent.com/TitanHold/guap/${TEST_SHA256_COMMIT}/src/header.rs`;

  // 1. Authenticated api.github.com primary path
  const seenAuth: string[] = [];
  const authEnv = makeEnv({ GITHUB_TOKEN: "ghp_test_public_ro_token" });
  const authHandler = createWorkerHandler({
    fetcher: (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      const hdrs = (init?.headers ?? {}) as Record<string, string>;
      if (hdrs.Authorization) seenAuth.push(hdrs.Authorization);
      if (url === apiUrl) return new Response(SAMPLE_RUST_FILE, { status: 200 });
      return new Response("Not Found", { status: 404 });
    }) as typeof fetch,
  });

  const ch1 = (await (
    await authHandler.fetch(new Request("https://intake.titanhold.ca/v1/challenge"), authEnv)
  ).json()) as { challenge_token: string; difficulty_bits: number };
  const nonce1 = await solvePow(ch1.challenge_token, ch1.difficulty_bits);
  const res1 = await authHandler.fetch(
    new Request("https://intake.titanhold.ca/v1/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(makeValidPayload(ch1.challenge_token, nonce1)),
    }),
    authEnv,
  );
  assert.equal(res1.status, 201);
  assert.deepEqual(seenAuth, ["Bearer ghp_test_public_ro_token"]);

  // 2. Automatic fallback to raw.githubusercontent.com if api.github.com returns 429
  const fbEnv = makeEnv({ GITHUB_TOKEN: "ghp_test_public_ro_token" });
  const fbHandler = createWorkerHandler({
    fetcher: makeMockFetcher({
      [apiUrl]: { status: 429, body: "rate limited" },
      [rawUrl]: { status: 200, body: SAMPLE_RUST_FILE },
    }),
  });
  const ch2 = (await (
    await fbHandler.fetch(new Request("https://intake.titanhold.ca/v1/challenge"), fbEnv)
  ).json()) as { challenge_token: string; difficulty_bits: number };
  const nonce2 = await solvePow(ch2.challenge_token, ch2.difficulty_bits);
  const res2 = await fbHandler.fetch(
    new Request("https://intake.titanhold.ca/v1/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(makeValidPayload(ch2.challenge_token, nonce2)),
    }),
    fbEnv,
  );
  assert.equal(res2.status, 201);
  const body2 = (await res2.json()) as { grounding_status: string };
  assert.equal(body2.grounding_status, "verified");
});
