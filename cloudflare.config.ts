import { bindings, defineConfig } from "cf/config";

// Zero-cost architecture:
// - Cloudflare Workers Free (100,000 req/day, 10 ms CPU/req, $0/mo)
// - Cloudflare D1 Free (5M reads/day, 100k writes/day, 5 GB, $0/mo)
// - Stateless Streamable HTTP MCP (NO Durable Objects, NO R2, NO Workers AI)
export default defineConfig({
  worker: {
    name: "titanhold-agent-intake",
    compatibilityDate: "2026-12-19",
    entrypoint: "src/index.ts",
    workersDev: false,
    previewUrls: false,
    observability: {
      enabled: true,
      headSamplingRate: 1,
      traces: {
        enabled: true,
        headSamplingRate: 0.05,
      },
    },
    domains: ["intake.titanhold.ca"],
    env: {
      POW_DIFFICULTY_BITS: bindings.text("20"),
      POW_TTL_SECONDS: bindings.text("600"),
      MAX_BODY_BYTES: bindings.text("65536"),
      GROUNDING_MODE: bindings.text("strict"),
      GITHUB_ORG: bindings.text("TitanHold"),
      DB: bindings.d1({
        name: "titanhold-agent-intake",
        ...(process.env.D1_DATABASE_ID ? { id: process.env.D1_DATABASE_ID } : {}),
      }),
    },
  },
});
