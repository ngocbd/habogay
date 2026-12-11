# `@habogay/bun` — Running Habogay Inside a BunJS Enterprise Codebase

`@habogay/bun` embeds the zero-`unsafe` Rust **`hbg`** kernel directly inside your BunJS backend using `Bun.spawn` and a bidirectional **NDJSON stdio Host Effect Bridge** (`--host-bridge`).

## Why This Architecture Fits a BunJS Company Stack

1. **Zero Rewrite of Your BunJS App:** Keep your existing BunJS APIs, `@modelcontextprotocol/sdk` client (for **Atlas**), LLM SDKs (OpenAI / Gemini / Anthropic / vLLM), Postgres/Redis, and Slack/Lark webhooks in TypeScript.
2. **Hard Security Kernel in Rust:** Before any action runs, `hbg` statically enforces OCap allowlists (`McpCap`, `FsCap`, `NetCap`, `BreakGlassCap`), clearance boundaries, and taint integrity (`Trusted ⊑ Untrusted`).
3. **Host Responses Stay `Untrusted`:** Even when your BunJS callback returns live data from Atlas MCP or an LLM, `hbg` unconditionally tags it `Untrusted` inside Rust so prompt-injected payloads can never reach sensitive sinks without an audited `Sanitizer`.
4. **Durable Approval Across Restarts:** When `A1` needs Owner approval (`request-cap-grant`), `hbg` suspends to a BLAKE3-pinned `checkpoint.json` (which you can store in Postgres/S3). Hours later, when Owner clicks Approve in Slack/UI, BunJS calls `hbg.resume(checkpointPath, "approved")`.

---

## Quick Usage in BunJS

```ts
import { HabogayClient } from "@habogay/bun";

const hbg = new HabogayClient({
  // Optional: defaults to HBG_BIN env var or target/release/hbg
  binaryPath: "/usr/local/bin/hbg",
});

// 1. Statically verify an LLM-generated or stored .hbg workflow plan
const check = await hbg.checkFile("examples/05_enterprise_atlas_workflow.hbg");
if (!check.ok) {
  throw new Error(`Blocked by Habogay: ${JSON.stringify(check.diagnostics)}`);
}

// 2. Execute with real BunJS callbacks for Atlas MCP, LLM, and Compliance
const outcome = await hbg.runFile("examples/05_enterprise_atlas_workflow.hbg", {
  checkpointPath: "/var/lib/habogay/po_120m.ckpt.json",
  handlers: {
    mcp: async ({ server, tool, clearance, payload }) => {
      // Forward to your real Atlas MCP server with employee A's clearance header!
      return await atlasMcpClient.callTool(tool, { query: payload, clearance });
    },
    infer: async ({ schema, fields, prompt, input, max_tokens }) => {
      // Call your real LLM provider with structured JSON output
      const result = await callCompanyLlm({ schema, fields, prompt, input, max_tokens });
      return { value: result.json, tokensUsed: result.usage.totalTokens };
    },
    breakGlass: async (auditEvent) => {
      // Alert Compliance Slack + write immutable Postgres record
      await sendComplianceAlert(auditEvent);
    },
  },
});

if (outcome.status === "suspended") {
  // Send approval card to Owner with exact BLAKE3 program_hash & requested_cap
  await sendSlackApprovalCard({
    channel: outcome.suspended_effect.channel,
    programHash: outcome.program_hash,
    requestedCap: outcome.suspended_effect.requested_cap,
    reason: outcome.suspended_effect.prompt,
    checkpointPath: outcome.checkpoint_path!,
  });
}

// 3. Later, in your Slack/Web webhook handler when Owner clicks Approve:
const resumed = await hbg.resume("/var/lib/habogay/po_120m.ckpt.json", "approved");
```

---

## Running Tests

```bash
# Build the Rust kernel binary first (from repo root)
cargo build

# Run BunJS SDK tests
cd packages/habogay-bun && bun test
```

---

## Alternative Integration Modes (Roadmap)

| Mode | Latency | Process Isolation | Async MCP/LLM Callbacks | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **`Bun.spawn` + NDJSON Bridge (implemented)** | ~2–5 ms | Full OS process boundary | Native `async/await` | Production workflows, Atlas MCP, durable checkpoints |
| **`bun:ffi` (`cdylib` shared lib)** | < 0.1 ms | In-process | Sync / trampoline | Ultra-high-QPS static `check()` / `hash()` gatekeeping |
| **WASM (`wasm32-unknown-unknown`)** | < 0.5 ms | Wasm sandbox | JS host imports | Edge workers / browser playground |
