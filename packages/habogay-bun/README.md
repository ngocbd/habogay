# `@habogay/bun` — Running Habogay Inside a BunJS Enterprise Codebase

`@habogay/bun` embeds the zero-`unsafe` Rust **`hbg`** kernel directly inside your BunJS backend using `Bun.spawn` and a bidirectional **NDJSON stdio Host Effect Bridge** (`--host-bridge`).

It provides four production building blocks for TypeScript/BunJS teams:
1. **[`HabogayClient`](./src/index.ts)** — `checkSource`, `hashSource`, `runWithStore`, `resumeFromStore` with live async callbacks for Atlas MCP, LLM `Infer`, and Compliance `BreakGlass`.
2. **[`WorkflowBuilder`](./src/builder.ts)** — fluent TypeScript builder that compiles directly to canonical `.hbg` S-expressions (no hand-writing S-expressions required).
3. **[`injectCapabilities` & `authorityFromIamPrincipal`](./src/iam.ts)** — forces backend IAM/JWT capabilities onto any untrusted/LLM-generated `.hbg` plan before `hbg check` (preventing agents from granting themselves extra tools or higher clearance).
4. **[`CheckpointStore` (`InMemoryCheckpointStore` & `SqliteCheckpointStore`)](./src/checkpoint_store.ts)** — stateless durable checkpoints backed by Memory, Bun's native `bun:sqlite`, or a 3-method adapter over Postgres / Redis / S3.

---

## 1. Authoring Workflows in TypeScript (`WorkflowBuilder`)

```ts
import { Cap, defineWorkflow, Expr, HabogayClient } from "@habogay/bun";

const hbg = new HabogayClient();

const source = defineWorkflow("po_approval_agent")
  .schema("PolicyCheck", { decision: "Str", summary: "Str" })
  .cap("atlas", Cap.mcp("atlas", ["policy.query"], "dept-a"))
  .cap("llm", Cap.llm(512))
  .cap("dept-fs", Cap.fs("/tmp/out/dept-a", "rw"))
  .stepMcpCall("rules", "atlas", "policy.query", "Check PO < 50M VND rule")
  .stepInfer("verdict", "llm", "PolicyCheck", "Summarize policy", Expr.ref("rules"))
  .stepGet("raw-sum", "verdict", "summary")
  .stepSanitize("clean-sum", "strict-text", Expr.ref("raw-sum"))
  .stepFsWrite("done", "dept-fs", "/tmp/out/dept-a/po.txt", Expr.ref("clean-sum"))
  .returns("Str@Trusted", Expr.str("PO_CREATED"))
  .build();

const check = await hbg.checkSource(source);
if (!check.ok) throw new Error(JSON.stringify(check.diagnostics));
```

---

## 2. Securing LLM-Generated Plans with Corporate IAM (`injectCapabilities`)

Never let an LLM agent declare its own `(caps ...)`. Always overwrite them from your verified JWT / IAM user record before calling `hbg.checkSource(...)`:

```ts
import {
  authorityFromIamPrincipal,
  HabogayClient,
  injectCapabilities,
} from "@habogay/bun";

const hbg = new HabogayClient();

// Derived strictly from your BunJS auth middleware / IAM database
const authority = authorityFromIamPrincipal({
  userId: currentUser.id,
  department: currentUser.department,
  clearance: currentUser.clearance,          // e.g. "dept-a"
  atlasTools: ["policy.query", "org.lookup"],
  workspaceDir: `/var/data/${currentUser.department}`,
  llmMaxTokens: 1024,
  ownerApprovalChannel: `owner-${currentUser.department}`,
});

// Even if an LLM tried to sneak `(McpCap :tools ("hr.salaries") :clearance "executive")`,
// `injectCapabilities` strips & replaces `(caps ...)` and `(eff ...)` with `authority`.
const sealedPlan = injectCapabilities(llmGeneratedHbg, { authority });

const report = await hbg.checkSource(sealedPlan);
if (!report.ok) {
  // Statically rejected with E_CAP_SCOPE_VIOLATION / E_TAINT_SINK_VIOLATION
  return Response.json({ error: report.diagnostics }, { status: 403 });
}
```

---

## 3. Stateless Durable Approvals with DB Checkpoints (`SqliteCheckpointStore` / Postgres)

```ts
import {
  HabogayClient,
  SqliteCheckpointStore, // or InMemoryCheckpointStore / custom Postgres CheckpointStore
} from "@habogay/bun";

const hbg = new HabogayClient();
const store = new SqliteCheckpointStore("./data/habogay_checkpoints.sqlite");

// Request 1 (Pod A): runs until `request-cap-grant`, persists BLAKE3-sealed checkpoint in DB
const { outcome, checkpointId } = await hbg.runWithStore(sealedPlan, {
  store,
  handlers: {
    mcp: async ({ tool, clearance, payload }) =>
      atlasMcpClient.callTool(tool, { query: payload, clearance }),
    infer: async ({ schema, fields, prompt, input, max_tokens }) =>
      callCompanyLlm({ schema, fields, prompt, input, max_tokens }),
    breakGlass: async (auditEvent) =>
      sendComplianceAlert(auditEvent),
  },
});

if (outcome.status === "suspended" && checkpointId) {
  await sendOwnerSlackApproval({
    checkpointId,
    channel: outcome.suspended_effect.channel,
    requestedCap: outcome.suspended_effect.requested_cap,
    programHash: outcome.program_hash,
    reason: outcome.suspended_effect.prompt,
  });
}

// Request 2 (Pod B, hours later when Owner clicks Approve on Slack):
const resumed = await hbg.resumeFromStore(store, checkpointId!, "approved");
```

To use **Postgres / Drizzle / Prisma / Redis**, simply implement the 3-method [`CheckpointStore`](./src/checkpoint_store.ts) interface (`save`, `load`, `markStatus`) storing `record.rawJson` verbatim in a `TEXT` or `JSONB` column (Rust `hbg` automatically re-verifies the BLAKE3 digest on resume to detect DB tampering!).

---

## Running Tests

```bash
# From repo root
cargo build
cd packages/habogay-bun && bun test
```

Latest verification: **8 / 8 passed (54 assertions)**.
