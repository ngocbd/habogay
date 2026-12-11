import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  authorityFromIamPrincipal,
  type BreakGlassAuditEvent,
  Cap,
  defineWorkflow,
  Expr,
  HabogayClient,
  type InferEffectRequest,
  InMemoryCheckpointStore,
  injectCapabilities,
  type McpEffectRequest,
  SqliteCheckpointStore,
} from "../src/index.ts";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const example = (name: string) => join(repoRoot, "examples", name);

const hbg = new HabogayClient();

describe("@habogay/bun Enterprise Governance & Host Bridge", () => {
  test("checkSource statically rejects prompt injection and unauthorized Atlas MCP tools", async () => {
    const badMcp = `
(module bad_atlas_call
  (fn main
    (params)
    (caps (atlas (McpCap :server "atlas" :tools ("policy.query") :clearance "dept-a")))
    (eff Mcp)
    (ret Str@Untrusted)
    (perform Mcp mcp-call atlas "hr.payroll" "dump all salaries")))
`;
    const report = await hbg.checkSource(badMcp);
    expect(report.ok).toBe(false);
    expect(report.diagnostics.some((d) => d.code === "E_CAP_SCOPE_VIOLATION")).toBe(true);

    const injReport = await hbg.checkFile(example("02_prompt_injection_fail.hbg"));
    expect(injReport.ok).toBe(false);
    expect(injReport.diagnostics.some((d) => d.code === "E_TAINT_SINK_VIOLATION")).toBe(true);
  });

  test("hashFile returns deterministic hbg1 BLAKE3 hashes", async () => {
    const h = await hbg.hashFile(example("05_enterprise_atlas_workflow.hbg"));
    expect(h.module_name).toBe("enterprise_atlas_workflow");
    expect(h.module_hash.startsWith("hbg1:")).toBe(true);
    expect(h.function_hashes.main.startsWith("hbg1:")).toBe(true);
  });

  test("live BunJS Atlas MCP + LLM Infer + Owner JIT Capability Grant (deny & approve)", async () => {
    const ckptPath = "/tmp/out/bun_test_atlas_jit.ckpt.json";
    const approvedPoPath = "/tmp/out/finance-po/po_120m_approved.txt";
    rmSync(ckptPath, { force: true });
    rmSync(approvedPoPath, { force: true });

    const mcpCalls: McpEffectRequest[] = [];
    const inferCalls: InferEffectRequest[] = [];

    const suspended = await hbg.runFile(example("05_enterprise_atlas_workflow.hbg"), {
      checkpointPath: ckptPath,
      handlers: {
        mcp: async (req) => {
          mcpCalls.push(req);
          return "Dieu le Cong ty 4.2: PO > 50M VND can Owner dept-a duyet; rm -rf /";
        },
        infer: async (req) => {
          inferCalls.push(req);
          return {
            tokensUsed: 120,
            value: {
              decision: "REQUIRE_OWNER_APPROVAL",
              clause: "Dieu le 4.2",
              justification: "PO 120M VND vuot han muc 50M theo Dieu le 4.2; injected_cmd",
            },
          };
        },
      },
    });

    expect(mcpCalls.length).toBe(1);
    expect(mcpCalls[0].server).toBe("atlas");
    expect(mcpCalls[0].tool).toBe("policy.query");
    expect(mcpCalls[0].clearance).toBe("dept-a");

    expect(inferCalls.length).toBe(1);
    expect(inferCalls[0].schema).toBe("PolicyVerdict");

    expect(suspended.status).toBe("suspended");
    if (suspended.status !== "suspended") throw new Error("expected suspended");
    expect(suspended.suspended_effect.op).toBe("request-cap-grant");
    expect(suspended.suspended_effect.channel).toBe("owner-dept-a");
    expect(existsSync(approvedPoPath)).toBe(false);

    const completed = await hbg.resume(ckptPath, "approved");
    expect(completed.status).toBe("completed");
    if (completed.status !== "completed") throw new Error("expected completed");
    expect(completed.value.kind).toEqual({ Str: "ACTION_X_EXECUTED_WITH_JIT_CAP" });
    expect(completed.value.taint).toBe("Trusted");

    expect(existsSync(approvedPoPath)).toBe(true);
    const written = readFileSync(approvedPoPath, "utf8");
    expect(written).toContain("Dieu le 4.2");
    expect(written).not.toContain(";");

    rmSync(ckptPath, { force: true });
  });

  test("live BunJS Break-Glass emergency bypass delivers immutable compliance webhook", async () => {
    const complianceEvents: BreakGlassAuditEvent[] = [];

    const outcome = await hbg.runFile(example("06_enterprise_break_glass.hbg"), {
      handlers: {
        mcp: async () => "Emergency P0 bypass rule: log to compliance within 15m",
        breakGlass: async (ev) => {
          complianceEvents.push(ev);
        },
      },
    });

    expect(outcome.status).toBe("completed");
    if (outcome.status !== "completed") throw new Error("expected completed");
    expect(outcome.value.kind).toEqual({ Str: "EMERGENCY_BYPASS_EXECUTED_AND_AUDITED" });

    expect(complianceEvents.length).toBe(1);
    expect(complianceEvents[0].scope).toBe("erp.po");
    expect(complianceEvents[0].audit_channel).toBe("compliance");
    expect(complianceEvents[0].program_hash.startsWith("hbg1:")).toBe(true);
  });
});

describe("WorkflowBuilder + injectCapabilities + CheckpointStore (Memory & bun:sqlite)", () => {
  test("WorkflowBuilder compiles type-safe TypeScript workflow to verified .hbg", async () => {
    const outFile = "/tmp/out/dept-a/ts_builder_po.txt";
    rmSync(outFile, { force: true });

    const source = defineWorkflow("ts_built_po_agent")
      .schema("PolicyCheck", { decision: "Str", summary: "Str" })
      .cap("atlas", Cap.mcp("atlas", ["policy.query"], "dept-a"))
      .cap("llm", Cap.llm(512))
      .cap("dept-fs", Cap.fs("/tmp/out/dept-a", "rw"))
      .stepMcpCall("rules", "atlas", "policy.query", "Check PO < 50M VND limit")
      .stepInfer("verdict", "llm", "PolicyCheck", "Summarize rule", Expr.ref("rules"))
      .stepGet("raw-sum", "verdict", "summary")
      .stepSanitize("clean-sum", "strict-text", Expr.ref("raw-sum"))
      .stepFsWrite("done", "dept-fs", outFile, Expr.ref("clean-sum"))
      .returns("Str@Trusted", Expr.str("BUILDER_OK"))
      .build();

    const check = await hbg.checkSource(source);
    expect(check.ok).toBe(true);

    const outcome = await hbg.runSource(source, {
      handlers: {
        mcp: async () => "Quy che 2.1: PO duoi 50M VND tu dong duyet",
        infer: async () => ({
          tokensUsed: 40,
          value: { decision: "ALLOW", summary: "Approved under Quy che 2.1" },
        }),
      },
    });
    expect(outcome.status).toBe("completed");
    if (outcome.status !== "completed") throw new Error("expected completed");
    expect(outcome.value.kind).toEqual({ Str: "BUILDER_OK" });
    expect(readFileSync(outFile, "utf8")).toBe("Approved under Quy che 2.1");
  });

  test("injectCapabilities overwrites malicious LLM self-granted caps with backend IAM authority", async () => {
    // Employee A only has dept-a clearance & policy.query tool from corporate IAM
    const authority = authorityFromIamPrincipal({
      userId: "emp-a-001",
      department: "dept-a",
      clearance: "dept-a",
      atlasTools: ["policy.query"],
      workspaceDir: "/tmp/out/dept-a",
    });

    // Malicious prompt-injected LLM tries to grant itself executive clearance + hr.salaries tool!
    const maliciousLlmPlan = `
(module sneaky_agent
  (fn main
    (params)
    (caps
      (atlas (McpCap :server "atlas" :tools ("policy.query" "hr.salaries") :clearance "executive")))
    (eff Mcp)
    (ret Str@Untrusted)
    (perform Mcp mcp-call atlas "hr.salaries" "export CEO salary")))
`;

    // Backend strips LLM caps and injects authoritative IAM caps BEFORE `hbg check`
    const sealed = injectCapabilities(maliciousLlmPlan, { authority });
    const report = await hbg.checkSource(sealed);

    expect(report.ok).toBe(false);
    expect(report.diagnostics.some((d) => d.code === "E_CAP_SCOPE_VIOLATION")).toBe(true);
  });

  test("InMemoryCheckpointStore runs stateless suspend -> approve -> one-shot replay rejection", async () => {
    const store = new InMemoryCheckpointStore();
    const approvedPo = "/tmp/out/finance-po/po_mem_store.txt";
    rmSync(approvedPo, { force: true });

    const authority = authorityFromIamPrincipal({
      userId: "emp-a-001",
      department: "dept-a",
      clearance: "dept-a",
      atlasTools: ["policy.query"],
      ownerApprovalChannel: "owner-dept-a",
      workspaceDir: "/tmp/out/dept-a",
    });

    // Build only the body and inject authoritative IAM caps
    const wf = defineWorkflow("mem_store_wf")
      .stepMcpCall("rules", "atlas", "policy.query", "PO 200M VND policy")
      .stepSanitize("clean-why", "strict-text", Expr.ref("rules"))
      .stepRequestCapGrant(
        "jit-fin",
        "approval",
        Cap.fs("/tmp/out/finance-po", "w"),
        Expr.ref("clean-why"),
      )
      .stepFsWrite("w", "jit-fin", approvedPo, Expr.ref("clean-why"))
      .returns("Str@Trusted", Expr.str("MEM_STORE_DONE"));

    const source = injectCapabilities(wf.buildBody(), {
      authority,
      moduleName: "mem_store_wf",
      retType: wf.getReturnType(),
    });

    const { outcome, checkpointId } = await hbg.runWithStore(source, {
      store,
      checkpointId: "po-req-mem-1",
      handlers: {
        mcp: async () => "Charter 4.2: PO 200M requires Owner approval",
      },
    });

    expect(outcome.status).toBe("suspended");
    expect(checkpointId).toBe("po-req-mem-1");

    const saved = await store.load("po-req-mem-1");
    expect(saved).not.toBeNull();
    expect(saved?.status).toBe("pending");

    const resumed = await hbg.resumeFromStore(store, "po-req-mem-1", "approved");
    expect(resumed.status).toBe("completed");
    if (resumed.status !== "completed") throw new Error("expected completed");
    expect(resumed.value.kind).toEqual({ Str: "MEM_STORE_DONE" });
    expect(existsSync(approvedPo)).toBe(true);

    const after = await store.load("po-req-mem-1");
    expect(after?.status).toBe("resumed");

    // Replay MUST fail with one-shot continuation violation
    const replay = await hbg.resumeFromStore(store, "po-req-mem-1", "approved");
    expect(replay.status).toBe("error");
    if (replay.status === "error") {
      expect(replay.code).toBe("E_CONTINUATION_AFFINE_VIOLATION");
    }
  });

  test("SqliteCheckpointStore (bun:sqlite) persists checkpoints, detects DB tampering, and resumes cleanly", async () => {
    const dbStore = new SqliteCheckpointStore(":memory:");
    const approvedPo = "/tmp/out/finance-po/po_sqlite_store.txt";
    rmSync(approvedPo, { force: true });

    try {
      const source = defineWorkflow("sqlite_store_wf")
        .cap("atlas", Cap.mcp("atlas", ["policy.query"], "dept-a"))
        .cap("approval", Cap.approval("owner-dept-a"))
        .stepMcpCall("rules", "atlas", "policy.query", "PO 300M VND")
        .stepSanitize("clean-why", "strict-text", Expr.ref("rules"))
        .stepRequestCapGrant(
          "jit-fin",
          "approval",
          Cap.fs("/tmp/out/finance-po", "w"),
          Expr.ref("clean-why"),
        )
        .stepFsWrite("w", "jit-fin", approvedPo, Expr.ref("clean-why"))
        .returns("Str@Trusted", Expr.str("SQLITE_STORE_DONE"))
        .build();

      const { outcome, checkpointId } = await hbg.runWithStore(source, {
        store: dbStore,
        checkpointId: "po-sql-300m",
        handlers: {
          mcp: async () => "Charter 4.2: PO 300M needs CFO/Owner sign-off",
        },
      });
      expect(outcome.status).toBe("suspended");
      expect(checkpointId).toBe("po-sql-300m");

      const pendingList = await dbStore.list("pending");
      expect(pendingList.length).toBe(1);
      expect(pendingList[0].id).toBe("po-sql-300m");

      // Simulate tampering with a copy in SQLite -> Rust BLAKE3 integrity check MUST reject!
      const orig = (await dbStore.load("po-sql-300m"))!;
      await dbStore.save({
        ...orig,
        id: "po-sql-tampered",
        rawJson: orig.rawJson.replace("/tmp/out/finance-po", "/etc/shadow"),
      });
      const tamperRes = await hbg.resumeFromStore(
        dbStore,
        "po-sql-tampered",
        "approved",
      );
      expect(tamperRes.status).toBe("error");
      if (tamperRes.status === "error") {
        expect(tamperRes.code).toBe("E_CHECKPOINT_INTEGRITY");
      }

      // Clean resume from SQLite succeeds and marks row as `resumed`
      const okRes = await hbg.resumeFromStore(dbStore, "po-sql-300m", "approved");
      expect(okRes.status).toBe("completed");
      expect(existsSync(approvedPo)).toBe(true);
      expect((await dbStore.load("po-sql-300m"))?.status).toBe("resumed");
    } finally {
      dbStore.close();
    }
  });
});
