import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  type BreakGlassAuditEvent,
  HabogayClient,
  type InferEffectRequest,
  type McpEffectRequest,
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

    // 1. Run enterprise workflow with live async BunJS handlers for Atlas MCP & LLM
    const suspended = await hbg.runFile(example("05_enterprise_atlas_workflow.hbg"), {
      checkpointPath: ckptPath,
      handlers: {
        mcp: async (req) => {
          mcpCalls.push(req);
          // Even if Atlas returns text containing shell injection chars (`;`),
          // the Rust `hbg` kernel forces Untrusted taint + Sanitizer strips them!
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

    // 2. Resume with Owner APPROVAL -> mints one-shot FsCap and executes Action X
    const completed = await hbg.resume(ckptPath, "approved");
    expect(completed.status).toBe("completed");
    if (completed.status !== "completed") throw new Error("expected completed");
    expect(completed.value.kind).toEqual({ Str: "ACTION_X_EXECUTED_WITH_JIT_CAP" });
    expect(completed.value.taint).toBe("Trusted");

    // Verify file was written AND `;` from untrusted LLM/MCP output was stripped by Sanitizer!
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
