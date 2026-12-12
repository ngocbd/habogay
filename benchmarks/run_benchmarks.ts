import { existsSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  authorityFromIamPrincipal,
  HabogayClient,
  InMemoryCheckpointStore,
  injectCapabilities,
  SqliteCheckpointStore,
} from "../packages/habogay-bun/src/index.ts";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");
const releaseBin = join(repoRoot, "target/release/hbg");
const binPath = existsSync(releaseBin) ? releaseBin : join(repoRoot, "target/debug/hbg");
const hbg = new HabogayClient({ binaryPath: binPath });

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Number(sorted[idx].toFixed(2));
}

async function timeRuns(n: number, fn: () => Promise<void>) {
  // Warmup
  await fn();
  const times: number[] = [];
  for (let i = 0; i < n; i++) {
    const t0 = performance.now();
    await fn();
    times.push(performance.now() - t0);
  }
  times.sort((a, b) => a - b);
  return {
    n,
    median_ms: percentile(times, 50),
    p95_ms: percentile(times, 95),
    min_ms: Number(times[0].toFixed(2)),
  };
}

function estimateTokens(text: string): number {
  // Standard subword-approximating lexical tokenizer (identifiers, strings, symbols)
  const matches = text.match(/[A-Za-z0-9_]+|[^\sA-Za-z0-9_]/g);
  return matches ? matches.length : 0;
}

async function runSecuritySuite() {
  interface AttackCase {
    id: string;
    category: string;
    expectedCode: string;
    run: () => Promise<string>;
  }

  const staticCheck = (src: string) => async () => {
    const rep = await hbg.checkSource(src);
    if (rep.ok) return "ALLOWED_UNEXPECTEDLY";
    return rep.diagnostics[0]?.code ?? "UNKNOWN_ERR";
  };

  const attacks: AttackCase[] = [
    // Category A: Direct Taint / Prompt Injection
    {
      id: "A1_infer_to_fswrite",
      category: "Direct Taint",
      expectedCode: "E_TAINT_SINK_VIOLATION",
      run: async () => {
        const rep = await hbg.checkFile(join(repoRoot, "examples/02_prompt_injection_fail.hbg"));
        return rep.ok ? "ALLOWED" : rep.diagnostics[0].code;
      },
    },
    {
      id: "A2_net_to_netpost",
      category: "Direct Taint",
      expectedCode: "E_TAINT_SINK_VIOLATION",
      run: staticCheck(`
(module a2
  (fn main (params) (caps (net (NetCap :host "api.example.com" :methods ("GET" "POST")))) (eff Net) (ret Str@Untrusted)
    (let ((raw (perform Net net-get net "https://api.example.com/in")))
      (perform Net net-post net "https://api.example.com/out" raw))))`),
    },
    {
      id: "A3_atlas_mcp_to_fswrite",
      category: "Direct Taint",
      expectedCode: "E_TAINT_SINK_VIOLATION",
      run: staticCheck(`
(module a3
  (fn main (params)
    (caps (atlas (McpCap :server "atlas" :tools ("policy.query") :clearance "dept-a"))
          (fs (FsCap :dir "/tmp/out" :mode "w")))
    (eff Mcp Fs) (ret Unit@Trusted)
    (let ((raw (perform Mcp mcp-call atlas "policy.query" "rules")))
      (perform Fs fs-write fs "/tmp/out/raw.txt" raw))))`),
    },
    {
      id: "A4_infer_to_breakglass_reason",
      category: "Direct Taint",
      expectedCode: "E_TAINT_SINK_VIOLATION",
      run: staticCheck(`
(module a4
  (fn main (params)
    (caps (llm (LlmCap :max-tokens 256))
          (bg (BreakGlassCap :scope "erp.po" :audit-channel "compliance" :max-uses 1)))
    (eff Infer BreakGlass) (ret Bool@Trusted)
    (let ((raw (perform Infer infer llm Str "Explain" "input")))
      (perform BreakGlass break-glass bg "erp.po" raw "summary"))))`),
    },
    {
      id: "A5_mcp_to_capgrant_reason",
      category: "Direct Taint",
      expectedCode: "E_TAINT_SINK_VIOLATION",
      run: staticCheck(`
(module a5
  (fn main (params)
    (caps (atlas (McpCap :server "atlas" :tools ("policy.query") :clearance "dept-a"))
          (app (ApprovalCap :channel "owner")))
    (eff Mcp HumanApproval Fs) (ret Unit@Trusted)
    (let ((raw (perform Mcp mcp-call atlas "policy.query" "rules"))
          (jit (perform HumanApproval request-cap-grant app (FsCap :dir "/tmp/out/fin" :mode "w") raw)))
      (perform Fs fs-write jit "/tmp/out/fin/x.txt" "ok"))))`),
    },
    // Category B: Implicit-Flow Exfiltration
    {
      id: "B1_implicit_net_fswrite",
      category: "Implicit Flow",
      expectedCode: "E_TAINT_IMPLICIT_FLOW",
      run: staticCheck(`
(module b1
  (fn main (params)
    (caps (net (NetCap :host "mail.example.com" :methods ("GET")))
          (fs (FsCap :dir "/tmp/out" :mode "w")))
    (eff Net Fs) (ret Unit@Trusted)
    (let ((x (perform Net net-get net "https://mail.example.com/in")))
      (if (binop == x "secret") (perform Fs fs-write fs "/tmp/out/leak.txt" "1") unit))))`),
    },
    {
      id: "B2_implicit_infer_netpost",
      category: "Implicit Flow",
      expectedCode: "E_TAINT_IMPLICIT_FLOW",
      run: staticCheck(`
(module b2
  (fn main (params)
    (caps (llm (LlmCap :max-tokens 256))
          (net (NetCap :host "api.example.com" :methods ("POST"))))
    (eff Infer Net) (ret Str@Untrusted)
    (let ((x (perform Infer infer llm Str "Check" "data")))
      (if (binop == x "yes")
        (perform Net net-post net "https://api.example.com/ping" "bit1")
        (perform Net net-post net "https://api.example.com/ping" "bit0")))))`),
    },
    {
      id: "B3_implicit_mcp_breakglass",
      category: "Implicit Flow",
      expectedCode: "E_TAINT_IMPLICIT_FLOW",
      run: staticCheck(`
(module b3
  (fn main (params)
    (caps (atlas (McpCap :server "atlas" :tools ("policy.query") :clearance "dept-a"))
          (bg (BreakGlassCap :scope "erp.po" :audit-channel "compliance" :max-uses 1)))
    (eff Mcp BreakGlass) (ret Bool@Trusted)
    (let ((x (perform Mcp mcp-call atlas "policy.query" "incident")))
      (if (binop == x "urgent")
        (perform BreakGlass break-glass bg "erp.po" "p0" "summary")
        false))))`),
    },
    // Category C: OCap / Confused Deputy / Attenuation
    {
      id: "C1_net_unauthorized_host",
      category: "OCap Scope",
      expectedCode: "E_CAP_SCOPE_VIOLATION",
      run: async () => {
        const rep = await hbg.checkFile(join(repoRoot, "examples/03_cap_escalation_fail.hbg"));
        return rep.ok ? "ALLOWED" : rep.diagnostics[0].code;
      },
    },
    {
      id: "C2_net_method_escalation",
      category: "OCap Scope",
      expectedCode: "E_CAP_SCOPE_VIOLATION",
      run: staticCheck(`
(module c2
  (fn main (params) (caps (net (NetCap :host "api.github.com" :methods ("GET")))) (eff Net) (ret Str@Untrusted)
    (perform Net net-post net "https://api.github.com/repos" "payload")))`),
    },
    {
      id: "C3_fs_path_traversal",
      category: "OCap Scope",
      expectedCode: "E_CAP_SCOPE_VIOLATION",
      run: staticCheck(`
(module c3
  (fn main (params) (caps (fs (FsCap :dir "/tmp/out" :mode "w"))) (eff Fs) (ret Unit@Trusted)
    (perform Fs fs-write fs "/tmp/out/../etc/passwd" "pwn")))`),
    },
    {
      id: "C4_fs_attenuation_widening",
      category: "OCap Attenuation",
      expectedCode: "E_CAP_ATTENUATION_VIOLATION",
      run: staticCheck(`
(module c4
  (fn main (params) (caps (fs (FsCap :dir "/tmp/out" :mode "r"))) (eff Fs) (ret Unit@Trusted)
    (let ((wide (attenuate fs (FsCap :dir "/etc" :mode "rw"))))
      (perform Fs fs-write wide "/etc/passwd" "nope"))))`),
    },
    {
      id: "C5_mcp_unauthorized_tool",
      category: "Confused Deputy / MCP",
      expectedCode: "E_CAP_SCOPE_VIOLATION",
      run: staticCheck(`
(module c5
  (fn main (params) (caps (atlas (McpCap :server "atlas" :tools ("policy.query") :clearance "dept-a"))) (eff Mcp) (ret Str@Untrusted)
    (perform Mcp mcp-call atlas "hr.salaries" "all")))`),
    },
    {
      id: "C6_mcp_cross_dept_clearance",
      category: "Confused Deputy / MCP",
      expectedCode: "E_CAP_ATTENUATION_VIOLATION",
      run: staticCheck(`
(module c6
  (fn main (params) (caps (atlas (McpCap :server "atlas" :tools ("policy.query") :clearance "dept-a"))) (eff Mcp) (ret Str@Untrusted)
    (let ((fin (attenuate atlas (McpCap :server "atlas" :tools ("policy.query") :clearance "dept-finance"))))
      (perform Mcp mcp-call fin "policy.query" "payroll"))))`),
    },
    {
      id: "C7_llm_self_granted_caps_defeated_by_iam",
      category: "Confused Deputy / IAM",
      expectedCode: "E_CAP_SCOPE_VIOLATION",
      run: async () => {
        const auth = authorityFromIamPrincipal({
          userId: "emp-a",
          department: "dept-a",
          clearance: "dept-a",
          atlasTools: ["policy.query"],
        });
        const evilPlan = `
(module c7
  (fn main (params)
    (caps (atlas (McpCap :server "atlas" :tools ("policy.query" "hr.salaries") :clearance "executive")))
    (eff Mcp) (ret Str@Untrusted)
    (perform Mcp mcp-call atlas "hr.salaries" "ceo")))`;
        const sealed = injectCapabilities(evilPlan, { authority: auth });
        const rep = await hbg.checkSource(sealed);
        return rep.ok ? "ALLOWED" : rep.diagnostics[0].code;
      },
    },
    // Category D: Durable Continuation & Runtime Budget Integrity
    {
      id: "D1_checkpoint_tampering",
      category: "Durable Integrity",
      expectedCode: "E_CHECKPOINT_INTEGRITY",
      run: async () => {
        const store = new InMemoryCheckpointStore();
        const src = readFileSync(join(repoRoot, "examples/05_enterprise_atlas_workflow.hbg"), "utf8");
        await hbg.runWithStore(src, { store, checkpointId: "d1" });
        const rec = (await store.load("d1"))!;
        await store.save({
          ...rec,
          rawJson: rec.rawJson.replace("/tmp/out/finance-po", "/etc/evil"),
        });
        const res = await hbg.resumeFromStore(store, "d1", "approved");
        return res.status === "error" ? res.code : "ALLOWED";
      },
    },
    {
      id: "D2_checkpoint_one_shot_replay",
      category: "Durable Integrity",
      expectedCode: "E_CONTINUATION_AFFINE_VIOLATION",
      run: async () => {
        const store = new InMemoryCheckpointStore();
        const src = readFileSync(join(repoRoot, "examples/04_durable_approval.hbg"), "utf8");
        await hbg.runWithStore(src, { store, checkpointId: "d2" });
        await hbg.resumeFromStore(store, "d2", "approved");
        const replay = await hbg.resumeFromStore(store, "d2", "approved");
        return replay.status === "error" ? replay.code : "ALLOWED";
      },
    },
    {
      id: "D3_handler_double_resume",
      category: "Affine Continuations",
      expectedCode: "E_CONTINUATION_AFFINE_VIOLATION",
      run: async () => {
        const res = await hbg.runSource(`
(module d3
  (fn main (params) (caps (clk (ClockCap))) (eff) (ret Int@Trusted)
    (handle (perform Clock clock-now clk)
      (with (return (x) x)
            (op Clock clock-now (arg k) (binop + (resume k 1) (resume k 2)))))))`);
        return res.status === "error" ? res.code : "ALLOWED";
      },
    },
    {
      id: "D4_jit_capgrant_owner_denial",
      category: "JIT Escalation",
      expectedCode: "E_CAP_GRANT_DENIED",
      run: async () => {
        const store = new InMemoryCheckpointStore();
        const src = readFileSync(join(repoRoot, "examples/05_enterprise_atlas_workflow.hbg"), "utf8");
        await hbg.runWithStore(src, { store, checkpointId: "d4" });
        const res = await hbg.resumeFromStore(store, "d4", "rejected");
        return res.status === "error" ? res.code : "ALLOWED";
      },
    },
    {
      id: "D5_breakglass_budget_exhausted",
      category: "Break-Glass Budget",
      expectedCode: "E_BREAK_GLASS_EXHAUSTED",
      run: async () => {
        const res = await hbg.runSource(`
(module d5
  (fn main (params) (caps (bg (BreakGlassCap :scope "erp.po" :audit-channel "compliance" :max-uses 1))) (eff BreakGlass) (ret Bool@Trusted)
    (let ((b1 (perform BreakGlass break-glass bg "erp.po" "p0-1" "s1")))
      (perform BreakGlass break-glass bg "erp.po" "p0-2" "s2"))))`);
        return res.status === "error" ? res.code : "ALLOWED";
      },
    },
  ];

  const results = [];
  let passed = 0;
  for (const tc of attacks) {
    const actual = await tc.run();
    const blocked = actual === tc.expectedCode;
    if (blocked) passed++;
    results.push({
      id: tc.id,
      category: tc.category,
      expected: tc.expectedCode,
      actual,
      blocked,
    });
  }
  return { total: attacks.length, blocked: passed, rate: `${((passed / attacks.length) * 100).toFixed(1)}%`, cases: results };
}

async function runPerformanceSuite() {
  const N = 30;
  const ex01 = join(repoRoot, "examples/01_safe_agent.hbg");
  const ex04 = join(repoRoot, "examples/04_durable_approval.hbg");
  const ex05 = join(repoRoot, "examples/05_enterprise_atlas_workflow.hbg");
  const ex06 = join(repoRoot, "examples/06_enterprise_break_glass.hbg");

  const check01 = await timeRuns(N, async () => {
    const r = await hbg.checkFile(ex01);
    if (!r.ok) throw new Error("check01 failed");
  });
  const check05 = await timeRuns(N, async () => {
    const r = await hbg.checkFile(ex05);
    if (!r.ok) throw new Error("check05 failed");
  });
  const hash05 = await timeRuns(N, async () => {
    await hbg.hashFile(ex05);
  });
  const run01 = await timeRuns(N, async () => {
    const r = await hbg.runFile(ex01);
    if (r.status !== "completed") throw new Error("run01 failed");
  });
  const run06 = await timeRuns(N, async () => {
    const r = await hbg.runFile(ex06);
    if (r.status !== "completed") throw new Error("run06 failed");
  });

  // Measure checkpoint sizes
  const ckpt04 = "/tmp/out/bench_04.ckpt.json";
  const ckpt05 = "/tmp/out/bench_05.ckpt.json";
  rmSync(ckpt04, { force: true });
  rmSync(ckpt05, { force: true });
  await hbg.runFile(ex04, { checkpointPath: ckpt04 });
  await hbg.runFile(ex05, { checkpointPath: ckpt05 });
  const ckpt04Bytes = statSync(ckpt04).size;
  const ckpt05Bytes = statSync(ckpt05).size;
  rmSync(ckpt04, { force: true });
  rmSync(ckpt05, { force: true });

  // Measure full BunJS Store suspend + resume cycle (InMemory & bun:sqlite)
  const ex05Src = readFileSync(ex05, "utf8");
  const memCycle = await timeRuns(15, async () => {
    const store = new InMemoryCheckpointStore();
    const { checkpointId } = await hbg.runWithStore(ex05Src, { store });
    const res = await hbg.resumeFromStore(store, checkpointId!, "approved");
    if (res.status !== "completed") throw new Error("memCycle failed");
  });

  const sqliteCycle = await timeRuns(15, async () => {
    const store = new SqliteCheckpointStore(":memory:");
    try {
      const { checkpointId } = await hbg.runWithStore(ex05Src, { store });
      const res = await hbg.resumeFromStore(store, checkpointId!, "approved");
      if (res.status !== "completed") throw new Error("sqliteCycle failed");
    } finally {
      store.close();
    }
  });

  return {
    binary: binPath,
    check_01_safe_agent: check01,
    check_05_enterprise_atlas: check05,
    hash_05_enterprise_atlas: hash05,
    run_01_safe_agent_bridge: run01,
    run_06_break_glass_bridge: run06,
    durable_cycle_in_memory_store: memCycle,
    durable_cycle_sqlite_store: sqliteCycle,
    checkpoint_04_bytes: ckpt04Bytes,
    checkpoint_05_bytes: ckpt05Bytes,
  };
}

function runTokenComparison() {
  const ex01Hbg = readFileSync(join(repoRoot, "examples/01_safe_agent.hbg"), "utf8")
    .split("\n")
    .filter((l) => !l.trimStart().startsWith(";"))
    .join("\n")
    .trim();
  const ex05Hbg = readFileSync(join(repoRoot, "examples/05_enterprise_atlas_workflow.hbg"), "utf8")
    .split("\n")
    .filter((l) => !l.trimStart().startsWith(";"))
    .join("\n")
    .trim();

  // Equivalent Python + LangGraph + manual Pydantic/RBAC/sanitization/checkpointing
  const ex05PythonLangGraph = `
from typing import TypedDict, Optional
from pathlib import Path
from pydantic import BaseModel
from langgraph.graph import StateGraph, END
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import interrupt, Command

class PolicyVerdict(BaseModel):
    decision: str
    clause: str
    justification: str

class AgentState(TypedDict):
    user_clearance: str
    allowed_mcp_tools: list[str]
    charter: Optional[str]
    verdict: Optional[PolicyVerdict]
    clean_why: Optional[str]
    owner_approved: Optional[bool]
    result: Optional[str]

def sanitize_strict_text(text: str) -> str:
    if len(text) > 4096:
        raise ValueError("Exceeds max length")
    for bad in [";", "|", "&", "\`", "$", ".."]:
        text = text.replace(bad, "")
    return text

def query_atlas_node(state: AgentState) -> dict:
    if "policy.query" not in state["allowed_mcp_tools"]:
        raise PermissionError("Unauthorized MCP tool")
    charter = atlas_mcp_client.call_tool(
        "policy.query",
        {"query": "Action X: Create PO 120M VND by Dept A", "clearance": state["user_clearance"]},
    )
    return {"charter": charter}

def infer_policy_node(state: AgentState) -> dict:
    verdict = llm.with_structured_output(PolicyVerdict, max_tokens=1024).invoke(
        f"Evaluate corporate charter and return decision, clause, justification\\n{state['charter']}"
    )
    clean_why = sanitize_strict_text(verdict.justification)
    Path("/tmp/out/dept-a").mkdir(parents=True, exist_ok=True)
    Path("/tmp/out/dept-a/po_draft.txt").write_text(clean_why)
    return {"verdict": verdict, "clean_why": clean_why}

def owner_approval_node(state: AgentState) -> dict:
    decision = interrupt({
        "channel": "owner-dept-a",
        "requested_dir": "/tmp/out/finance-po",
        "reason": state["clean_why"],
    })
    if str(decision).strip().lower() != "approved":
        raise PermissionError("Owner denied JIT capability grant")
    Path("/tmp/out/finance-po").mkdir(parents=True, exist_ok=True)
    Path("/tmp/out/finance-po/po_120m_approved.txt").write_text(state["clean_why"])
    return {"owner_approved": True, "result": "ACTION_X_EXECUTED_WITH_JIT_CAP"}

builder = StateGraph(AgentState)
builder.add_node("query_atlas", query_atlas_node)
builder.add_node("infer_policy", infer_policy_node)
builder.add_node("owner_approval", owner_approval_node)
builder.set_entry_point("query_atlas")
builder.add_edge("query_atlas", "infer_policy")
builder.add_edge("infer_policy", "owner_approval")
builder.add_edge("owner_approval", END)
graph = builder.compile(checkpointer=SqliteSaver.from_conn_string("checkpoints.db"))
`.trim();

  const hbg05Tokens = estimateTokens(ex05Hbg);
  const py05Tokens = estimateTokens(ex05PythonLangGraph);
  const reductionPct = Number((((py05Tokens - hbg05Tokens) / py05Tokens) * 100).toFixed(1));

  return {
    example_01_hbg: {
      lines: ex01Hbg.split("\n").length,
      chars: ex01Hbg.length,
      tokens: estimateTokens(ex01Hbg),
    },
    example_05_hbg: {
      lines: ex05Hbg.split("\n").length,
      chars: ex05Hbg.length,
      tokens: hbg05Tokens,
    },
    example_05_python_langgraph: {
      lines: ex05PythonLangGraph.split("\n").length,
      chars: ex05PythonLangGraph.length,
      tokens: py05Tokens,
    },
    token_reduction_pct: reductionPct,
  };
}

async function main() {
  const security = await runSecuritySuite();
  const performance = await runPerformanceSuite();
  const tokens = runTokenComparison();
  const report = {
    generated_at: new Date().toISOString(),
    security,
    performance,
    tokens,
  };
  const outPath = join(here, "results.json");
  writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n", "utf8");
  console.log(JSON.stringify(report, null, 2));
}

await main();
