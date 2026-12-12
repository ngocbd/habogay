# Habogay (`hbg`)

[![CI](https://github.com/ngocbd/habogay/actions/workflows/ci.yml/badge.svg)](https://github.com/ngocbd/habogay/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Lean 4](https://img.shields.io/badge/Lean%204-v4.36.0%20%7C%200%20sorry-brightgreen.svg)](./paper/proofs/Hbg/Theorems.lean)
[![Rust](https://img.shields.io/badge/Rust-zero%20unsafe-orange.svg)](./crates/hbg/src/lib.rs)
[![BunJS SDK](https://img.shields.io/badge/BunJS-%40habogay%2Fbun-f9f1e1.svg)](./packages/habogay-bun/README.md)

**Habogay (`hbg`)** is a complete, AI-native, content-addressed programming language, formally verified core calculus ($\lambda_{\text{HBG}}$), and zero-`unsafe` Rust compiler & runtime capable of building **standalone Linux CLI tools**, **HTTP + SQLite REST backends**, **interactive TUI apps (`ratatui`)**, **direct-GPU GUI desktop apps (`wgpu` + `winit` WGSL SDF)**, and **governed enterprise AI workflows** (standalone or embedded in **TypeScript / BunJS**).

It unifies four primitives into a single static type-and-effect system:

1. **Algebraic Effects** (`Net`, `Fs`, `Clock`, `HumanApproval`, `Infer`, `Mcp`, `BreakGlass`, plus Linux OS & UI effects `Cli`, `Proc`, `Sql`, `Http`, `Tui`, `Gui`) with tail-call-optimized one-shot delimited continuations.
2. **Fine-Grained Object Capabilities (OCap):** statically scoped, attenuable capability tokens (`NetCap`, `FsCap`, `LlmCap`, `McpCap` with organizational clearance partial order `public ⊑ internal ⊑ dept ⊑ executive`, `BreakGlassCap`, `CliCap`, `ProcCap`, `SqlCap`, `HttpServerCap`, `TuiCap`, `GuiCap`, and Just-in-Time owner grants via `request-cap-grant`).
3. **Static Information-Flow Taint Tracking:** two-point integrity lattice (`Trusted ⊑ Untrusted`), explicit + implicit-flow (`pc`) protection across sensitive sinks (`fs-write`, `net-post`, `sql-exec`, `proc-exec`, `break-glass`, `tui-render`, `gui-render-frame`), mandatory `Untrusted` tainting on `Net`, `Infer<T>`, `Mcp`, `Cli`, `HttpRequest`, `TuiPollKey`, and `GuiEvent`, and audited `Sanitizer` declassification boundaries.
4. **Content-Addressed IR (CA-IR):** canonical De Bruijn normalization with domain-separated **BLAKE3-256** hashes covering AST + effect rows + OCap constraints + taint signatures, enabling alpha-invariant identity, tamper-evident **Durable Execution** (`checkpoint` / `resume`), and BLAKE3-sealed standalone Linux executables (`hbg build`).

---

## Academic Paper & arXiv Submission Package

> **Habogay: Unifying Object Capabilities, Information-Flow Taint, and Durable Algebraic Effects in a Content-Addressed IR for Enterprise AI Agents**

- **Compiled Publication PDF (9 pages):** [`paper/habogay.pdf`](./paper/habogay.pdf)
- **Ready-to-Upload arXiv Bundle (`cs.PL` / `cs.CR` / `cs.AI`):** [`paper/habogay-arxiv-submission.tar.gz`](./paper/habogay-arxiv-submission.tar.gz)
- **LaTeX Source & BibTeX:** [`paper/main.tex`](./paper/main.tex), [`paper/calculus.tex`](./paper/calculus.tex), [`paper/type_system.tex`](./paper/type_system.tex), [`paper/references.bib`](./paper/references.bib)
- **Rebuild PDF & arXiv Tarball:** `cd paper && make arxiv`

---

## Key Verification & Empirical Results

| Dimension | Result | Artifact / Reproducibility |
| :--- | :--- | :--- |
| **Lean 4 Formal Proofs** | **1,484 LOC**, **0 `sorry`**, **0 `admit`**, **0 custom `axiom`** | [`paper/proofs/Hbg/`](./paper/proofs/Hbg/) (`lake build`) |
| **Security Attack Suite** | **20 / 20 (100.0%)** blocked (taint, implicit flow, OCap, MCP clearance, IAM injection, checkpoint tamper/replay, break-glass budget) + compile-time SQLi, CMDi, TUI ANSI injection & GUI spoof blocking | [`benchmarks/results.json`](./benchmarks/results.json) & [`examples/09_sqli_and_cmdi_fail.hbg`](./examples/09_sqli_and_cmdi_fail.hbg) |
| **Static Check Latency** | **3.13 ms** median (`4.96 ms` p95) via `target/release/hbg` from BunJS | `bun run benchmarks/run_benchmarks.ts` |
| **Durable SQLite Cycle** | **10.98 ms** median full suspend → `bun:sqlite` → BLAKE3-verified resume (`11.7 KB` checkpoint) | [`packages/habogay-bun/`](./packages/habogay-bun/) |
| **Token Efficiency** | **48.3% fewer tokens** (`322` vs `623`) & **62.7% fewer LOC** (`25` vs `67`) vs equivalent Python+LangGraph | [`benchmarks/run_benchmarks.ts`](./benchmarks/run_benchmarks.ts) |
| **Rust Runtime & Compiler** | `#![forbid(unsafe_code)]`, `cargo clippy -- -D warnings` clean, **16 / 16** integration tests pass (HTTP+SQLite backend, Linux CLI, standalone ELF build, `std/*`, `ratatui` TUI, `wgpu` direct-GPU GUI) | [`crates/hbg/`](./crates/hbg/) |
| **BunJS SDK Quality** | **8 / 8** tests (**54 assertions**) pass (`WorkflowBuilder`, `injectCapabilities`, `InMemoryCheckpointStore`, `SqliteCheckpointStore`) | [`packages/habogay-bun/test/habogay.test.ts`](./packages/habogay-bun/test/habogay.test.ts) |

---

## Repository Layout

```text
habogay/
├── std/                            # Embedded Standard Library Modules (`(import "std/...")`)
│   ├── math.hbg / strings.hbg / json.hbg / http.hbg
│   ├── tui.hbg                     # Declarative TUI widget builders (ratatui)
│   └── gui.hbg                     # Declarative GPU GUI scene builders (wgpu/WGSL SDF)
├── docs/                           # Docs-First Specifications (BNF, .hbgb, OCap/Taint, Enterprise, Linux, TUI/GPU)
│   ├── 00_manifesto.md
│   ├── 01_ca_ir_spec.md
│   ├── 02_ocap_taint_spec.md
│   ├── 03_effects_durable.md
│   ├── 04_neuro_symbolic.md
│   ├── 05_enterprise_governance.md # McpCap (Atlas), BreakGlassCap, JIT CapGrant & BunJS Host Bridge
│   ├── 06_linux_runtime_and_stdlib.md # Linux CLI, HTTP+SQLite Backend, Stdlib, Imports & Standalone ELF Build
│   └── 07_stdlib_tui_gpu_gui.md    # 48 Native Std Ops, Embedded std/*, ratatui TUI & wgpu Direct-GPU GUI
├── examples/                       # Agents, Enterprise Workflows, Linux CLI, Backend, TUI & Direct-GPU GUI
│   ├── lib/format.hbg              # Reusable library module (multi-file imports)
│   ├── 01_safe_agent.hbg .. 06_enterprise_break_glass.hbg
│   ├── 07_linux_cli_tool.hbg       # Real Linux CLI (CliCap + ProcCap + FsCap + imports -> standalone ELF)
│   ├── 08_linux_http_backend.hbg   # Real Linux HTTP/1.1 + SQLite REST API (HttpServerCap + SqlCap)
│   ├── 09_sqli_and_cmdi_fail.hbg   # Compile-time SQL injection & Command injection rejection
│   ├── 10_stdlib_showcase.hbg      # Embedded std/* + regex, base64, ISO-8601 time, path, map
│   ├── 11_tui_dashboard.hbg        # Interactive Linux TUI Ops Monitor (ratatui + crossterm)
│   └── 12_gpu_gui_app.hbg          # Direct-GPU 144 FPS GUI Studio (wgpu + winit WGSL SDF)
├── paper/                          # Publication-Ready Paper + arXiv Tarball + Lean 4 Proofs
│   ├── habogay.pdf                 # Compiled 9-page publication PDF
│   ├── habogay-arxiv-submission.tar.gz
│   ├── main.tex / calculus.tex / type_system.tex / references.bib / Makefile
│   └── proofs/                     # Standalone Lean 4 (v4.36.0) mechanization — zero Mathlib, zero sorry
├── crates/hbg/                     # Zero-unsafe Rust Compiler, Stdlib, TUI & Direct-GPU Runtime (`hbg`)
│   ├── Cargo.toml                  # blake3, clap, serde, regex, base64, rusqlite, tiny_http, ureq, ratatui, crossterm, wgpu, winit
│   ├── src/{lib,ast,bridge,bundle,loader,parser,hash,check,stdlib,tui,gpu_gui,eval,main}.rs
│   └── tests/integration.rs
├── packages/habogay-bun/           # Production TypeScript / BunJS SDK (`@habogay/bun`)
├── benchmarks/                     # Reproducible Security, Latency & Token Benchmarks
├── .github/workflows/ci.yml        # GitHub Actions CI (Rust clippy/test, Bun test, Benchmarks, Lean 4 audit)
```

---

## Quickstart

### 1. Build & Test the Rust Compiler, Stdlib, TUI & GPU Runtime (`hbg`)

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

### 2. Build & Run Linux CLI, Backend, TUI, and Direct-GPU GUI Apps in Habogay

```bash
# Scaffold a new project (cli | backend | tui | gui | agent)
./target/release/hbg init ./my-gui --template gui
./target/release/hbg init ./my-tui --template tui

# Run a real Linux CLI tool (uses imports, CliCap, ProcCap uname, FsCap)
./target/release/hbg run --live --quiet-outcome examples/07_linux_cli_tool.hbg -- prod_node_01

# Compile any verified .hbg project into a standalone, BLAKE3-sealed Linux ELF executable!
./target/release/hbg build examples/07_linux_cli_tool.hbg -o /tmp/hbg-sysinfo
/tmp/hbg-sysinfo prod_node_01

# Run a real Linux HTTP/1.1 + SQLite REST API backend (compile-time SQLi & route protection)
./target/release/hbg serve examples/08_linux_http_backend.hbg --bind 127.0.0.1:18080

# Run the interactive ratatui TUI Monitor (or deterministic headless snapshot)
./target/release/hbg run --live --quiet-outcome examples/11_tui_dashboard.hbg
HBG_TUI_KEYS="down,down,q" ./target/release/hbg run --headless examples/11_tui_dashboard.hbg

# Run the Direct-GPU wgpu/winit GUI Studio (native X11/Wayland GPU window, or headless GPU frame)
./target/release/hbg run --live examples/12_gpu_gui_app.hbg
HBG_GUI_EVENTS="click:btn_boost" ./target/release/hbg run --headless examples/12_gpu_gui_app.hbg

# Prove SQL injection & Command injection fail static verification before build/run
./target/release/hbg check examples/09_sqli_and_cmdi_fail.hbg

# Interactive REPL
./target/release/hbg repl
```

### 3. Run Canonical AI Agent & Enterprise Governance Examples

```bash
# Compute alpha-invariant BLAKE3 content hashes (De Bruijn CA-IR)
./target/release/hbg hash examples/01_safe_agent.hbg

# Static verification (PASS) & execution of the safe agent
./target/release/hbg check examples/01_safe_agent.hbg
./target/release/hbg run   examples/01_safe_agent.hbg

# Static rejection of prompt injection (FAILS: E_TAINT_SINK_VIOLATION)
./target/release/hbg check examples/02_prompt_injection_fail.hbg

# Static rejection of unauthorized network host (FAILS: E_CAP_SCOPE_VIOLATION)
./target/release/hbg check examples/03_cap_escalation_fail.hbg

# Enterprise Atlas MCP + JIT Owner Capability Grant (suspend -> approve -> execute Action X)
./target/release/hbg run    examples/05_enterprise_atlas_workflow.hbg --checkpoint /tmp/out/atlas.ckpt.json
./target/release/hbg resume /tmp/out/atlas.ckpt.json --input "approved"

# Enterprise Break-Glass emergency bypass with immutable BLAKE3-pinned compliance audit
./target/release/hbg run    examples/06_enterprise_break_glass.hbg
```

### 3. Embed in a TypeScript / BunJS Enterprise Backend (`@habogay/bun`)

```bash
cd packages/habogay-bun && bun test
```

```ts
import {
  authorityFromIamPrincipal,
  Cap,
  defineWorkflow,
  Expr,
  HabogayClient,
  injectCapabilities,
  SqliteCheckpointStore,
} from "@habogay/bun";

const hbg = new HabogayClient();
const store = new SqliteCheckpointStore("./habogay_checkpoints.sqlite");

// 1. Authoritative corporate IAM baseline capabilities (NEVER trusted from LLM)
const authority = authorityFromIamPrincipal({
  userId: "emp-a",
  department: "dept-a",
  clearance: "dept-a",
  atlasTools: ["policy.query", "org.lookup"],
  workspaceDir: "/tmp/out/dept-a",
  ownerApprovalChannel: "owner-dept-a",
});

// 2. Build in TypeScript (or receive LLM-generated .hbg) and seal with IAM caps
const plan = defineWorkflow("po_workflow")
  .stepMcpCall("rules", "atlas", "policy.query", "PO 120M VND rule")
  .stepSanitize("clean-why", "strict-text", Expr.ref("rules"))
  .stepRequestCapGrant("jit-fin", "approval", Cap.fs("/tmp/out/finance-po", "w"), Expr.ref("clean-why"))
  .stepFsWrite("done", "jit-fin", "/tmp/out/finance-po/po_120m.txt", Expr.ref("clean-why"))
  .returns("Str@Trusted", Expr.str("PO_EXECUTED"));

const sealed = injectCapabilities(plan.buildBody(), { authority, retType: plan.getReturnType() });

// 3. Verify & execute with live Atlas MCP handler + durable SQLite checkpointing
const { outcome, checkpointId } = await hbg.runWithStore(sealed, {
  store,
  handlers: {
    mcp: async ({ tool, clearance, payload }) =>
      atlasMcpClient.callTool(tool, { query: payload, clearance }),
  },
});

// 4. Later, when Owner clicks Approve in Slack/UI:
if (outcome.status === "suspended" && checkpointId) {
  await hbg.resumeFromStore(store, checkpointId, "approved");
}
```

### 4. Verify the Lean 4 Mechanized Proofs

```bash
cd paper/proofs
lake build
grep -rnE "\b(sorry|admit|axiom)\b" Hbg/ || echo "CLEAN: 0 matches"
```

Verified theorems (`#print axioms` audit):
- `Hbg.capability_safety` — `[propext, Quot.sound]`
- `Hbg.taint_non_interference` / `taint_non_interference_net_post` / `taint_non_interference_break_glass` — `[propext]`
- `Hbg.implicit_flow_sink_protection` — `[propext]`
- `Hbg.type_preservation_pc`, `Hbg.star_capability_safety`, `Hbg.star_taint_non_interference`, `Hbg.star_implicit_flow_sink_protection` — `[propext, Classical.choice, Quot.sound]`

### 5. Reproduce Benchmarks

```bash
cargo build --release
bun run benchmarks/run_benchmarks.ts
```

---

## Citation

If you use Habogay (`hbg`), its Lean 4 mechanization, or `@habogay/bun` in your research or production systems, please cite [`CITATION.cff`](./CITATION.cff):

```bibtex
@misc{bui2026habogay,
  author       = {Bui, Dinh Ngoc},
  title        = {Habogay: Unifying Object Capabilities, Information-Flow Taint, and Durable Algebraic Effects in a Content-Addressed IR for Enterprise AI Agents},
  year         = {2026},
  howpublished = {\url{https://github.com/ngocbd/habogay}}
}
```
