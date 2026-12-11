# Habogay (`hbg`)

**Habogay** is an AI-native, content-addressed programming language and formally verified core calculus ($\lambda_{\text{HBG}}$) that unifies four primitives into a single static type-and-effect system:

1. **Algebraic Effects** (`Net`, `Fs`, `Clock`, `HumanApproval`, `Infer`) with one-shot delimited continuations.
2. **Fine-Grained Object Capabilities (OCap)**: statically scoped, attenuable capability tokens (`NetCap`, `FsCap`, `LlmCap`, `ClockCap`, `ApprovalCap`) with zero ambient authority.
3. **Static Information-Flow Taint Tracking**: two-point security lattice (`Trusted ⊑ Untrusted`), explicit & implicit flow protection, mandatory `Untrusted` return taint on `Net` and `Infer<T>`, and audited `Sanitizer` declassification boundaries before sensitive sinks.
4. **Content-Addressed IR (CA-IR)**: canonical De Bruijn normalization with domain-separated **BLAKE3-256** hashes covering AST + effect rows + OCap constraints + taint signatures, enabling alpha-invariant identity and tamper-evident **Durable Execution** (`checkpoint` / `resume`).

---

## Repository Layout

```text
habogay/
├── docs/                           # Milestone 1 + v1.1: Docs-First Specification (BNF + wire format)
│   ├── 00_manifesto.md
│   ├── 01_ca_ir_spec.md
│   ├── 02_ocap_taint_spec.md
│   ├── 03_effects_durable.md
│   ├── 04_neuro_symbolic.md
│   └── 05_enterprise_governance.md # McpCap (Atlas), BreakGlassCap, JIT CapGrant & BunJS Host Bridge
├── examples/                       # Milestone 2 + Enterprise Workflows
│   ├── 01_safe_agent.hbg
│   ├── 02_prompt_injection_fail.hbg
│   ├── 03_cap_escalation_fail.hbg
│   ├── 04_durable_approval.hbg
│   ├── 05_enterprise_atlas_workflow.hbg
│   └── 06_enterprise_break_glass.hbg
├── paper/                          # Milestone 3 & 3.5: Academic Paper + Lean 4 Mechanized Proofs
│   ├── main.tex
│   ├── calculus.tex
│   ├── type_system.tex
│   └── proofs/                     # Standalone Lean 4 (v4.36.0) project — zero Mathlib, zero sorry
│       ├── lakefile.lean
│       ├── lean-toolchain
│       ├── Hbg.lean
│       └── Hbg/
│           ├── Syntax.lean
│           ├── Semantics.lean
│           ├── TypeSystem.lean
│           └── Theorems.lean
├── crates/hbg/                     # Milestone 4: Zero-unsafe Rust Reference Kernel
│   ├── Cargo.toml
│   ├── src/
│   │   ├── lib.rs
│   │   ├── ast.rs
│   │   ├── bridge.rs               # NDJSON stdio Host Effect Bridge for BunJS / external MCP & LLM
│   │   ├── parser.rs
│   │   ├── hash.rs
│   │   ├── check.rs
│   │   ├── eval.rs
│   │   └── main.rs
│   └── tests/
│       └── integration.rs
└── packages/habogay-bun/           # BunJS TypeScript SDK (@habogay/bun)
    ├── package.json
    ├── README.md
    ├── src/
    │   ├── index.ts                # HabogayClient (Bun.spawn NDJSON bridge + runWithStore/resumeFromStore)
    │   ├── builder.ts              # Fluent TypeScript WorkflowBuilder -> .hbg compiler
    │   ├── iam.ts                  # authorityFromIamPrincipal + injectCapabilities security boundary
    │   └── checkpoint_store.ts     # CheckpointStore (InMemoryCheckpointStore + bun:sqlite SqliteCheckpointStore)
    └── test/habogay.test.ts
```

---

## Quickstart

### 1. Build & Test the Rust Reference Kernel (`hbg`)

```bash
cargo test --all-targets
```

### 2. Run the `hbg` CLI on Canonical & Enterprise Examples

```bash
# Compute alpha-invariant BLAKE3 content hashes (De Bruijn CA-IR)
cargo run -- hash examples/01_safe_agent.hbg

# Static verification (PASS) & execution of the safe email-triage agent
cargo run -- check examples/01_safe_agent.hbg
cargo run -- run   examples/01_safe_agent.hbg

# Static rejection of prompt injection (FAILS with E_TAINT_SINK_VIOLATION)
cargo run -- check examples/02_prompt_injection_fail.hbg

# Static rejection of unauthorized network host (FAILS with E_CAP_SCOPE_VIOLATION)
cargo run -- check examples/03_cap_escalation_fail.hbg

# Durable execution: Step 1 -> suspend on HumanApproval -> checkpoint -> separate-process resume -> Step 2
cargo run -- run    examples/04_durable_approval.hbg --checkpoint /tmp/out/checkpoint.json
cargo run -- resume /tmp/out/checkpoint.json --input "approved"

# Enterprise Atlas MCP + JIT Owner Capability Grant (suspend -> approve/deny -> execute Action X)
cargo run -- run    examples/05_enterprise_atlas_workflow.hbg --checkpoint /tmp/out/atlas.ckpt.json
cargo run -- resume /tmp/out/atlas.ckpt.json --input "approved"

# Enterprise Break-Glass emergency bypass with immutable BLAKE3-pinned compliance audit
cargo run -- run    examples/06_enterprise_break_glass.hbg
```

### 3. Embed Inside a BunJS Codebase (`@habogay/bun`)

```bash
cargo build
cd packages/habogay-bun && bun test
```

See [`packages/habogay-bun/README.md`](./packages/habogay-bun/README.md) and [`docs/05_enterprise_governance.md`](./docs/05_enterprise_governance.md) for full BunJS integration examples (`WorkflowBuilder`, IAM `injectCapabilities`, `SqliteCheckpointStore` / `InMemoryCheckpointStore`, live Atlas MCP clients, OpenAI/Gemini/vLLM structured `Infer`, and Compliance webhooks).

### 4. Verify the Lean 4 Formal Proofs

```bash
cd paper/proofs
lake build
grep -rnE "\b(sorry|admit|axiom)\b" Hbg/ || echo "CLEAN: 0 matches"
```

---

## Verification & Test Summary

### Lean 4 Formal Verification (`paper/proofs/`)
- **Toolchain:** Lean `v4.36.0` / Lake `5.0.0` (zero external dependencies).
- **Build status:** `lake build` exits `0` with **0 warnings, 0 errors**.
- **Audit status:** `grep -rnE "\b(sorry|admit|axiom)\b" paper/proofs/Hbg/` returns **0 matches**.
- **Verified Theorems & `#print axioms` audit:**
  - `Hbg.capability_safety` — axioms: `[propext, Quot.sound]`
  - `Hbg.taint_non_interference` — axioms: `[propext]`
  - `Hbg.taint_non_interference_net_post` — axioms: `[propext]`
  - `Hbg.type_preservation` — axioms: `[propext, Classical.choice, Quot.sound]`
  - `Hbg.star_capability_safety` — axioms: `[propext, Classical.choice, Quot.sound]`
  - `Hbg.star_taint_non_interference` — axioms: `[propext, Classical.choice, Quot.sound]`

### Rust Kernel Test Suite (`crates/hbg/`)
- **Safety:** `#![forbid(unsafe_code)]` across library and CLI binary; **0 compiler warnings**.
- **Integration Tests (`cargo test --all-targets`):** **9 / 9 passed** (alpha-equivalence hashing, examples 01–06, implicit-flow/attenuation/missing-cap checks, one-shot effect handlers, JIT CapGrant approve/deny, MCP tool & clearance enforcement, BreakGlass max-uses exhaustion).

### BunJS SDK Test Suite (`packages/habogay-bun/`)
- **`bun test`:** **8 / 8 passed (54 assertions)** — live async BunJS `mcp` (Atlas) + `infer` (LLM) + `breakGlass` (Compliance) callbacks over NDJSON Host Bridge, `WorkflowBuilder` TS-to-`.hbg` compilation, `injectCapabilities` defeating malicious LLM self-granted capabilities, `InMemoryCheckpointStore`, and `SqliteCheckpointStore` (`bun:sqlite`) with DB tamper detection and one-shot replay rejection.
