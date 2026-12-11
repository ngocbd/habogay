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
├── docs/                           # Milestone 1: Docs-First Specification (BNF + wire format)
│   ├── 00_manifesto.md
│   ├── 01_ca_ir_spec.md
│   ├── 02_ocap_taint_spec.md
│   ├── 03_effects_durable.md
│   └── 04_neuro_symbolic.md
├── examples/                       # Milestone 2: Canonical .hbg Programs
│   ├── 01_safe_agent.hbg
│   ├── 02_prompt_injection_fail.hbg
│   ├── 03_cap_escalation_fail.hbg
│   └── 04_durable_approval.hbg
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
└── crates/hbg/                     # Milestone 4: Zero-unsafe Rust Reference Prototype
    ├── Cargo.toml
    ├── src/
    │   ├── lib.rs
    │   ├── ast.rs
    │   ├── parser.rs
    │   ├── hash.rs
    │   ├── check.rs
    │   ├── eval.rs
    │   └── main.rs
    └── tests/
        └── integration.rs
```

---

## Quickstart

### 1. Build & Test the Rust Reference Prototype (`hbg`)

```bash
cargo test --all-targets
```

### 2. Run the `hbg` CLI on Canonical Examples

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
```

### 3. Verify the Lean 4 Formal Proofs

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

### Rust Prototype Test Suite (`crates/hbg/`)
- **Safety:** `#![forbid(unsafe_code)]` across library and CLI binary; **0 compiler warnings**.
- **Integration Tests (`cargo test --all-targets`):** **7 / 7 passed**:
  - `test_alpha_equivalence_blake3_hashing` — verifies identical `.hbgb` bytes and BLAKE3 hashes across variable/capability renamings and effect-row permutations, and distinct hashes on capability changes.
  - `test_example_01_safe_agent_passes_check_and_runs` — verifies `hbg check` + `hbg run` end-to-end with `NetCap`, `LlmCap`, `strict-text` sanitization, and attenuated `FsCap`.
  - `test_example_02_prompt_injection_rejected` — confirms `E_TAINT_SINK_VIOLATION` on unsanitized `Infer` -> `fs-write`.
  - `test_example_03_cap_escalation_rejected` — confirms `E_CAP_SCOPE_VIOLATION` on unauthorized host `evil.exfil.io`.
  - `test_example_04_durable_suspend_and_resume_across_processes` — verifies cross-process suspend -> `checkpoint.json` -> tamper detection (`E_CHECKPOINT_INTEGRITY`) -> resume (`DEPLOYED`) -> one-shot replay rejection (`E_CONTINUATION_AFFINE_VIOLATION`).
  - `test_implicit_flow_and_attenuation_security_checks` — verifies `E_TAINT_IMPLICIT_FLOW`, `E_CAP_ATTENUATION_VIOLATION`, and `E_CAP_MISSING`.
  - `test_in_language_one_shot_effect_handler` — verifies in-language `(handle ...)` / `(resume k ...)` discharge and double-resume trapping (`E_CONTINUATION_AFFINE_VIOLATION`).
