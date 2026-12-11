# Habogay (`hbg`) Manifesto: A Safe, Content-Addressed Substrate for Autonomous Agents

> **Thesis:** Autonomous AI agents cannot be secured by bolting container sandboxes, regex prompt filters, and workflow DAG orchestrators onto dynamically typed host languages. Safety, least privilege, information-flow integrity, and durable execution must be **unified inside a single static type-and-effect system over a content-addressed intermediate representation**.

---

## 1. Why the Current Agent Stack Fails

Modern agent systems are overwhelmingly built on a three-layer patchwork: **Python + Docker + LangGraph (or Temporal/Celery)**. Each layer solves one symptom while leaving structural security and reliability gaps wide open:

1. **Ambient Authority (Python):** Any imported library, helper function, or generated snippet inherits full access to `os.system`, `open()`, `socket`, and environment variables (`OPENAI_API_KEY`, AWS credentials). Least privilege is enforced by convention, not by the language.
2. **Coarse-Grained Sandboxing (Docker):** Containers isolate at the OS process boundary, not at the dataflow or semantic-action boundary. An agent that legitimately needs outbound HTTPS to `mail.example.com` and write access to `/tmp/out` can still be tricked via indirect prompt injection into exfiltrating secrets or overwriting arbitrary paths inside the container.
3. **No Static Information-Flow Control (Prompt Injection):** LLMs collapse control plane (instructions) and data plane (untrusted external text) into a single token stream. Runtime "guardrail LLMs" are probabilistic, slow, and bypassable. Without static taint tracking, nothing prevents an `Untrusted` string returned from an LLM or HTTP response from flowing directly into `FsWrite`, `SqlExec`, `Shell`, or `NetPost`.
4. **Fragile State Serialization (LangGraph / Workflow Engines):** Pausing an agent for human-in-the-loop approval or migrating execution across workers forces developers to rewrite straight-line logic into explicit state machines with manually keyed checkpoints. Code evolution silently breaks in-flight checkpoints because workflow definitions are referenced by mutable names rather than cryptographic content hashes.
5. **High Token Overhead & Ambiguous Grammar:** Mainstream languages were designed for human editing, not machine synthesis and verification. Verbose boilerplate, implicit imports, and context-sensitive syntax waste LLM tokens and invite subtle semantic bugs.

---

## 2. The Four Unified Primitives of Habogay

Habogay (`hbg`) fuses four orthogonal programming-language foundations into one minimal calculus ($\lambda_{\text{HBG}}$):

| Primitive | Mechanism in Habogay | Security / Systems Guarantee |
| :--- | :--- | :--- |
| **1. Algebraic Effects** | Every external interaction (`Net`, `Fs`, `Clock`, `HumanApproval`, `Infer`) is a first-class effect tracked in the function's effect row `eff`. | No hidden I/O; deterministic mocking, auditing, and composable effect handlers. |
| **2. Object Capabilities (OCap)** | Effects cannot be performed without holding a statically typed, scoped capability token (e.g., `NetCap<Host="api.github.com", Methods=["GET"]>`). Parent scopes can only **attenuate** (narrow) capabilities when delegating. | **Theorem 1 (Capability Safety):** Code cannot invoke an effect outside the transitive intersection of capabilities explicitly passed to it. |
| **3. Static Taint Lattice** | Two-point lattice `Trusted ⊑ Untrusted`. Values produced by `Net` and `Infer` are unconditionally tagged `Untrusted`. Sensitive sinks (`FsWrite`, `NetPost`, `SqlExec`, `Shell`) statically require `Trusted` inputs (and `Trusted` control-flow context). Only an explicit, audited `Sanitizer` declassifies `Untrusted -> Trusted`. | **Theorem 2 (Taint Non-Interference):** No `Untrusted` external or LLM-generated value can reach a sensitive sink without passing through an explicit `Sanitizer` boundary. |
| **4. Content-Addressed IR (CA-IR)** | Every term and function is normalized to canonical De Bruijn indices and addressed solely by its **BLAKE3-256 hash** over AST + effect row + OCap constraints + taint signature. | Alpha-equivalent code shares one hash; zero-linker mobile code; cryptographically pinned **Durable Execution** via serialized one-shot delimited continuations. |

---

## 3. Comparative Landscape

| Dimension | Python + Docker + LangGraph | Rust | WASI / WebAssembly (Component Model) | Rul / Unison-style CA Languages | **Habogay (`hbg`)** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Memory & Type Safety** | Dynamic, runtime errors | Static affine ownership | Sandbox + linear memory | Static functional types | Static types + taint + effects |
| **Capability Granularity** | Container / OS level | Ambient (`std::fs`, `std::net`) | Import-level WASI capabilities (no static sub-scope attenuation) | Module / ability level | **Fine-grained typed OCap** (host, HTTP method, dir prefix, token budget) with static attenuation |
| **Information-Flow Taint** | None (heuristic guardrails) | Manual newtypes (bypassable via ambient IO) | None | None | **First-class lattice** (`Trusted ⊑ Untrusted`), implicit-flow checked, mandatory `Sanitizer` |
| **Algebraic Effects** | None (async/await + decorators) | None (traits/futures) | Host imports (no continuations) | Abilities / handlers (no taint/OCap) | **First-class typed effect rows** with one-shot delimited continuations |
| **Durable Execution** | Manual graph state / DB replay | External crates / manual state machines | Experimental Wasmtime snapshots (opaque memory) | Partial (hash-addressed code) | **Native CA-IR continuation checkpoints** pinned by BLAKE3 hash |
| **Neuro-Symbolic LLM Primitive** | Untyped SDK calls | Untyped HTTP crates | Host HTTP call | None | **First-class `Infer<T>` effect**: schema-enforced, `LlmCap` budgeted, mandatory `Untrusted` output |
| **Formal Verification** | None | RustBelt (memory safety only) | Spec / WebAssembly semantics | Partial | **Mechanized Lean 4 proofs** of Capability Safety & Taint Non-Interference |

---

## 4. Design Principles

1. **Zero Ambient Authority:** There are no global functions that perform I/O. Even reading the system clock requires a `ClockCap` and the `Clock` effect.
2. **Fail Closed at Check Time:** Taint violations, implicit untrusted control flow into sinks, missing capabilities, and illegal capability escalations are rejected statically by `hbg check` with machine-readable JSON diagnostics.
3. **Alpha-Invariant Identity:** Local variable names are documentation only. Canonical identity is the BLAKE3 hash of the De Bruijn–normalized typed IR, ensuring that refactoring variable names never invalidates durable checkpoints or cached builds.
4. **LLM-Native Ergonomics:** A minimal, parenthesis-balanced S-expression syntax (`.hbg`) eliminates operator-precedence ambiguity, minimizes token count, and allows deterministic round-tripping between surface text, binary `.hbgb`, and verified ASTs.

---

## 5. Specification Map

- [`docs/01_ca_ir_spec.md`](./01_ca_ir_spec.md) — Surface S-expression grammar (BNF), De Bruijn normalization, `.hbgb` binary wire format, and BLAKE3 domain-separated hashing.
- [`docs/02_ocap_taint_spec.md`](./02_ocap_taint_spec.md) — Security lattice (`Trusted ⊑ Untrusted`), explicit/implicit taint propagation, OCap attenuation rules, and `Sanitizer` contracts.
- [`docs/03_effects_durable.md`](./03_effects_durable.md) — Algebraic effect rows, one-shot delimited continuations, handler semantics, and durable checkpoint/resume format.
- [`docs/04_neuro_symbolic.md`](./04_neuro_symbolic.md) — The `Infer<T>` neuro-symbolic effect, structured schema enforcement, `LlmCap` token/cost budgets, and mandatory `Untrusted` tainting.
