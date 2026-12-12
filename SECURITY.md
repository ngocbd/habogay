# Security Policy & Trusted Computing Base (TCB)

## Security Guarantees

Habogay (`hbg`) provides statically checked, machine-verified guarantees (mechanized in Lean 4 under `paper/proofs/Hbg/`) over well-typed `.hbg` modules:

1. **Capability Safety (`Hbg.capability_safety` / `star_capability_safety`):** No external effect (`Net`, `Fs`, `Infer`, `Mcp`, `BreakGlass`) can fire outside the static capability scope or organizational clearance explicitly delegated to the workflow.
2. **Explicit Taint Non-Interference (`Hbg.taint_non_interference`):** No `Untrusted` value returned from `Net`, `Infer`, or `Mcp` can flow into a sensitive sink (`fs-write`, `net-post`, `break-glass`, `request-cap-grant`, `infer` system prompt) without passing through an audited `Sanitizer`.
3. **Implicit-Flow Sink Protection (`Hbg.implicit_flow_sink_protection`):** No sensitive sink can execute inside an `Untrusted` control-flow context (`pc = Untrusted`).
4. **Tamper-Evident One-Shot Durable Checkpoints:** All serialized checkpoints are sealed with domain-separated `BLAKE3-256` digests (`habogay.v1.checkpoint`) and enforce one-shot resumption.

## Trusted Computing Base (TCB)

To maintain these guarantees in production deployments (including `@habogay/bun`):
- **Backend IAM Capability Injection:** Always invoke `injectCapabilities()` from your trusted BunJS auth layer so LLMs/agents can never self-declare `(caps ...)` or `(eff ...)`.
- **Audited `Sanitizer` Registry:** Built-in sanitizer policies (`strict-text`, `alnum-ident`, `approval-token`, `path-segment`) form the explicit declassification boundary and should be reviewed whenever extended.
- **Host Effect Callbacks:** External MCP servers (e.g., Atlas) and LLM providers run outside the Rust kernel; `hbg` mitigates compromised host responses by unconditionally re-tagging them `Untrusted`.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories at `https://github.com/ngocbd/habogay/security/advisories/new`.
