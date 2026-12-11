# Habogay Enterprise Governance & BunJS Host Bridge Specification (v1.1)

This document extends Habogay (`hbg`) to model real-world enterprise agentic workflows where:
- An employee `A` delegates baseline authority (`YY`) to a personal/departmental agent `A1`;
- Every action `X` must consult corporate charters / policies (via an organization-wide intelligence hub **`Atlas`** exposed over **MCP**);
- Workflows cannot be overly rigid: some escalations require **Just-in-Time (JIT) Owner Approval** (`request-cap-grant`), while genuine emergencies require an **Audited Break-Glass Bypass** (`BreakGlassCap`);
- The `hbg` Rust kernel embeds cleanly inside a **BunJS** production codebase via a bidirectional NDJSON stdio Host Effect Bridge.

---

## 1. Enterprise Governance Capabilities & Effects

### 1.1 Grammar Extension (BNF)

```bnf
<eff-label>  ::= ... | "Mcp" | "BreakGlass"
<eff-op>     ::= ... | "mcp-call" | "break-glass" | "request-cap-grant"

<cap-type>   ::= ...
               | "(McpCap" ":server" <string>
                           ":tools" "(" <string>+ ")"
                           ":clearance" <string> ")"
               | "(BreakGlassCap" ":scope" <string>
                                  ":audit-channel" <string>
                                  ":max-uses" <int> ")"

<cap-grant>  ::= "(perform" "HumanApproval" "request-cap-grant"
                            <ident> <cap-type> <expr> ")"
```

---

## 2. `McpCap` & Organizational Clearance Lattice (Defeating Confused Deputy)

When a departmental agent `A1` calls a global company intelligence server (`Atlas`) over MCP, two security risks arise:
1. **Tool Over-Privilege:** `A1` should only call approved read/policy tools (e.g., `policy.query`, `org.lookup`), never sensitive tools (`hr.salaries`, `finance.wire`).
2. **Clearance Escalation / Confused Deputy:** `A1` must not request or attenuate into a higher organizational clearance than `A` possesses.

### 2.1 Clearance Partial Order ($\sqsubseteq_{\text{clr}}$)

Clearance strings form a partial order:
- `"public"` is the bottom element ($\bot$): `"public" ⊑ c` for all `c`.
- `"executive"` is the top element ($\top$): `c ⊑ "executive"` for all `c`.
- `"internal"` sits above `"public"` and below every department: `"public" ⊑ "internal" ⊑ "dept:<name>" ⊑ "executive"`.
- Two distinct departments are **incomparable**: `"dept:eng" ⋢ "dept:finance"` and `"dept:finance" ⋢ "dept:eng"` (likewise `"dept-a" ⋢ "dept-b"`).

### 2.2 `McpCap` Attenuation Rule

$$\mathsf{McpCap}\langle s_c, T_c, cl_c \rangle \preceq_{\text{cap}} \mathsf{McpCap}\langle s_p, T_p, cl_p \rangle \iff s_c = s_p \;\land\; \emptyset \neq T_c \subseteq T_p \;\land\; cl_c \sqsubseteq_{\text{clr}} cl_p.$$

### 2.3 `mcp-call` Typing & Security Contract

```lisp
(perform Mcp mcp-call atlas-cap "policy.query" query-str)
```

1. `atlas-cap` MUST be an `McpCap` in scope; otherwise `E_CAP_MISSING`.
2. If the tool argument is a string literal, it MUST be in `atlas-cap.tools`; otherwise static rejection with `E_CAP_SCOPE_VIOLATION` (and dynamically re-checked before dispatching to BunJS/MCP!).
3. `Mcp` returns **`Str@Untrusted`** unconditionally — even responses from the global `Atlas` hub cannot bypass `Sanitizer` before reaching sensitive sinks (`fs-write`, `net-post`, `request-cap-grant`, `break-glass`).
4. The host bridge passes `clearance` metadata alongside `(server, tool, payload)` so `Atlas` filters its retrieval index to `A`'s exact clearance boundary.

---

## 3. Just-in-Time (JIT) Owner Capability Escalation (`request-cap-grant`)

Static attenuation (`attenuate`) can only **narrow** authority. When `A1`'s baseline capabilities `YY` are insufficient for Action `X` (e.g., writing an approved purchase order into `/tmp/out/finance-po` after consulting `Atlas` policies), `A1` may request a **scoped, one-shot JIT capability grant** from the designated Owner:

```lisp
(let ((jit-fs (perform HumanApproval request-cap-grant owner-approval
                (FsCap :dir "/tmp/out/finance-po" :mode "w")
                clean-justification)))
  (perform Fs fs-write jit-fs "/tmp/out/finance-po/po_42.txt" clean-payload))
```

### 3.1 Static & Runtime Guarantees
1. **Static Checking (`hbg check`):**
   - `owner-approval` MUST be an `ApprovalCap` in scope; `HumanApproval` MUST be in `(eff ...)`.
   - `clean-justification` MUST be `Str@Trusted` under `pc = Trusted` (untrusted prompt text cannot trick `A1` into requesting a capability with an unverified reason).
   - Inside the remaining `let` body, `jit-fs` is statically bound to the exact requested `CapType`, so `hbg check` statically verifies that downstream uses stay strictly inside `/tmp/out/finance-po`.
2. **Durable Suspension & Cryptographic Pinning (`hbg run`):**
   - Execution suspends at `request-cap-grant`, writes `checkpoint.json` containing the **BLAKE3 `program_hash`**, the **exact `requested_cap`**, the **`justification`**, and the full prior **`trace`** (including which `Atlas` policy query ran).
   - The Owner reviews the exact capability being requested and the exact BLAKE3-pinned plan.
3. **One-Shot Minting or Denial (`hbg resume`):**
   - If Owner resumes with `--input "approved"`, the runtime mints the ephemeral `Cap` token and resumes the continuation.
   - If Owner resumes with `"rejected"` (or any other value), the runtime **never mints the capability** and exits cleanly with `E_CAP_GRANT_DENIED`.

---

## 4. Audited Emergency Bypass (`BreakGlassCap`)

Strict approval gates can stall critical incidents. Habogay models emergency bypass **not** by disabling security, but by issuing a bounded, auditable **`BreakGlassCap`**:

```lisp
(perform BreakGlass break-glass bg-cap "erp.po" clean-reason clean-summary)
```

### 4.1 Rules
1. **Static Scope & Taint Check:**
   - `bg-cap` MUST be a `BreakGlassCap` whose `:scope` matches (exact or dotted prefix, e.g., `"erp.po"` matches `"erp"` or `"erp.po"`).
   - `clean-reason` and `clean-summary` MUST both be `Str@Trusted` under `pc = Trusted`.
   - `max-uses` MUST be `> 0`.
2. **Attenuation:**
   $$\mathsf{BreakGlassCap}\langle sc_c, ch_c, n_c \rangle \preceq_{\text{cap}} \mathsf{BreakGlassCap}\langle sc_p, ch_p, n_p \rangle \iff \mathsf{scopeMatch}(sc_c, sc_p) \;\land\; ch_c = ch_p \;\land\; 0 < n_c \le n_p.$$
3. **Mandatory Immutable Post-Hoc Audit:**
   - Executing `break-glass` decrements remaining uses (exhausting fails with `E_BREAK_GLASS_EXHAUSTED`).
   - Emits `TraceEvent::BreakGlassBypass { scope, audit_channel, reason, summary, program_hash }` and notifies the host bridge's `breakGlass` compliance hook immediately.

---

## 5. BunJS Integration Architecture (`@habogay/bun`)

To embed Habogay cleanly into a **BunJS** enterprise backend without sacrificing Rust memory safety or async TypeScript/MCP ergonomics, `hbg` exposes a **bidirectional NDJSON stdio Host Effect Bridge** (`hbg run --host-bridge` / `hbg resume --host-bridge`):

```text
┌─────────────────────────────────────┐         NDJSON over stdio         ┌──────────────────────────────┐
│  BunJS Enterprise Service           │ ◄───────────────────────────────► │  hbg Kernel (Zero-Unsafe     │
│  (@habogay/bun)                     │                                   │  Rust Binary via Bun.spawn)  │
│                                     │  1. Request: {op:"mcp", ...}      │                              │
│  • Atlas MCP Client (fetch / SDK)   │ ◄──────────────────────────────── │  • Parser + Static Verifier  │
│  • Real LLM Client (OpenAI/Gemini)  │  2. Response: {ok:true, data:...} │  • BLAKE3 CA-IR Hasher       │
│  • Slack/Lark Approval + Postgres   │ ────────────────────────────────► │  • OCap + Taint Enforcement  │
│  • Compliance Break-Glass Webhook   │  3. Final: {type:"result", ...}   │  • CEK Durable Continuations │
└─────────────────────────────────────┘                                   └──────────────────────────────┘
```

### 5.1 Wire Protocol (NDJSON over stdin/stdout)

When `--host-bridge` is enabled:
- **`hbg` → BunJS (Host Effect Request on stdout):**
  ```json
  {"type":"effect_request","id":1,"kind":"mcp","server":"atlas","tool":"policy.query","clearance":"dept-a","payload":"PO creation rule for >50M VND"}
  ```
  ```json
  {"type":"effect_request","id":2,"kind":"infer","schema":"PolicyVerdict","fields":[{"name":"decision","ty":"Str"},{"name":"clause","ty":"Str"}],"prompt":"Evaluate policy","input":"...","max_tokens":1024}
  ```
  ```json
  {"type":"effect_request","id":3,"kind":"break_glass","scope":"erp.po","audit_channel":"compliance","reason":"P0 outage","summary":"Emergency PO","program_hash":"hbg1:..."}
  ```
- **BunJS → `hbg` (Host Effect Response on stdin):**
  ```json
  {"type":"effect_response","id":1,"ok":true,"value":"Policy §4.2: POs > 50M VND require Dept Owner JIT approval."}
  ```
  For structured `infer` schemas, BunJS returns a JSON object matching the declared schema fields; `hbg` validates every field against the `.hbg` `schema` and **unconditionally tags the resulting value `Untrusted`**.
- **`hbg` → BunJS (Terminal Message on stdout):**
  ```json
  {"type":"result","outcome":{...}}
  ```

### 5.2 Why This Bridge Is Safe Even With Arbitrary BunJS Callbacks
1. `hbg` statically checks the entire `.hbg` plan **before** invoking any BunJS handler.
2. `hbg` validates `McpCap` server/tool allowlists and `LlmCap` token budgets **before** emitting an `effect_request`.
3. Every response returned from BunJS (`mcp`, `infer`, `net`) is **re-tagged `Untrusted`** inside Rust, making it impossible for a compromised MCP tool or prompt-injected LLM response to bypass `Sanitizer`.
