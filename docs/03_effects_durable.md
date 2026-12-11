# Habogay Algebraic Effects & Durable Execution Specification

This document specifies Habogay's algebraic effect rows, one-shot delimited continuation handlers, and content-addressed durable execution (`checkpoint` / `resume`).

---

## 1. Algebraic Effect Rows

An effect row $E$ is a finite set drawn from the fixed built-in effect universe:

$$\mathsf{Eff} = \{ \mathsf{Net},\; \mathsf{Fs},\; \mathsf{Clock},\; \mathsf{HumanApproval},\; \mathsf{Infer} \}.$$

### 1.1 Effect Row BNF

```bnf
<eff-row>    ::= "(eff" <eff-label>* ")"
<eff-label>  ::= "Net" | "Fs" | "Clock" | "HumanApproval" | "Infer"
<perform>    ::= "(perform" <eff-label> <eff-op> <expr>* ")"
<handle>     ::= "(handle" <expr> "(with" <ret-clause> <op-clause>* ")" ")"
<ret-clause> ::= "(return" "(" <ident> ")" <expr> ")"
<op-clause>  ::= "(op" <eff-label> <eff-op> "(" <ident> <ident> ")" <expr> ")"
<resume>     ::= "(resume" <ident> <expr> ")"
```

### 1.2 Effect Polymorphism & Sub-effecting

A pure expression has effect row $\emptyset$. Sub-effecting is structural set inclusion: if $\Gamma; C; pc \vdash e : T @ \tau \mid E_1$ and $E_1 \subseteq E_2$, then $e$ is valid inside any function declaring effect row $E_2$.

Handling an effect `E` with a `(handle ... (with ...))` block **discharges** `E` from the handled expression's effect row if all operations of `E` invoked inside the body have matching `(op E ...)` clauses, adding any effects performed by the handler body itself ($E_{\text{out}} = (E_{\text{body}} \setminus E_{\text{handled}}) \cup E_{\text{handler}}$).

---

## 2. One-Shot Delimited Continuations

Habogay enforces **one-shot (affine) continuations**: every captured continuation `k` in an `(op E op-name (arg k) body)` clause may be resumed **at most once** (0 times to abort, 1 time to resume).

### 2.1 Why One-Shot?
1. **Linear Resource & Capability Safety:** Multi-shot continuations can duplicate effectful side-effects or replay a consumed `LlmCap` token budget.
2. **Zero-Copy Durable Serialization:** A one-shot delimited continuation is a linear evaluation-context stack `Vec<Frame>`, which serializes directly to JSON or `.hbgb` without graph sharing or heap cloning.

### 2.2 Handler Reduction Semantics

Let $\mathcal{E}$ denote a shallow evaluation context (a stack of frames from the active redex up to the nearest enclosing `handle` or top-level runtime boundary).

1. **Return Rule:**
   $$\texttt{(handle } v \texttt{ (with (return (} x \texttt{) } e_r \texttt{) } \overline{h} \texttt{))} \;\longrightarrow\; e_r[v/x]$$
2. **Effect Capture Rule:** When an effect `(perform E op cap v_arg)` reaches an enclosing handler with clause `(op E op (arg k) e_h)` and no inner handler handles `(E, op)`:
   $$\texttt{(handle } \mathcal{E}[\texttt{(perform } E\; op\; cap\; v \texttt{)}] \texttt{ (with } r\; \overline{h} \texttt{))} \;\longrightarrow\; e_h[v/\text{arg},\; \kappa / k]$$
   where $\kappa = \langle \mathcal{E}, \text{handler}, \text{used}=\text{false} \rangle$ is a fresh one-shot continuation token.
3. **Resume Rule:**
   $$\texttt{(resume } \kappa\; v_{\text{res}} \texttt{)} \;\longrightarrow\; \texttt{(handle } \mathcal{E}[v_{\text{res}}] \texttt{ (with } r\; \overline{h} \texttt{))}$$
   marking $\kappa.\text{used} := \text{true}$. A second `(resume κ ...)` raises `E_CONTINUATION_AFFINE_VIOLATION`.

---

## 3. Durable Execution: Suspend, Checkpoint, and Resume

When an unhandled `HumanApproval` effect (`request-approval`) reaches the top-level Habogay runtime handler, execution **suspends cleanly** rather than blocking an OS thread or failing.

### 3.1 Lifecycle

```text
[Process 1: hbg run 04_durable_approval.hbg --checkpoint checkpoint.json]
   1. Parse + Type/OCap/Taint Verify + Compute BLAKE3 module/fn hash.
   2. Execute Step 1 effects (e.g., FsWrite step1 log).
   3. Hit (perform HumanApproval request-approval cap prompt).
   4. Capture top-level continuation: remaining frame stack + lexical env + caps + trace.
   5. Compute checkpoint BLAKE3 integrity hash ("habogay.v1.checkpoint").
   6. Atomically write checkpoint.json to disk and exit with status "suspended".

[Human / External Approval System inspects prompt & program_hash]

[Process 2: hbg resume checkpoint.json --input "approved"]
   1. Load checkpoint.json and verify BLAKE3 integrity digest + module CA-IR hash.
   2. Rehydrate continuation frame stack, lexical environment, and capability tokens.
   3. Inject approval payload as Value::Str("approved") tagged Untrusted.
   4. Resume evaluation through Step 2 to completion.
   5. Emit final result and full audit trace.
```

### 3.2 Checkpoint Schema (`checkpoint.json`)

Every durable checkpoint is a self-describing, cryptographically bound JSON artifact (with an equivalent `.hbgb` binary representation):

```json
{
  "format_version": 1,
  "checkpoint_hash": "hbg1:<blake3-256-of-canonical-payload>",
  "module_name": "durable_approval",
  "entry_fn": "main",
  "program_hash": "hbg1:<blake3-256-of-normalized-fn>",
  "suspended_effect": {
    "effect": "HumanApproval",
    "op": "request-approval",
    "channel": "ops",
    "prompt": "Deploy release v1.0 to production?"
  },
  "continuation": {
    "used": false,
    "frames": [
      {
        "kind": "LetBody",
        "var_name": "decision",
        "body": { "...": "serialized AST / CA-IR expression" },
        "env": { "...": "bound runtime values with taint tags" }
      }
    ]
  },
  "capabilities": {
    "fs": { "FsCap": { "dir": "/tmp/out", "mode": "rw" } },
    "approval": { "ApprovalCap": { "channel": "ops" } }
  },
  "schemas": { "...": "module schema table" },
  "functions": { "...": "module function table" },
  "trace": [
    { "kind": "FsWrite", "path": "/tmp/out/step1.log", "taint": "Trusted" },
    { "kind": "HumanApprovalRequested", "channel": "ops", "prompt": "Deploy release v1.0 to production?" }
  ]
}
```

### 3.3 Resume Integrity Guarantees

On `hbg resume <checkpoint.json> --input <payload>`:
1. **Tamper Detection:** Recomputes `BLAKE3("habogay.v1.checkpoint" || canonical_payload)`. If it differs from `checkpoint_hash`, resume aborts immediately with `E_CHECKPOINT_INTEGRITY`.
2. **One-Shot Durability:** Marks `continuation.used = true` (and optionally updates or invalidates the checkpoint) so replaying the same checkpoint cannot double-execute side effects unless explicitly forked for debugging.
3. **Zero Capability Amplification:** Only capabilities originally serialized in `capabilities` are restored; the resuming process cannot inject extra capabilities.
4. **Mandatory Tainting of Resume Input:** The `--input` payload is injected with taint **`Untrusted`**. The resumed continuation must therefore pass it through an audited `(sanitize ...)` boundary before any sensitive sink or security-critical branch.
