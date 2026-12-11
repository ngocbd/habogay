# Habogay Object Capabilities & Static Taint Tracking Specification

This document defines Habogay's two-point information-flow security lattice, explicit and implicit taint propagation rules, object-capability (OCap) attenuation rules, and the `Sanitizer` declassification boundary contract.

---

## 1. Security Lattice (`Taint`)

Every value expression $e$ is assigned a tainted type $T @ \tau$, where $\tau \in \mathcal{L}$ belongs to the two-point lattice:

$$\mathcal{L} = \{ \mathsf{Trusted}, \mathsf{Untrusted} \}, \qquad \mathsf{Trusted} \sqsubseteq \mathsf{Untrusted}.$$

### 1.1 Lattice Operations

| Operation | Definition |
| :--- | :--- |
| Order ($\sqsubseteq$) | $\mathsf{Trusted} \sqsubseteq \mathsf{Trusted}$, $\mathsf{Trusted} \sqsubseteq \mathsf{Untrusted}$, $\mathsf{Untrusted} \sqsubseteq \mathsf{Untrusted}$. ($\mathsf{Untrusted} \not\sqsubseteq \mathsf{Trusted}$.) |
| Join ($\sqcup$) | $\mathsf{Trusted} \sqcup \mathsf{Trusted} = \mathsf{Trusted}$; otherwise $\mathsf{Untrusted}$. |
| Meet ($\sqcap$) | $\mathsf{Untrusted} \sqcap \mathsf{Untrusted} = \mathsf{Untrusted}$; otherwise $\mathsf{Trusted}$. |

### 1.2 Typing Judgment Form

The static judgment has the form:

$$\Gamma;\; C;\; pc \vdash e : T @ \tau \;\mid\; E$$

where:
- $\Gamma$: typing context mapping lexical variables to $T @ \tau$.
- $C$: capability context mapping capability variables to concrete `Cap` specifications.
- $pc \in \mathcal{L}$: program-counter (control-flow) taint level, tracking implicit flows from branch conditions.
- $T @ \tau$: resulting base type and taint label.
- $E \subseteq \mathsf{Eff}$: set (row) of algebraic effects that $e$ may perform.

---

## 2. Taint Propagation Rules

### 2.1 Literals and Variables
- **Literals:** `unit`, `true`, `false`, integers, and string literals have taint $\mathsf{Trusted}$ (lifted to $pc$ under a tainted branch, i.e., $\mathsf{Trusted} \sqcup pc = pc$ or checked at sinks via $pc$).
- **Variables:** If $x : T @ \tau \in \Gamma$, then $\Gamma; C; pc \vdash x : T @ \tau \mid \emptyset$.

### 2.2 Binary Operations (Explicit Flow Join)
For `(binop op e1 e2)`:
If $e_1 : T_1 @ \tau_1 \mid E_1$ and $e_2 : T_2 @ \tau_2 \mid E_2$, then:
$$\Gamma; C; pc \vdash (\texttt{binop}\; op\; e_1\; e_2) : T_{\text{res}} @ (\tau_1 \sqcup \tau_2) \mid E_1 \cup E_2.$$

### 2.3 Records and Projections
- **Record construction:** `(record S (f1 e1) ... (fn en))` receives aggregate taint $\tau = \bigsqcup_{i=1}^n \tau_i$ (and each field inherits the record's taint when projected).
- **Field projection:** If $e : S @ \tau$ where schema $S$ has `(field f T_f)`, then `(get e f) : T_f @ \tau`.

### 2.4 Conditionals (Implicit Flow Protection)
For `(if cond e_then e_else)`:
1. Check $\Gamma; C; pc \vdash \text{cond} : \mathsf{Bool} @ \tau_c \mid E_c$.
2. Evaluate both branches under the elevated program counter $pc' = pc \sqcup \tau_c$:
   - $\Gamma; C; pc' \vdash e_{\text{then}} : T @ \tau_1 \mid E_1$
   - $\Gamma; C; pc' \vdash e_{\text{else}} : T @ \tau_2 \mid E_2$
3. The result type is $T @ (\tau_c \sqcup \tau_1 \sqcup \tau_2) \mid E_c \cup E_1 \cup E_2$.

**Implicit Flow Consequence:** If `cond` is `Untrusted`, then $pc' = \mathsf{Untrusted}$. Any sensitive sink inside `e_then` or `e_else` requires $pc' = \mathsf{Trusted}$, so leaking an untrusted bit via conditional file writes or network POSTs is **statically rejected** with `E_TAINT_IMPLICIT_FLOW`.

### 2.5 Taint Sources vs. Sensitive Sinks

| Category | Operations | Rule |
| :--- | :--- | :--- |
| **Untrusted Sources** | `net-get`, `net-post`, `fs-read`, `infer`, `request-approval` | Return taint is **unconditionally `Untrusted`**, regardless of argument taint. |
| **Trusted Sources** | literals, `clock-now`, `sanitize` | Return taint is `Trusted`. |
| **Sensitive Sinks** | `fs-write` (`path`, `data`), `net-post` (`url`, `body`), `fs-read` (`path`), `request-approval` (`prompt`), `infer` (`prompt`) | Require `arg_taint == Trusted` **AND** `pc == Trusted`. Violations fail check-time with `E_TAINT_SINK_VIOLATION` or `E_TAINT_IMPLICIT_FLOW`. |

*(Future/extensible sinks such as `SqlExec` and `Shell` follow the identical sink rule: all command/query template and parameter inputs must be `Trusted` under `pc = Trusted`.)*

---

## 3. Object Capabilities (OCap) & Attenuation Rules

Capabilities are first-class, unforgeable tokens bound in `(caps ...)` or derived via `(attenuate c TargetCap)`. There is **no constructor expression** in user code that synthesizes a capability out of thin air.

### 3.1 Capability Syntax (BNF Excerpt)

```bnf
<cap-type> ::= "(NetCap" ":host" <string> ":methods" "(" <string>+ ")" ")"
             | "(FsCap" ":dir" <string> ":mode" <fs-mode> ")"
             | "(LlmCap" ":max-tokens" <int> ")"
             | "(ClockCap)"
             | "(ApprovalCap" ":channel" <string> ")"
```

### 3.2 Attenuation Preorder ($\preceq_{\text{cap}}$)

A parent capability $c_p$ may be attenuated to a child capability $c_c$ via `(attenuate c_p c_c)` if and only if $c_c \preceq_{\text{cap}} c_p$:

1. **`NetCap` Attenuation:**
   $$\mathsf{NetCap}\langle h_c, M_c \rangle \preceq_{\text{cap}} \mathsf{NetCap}\langle h_p, M_p \rangle \iff \mathsf{hostMatch}(h_c, h_p) \;\land\; M_c \subseteq M_p \;\land\; M_c \neq \emptyset$$
   where $\mathsf{hostMatch}(h_c, h_p)$ holds iff $h_c = h_p$ or $h_p = \texttt{"*."} \mathbin{\|} d$ and $h_c$ ends with $\texttt{"."} \mathbin{\|} d$ (and contains no path/userinfo characters).

2. **`FsCap` Attenuation:**
   $$\mathsf{FsCap}\langle d_c, m_c \rangle \preceq_{\text{cap}} \mathsf{FsCap}\langle d_p, m_p \rangle \iff \mathsf{dirSubpath}(d_c, d_p) \;\land\; \mathsf{modeLe}(m_c, m_p)$$
   where:
   - $\mathsf{dirSubpath}(d_c, d_p)$ normalizes clean absolute paths (rejecting any `..` segment) and checks that $d_c = d_p$ or $d_c$ starts with $d_p + \texttt{"/"}$.
   - $\mathsf{modeLe}$: `"r" <= "r"`, `"w" <= "w"`, `"r" <= "rw"`, `"w" <= "rw"`, `"rw" <= "rw"`.

3. **`LlmCap` Attenuation:**
   $$\mathsf{LlmCap}\langle n_c \rangle \preceq_{\text{cap}} \mathsf{LlmCap}\langle n_p \rangle \iff 0 < n_c \le n_p.$$

4. **`ClockCap` Attenuation:**
   $$\mathsf{ClockCap} \preceq_{\text{cap}} \mathsf{ClockCap}.$$

5. **`ApprovalCap` Attenuation:**
   $$\mathsf{ApprovalCap}\langle ch_c \rangle \preceq_{\text{cap}} \mathsf{ApprovalCap}\langle ch_p \rangle \iff ch_c = ch_p.$$

Attempting `(attenuate c TargetCap)` where $\neg(\text{TargetCap} \preceq_{\text{cap}} C(c))$ is statically rejected with `E_CAP_ATTENUATION_VIOLATION`.

### 3.3 Static Scope Verification at `perform` Sites

When checking `(perform Eff op cap_var args...)`:
1. `cap_var` must exist in $C$ with the matching capability variant for `Eff`; otherwise reject with `E_CAP_MISSING`.
2. `Eff` must be declared in the enclosing function's `(eff ...)` row or handled by an enclosing `(handle ...)`; otherwise reject with `E_EFFECT_UNHANDLED`.
3. **Static Literal Scope Check:**
   - For `net-get`: capability must permit `"GET"`. If `url` is a compile-time string literal, its parsed host MUST satisfy $\mathsf{hostMatch}(\text{url.host}, \text{cap.host})$; otherwise reject with `E_CAP_SCOPE_VIOLATION`.
   - For `net-post`: capability must permit `"POST"`. If `url` is a literal, host must satisfy $\mathsf{hostMatch}$; otherwise reject with `E_CAP_SCOPE_VIOLATION`.
   - For `fs-read`: capability mode must include `"r"` (`"r"` or `"rw"`). If `path` is a literal, $\mathsf{dirSubpath}(\text{path}, \text{cap.dir})$ must hold; otherwise reject with `E_CAP_SCOPE_VIOLATION`.
   - For `fs-write`: capability mode must include `"w"` (`"w"` or `"rw"`). If `path` is a literal, $\mathsf{dirSubpath}(\text{path}, \text{cap.dir})$ must hold; otherwise reject with `E_CAP_SCOPE_VIOLATION`.
4. **Dynamic Backup Check:** For dynamically computed URLs or paths (which must still be `Trusted` for sinks), the runtime re-validates the exact same `hostMatch` / `dirSubpath` predicate against the runtime capability token before executing any host I/O.

---

## 4. `Sanitizer` Boundary Contract

Declassification from `Untrusted` to `Trusted` is permitted **exclusively** through the explicit `(sanitize :policy "<name>" expr)` form.

```bnf
<sanitize-expr> ::= "(sanitize" ":policy" <string> <expr> ")"
```

### 4.1 Typing Rule

$$\frac{\Gamma;\; C;\; pc \vdash e : T @ \tau \;\mid\; E \qquad \text{policy} \in \mathsf{AuditedPolicies}}{\Gamma;\; C;\; pc \vdash (\texttt{sanitize}\; \texttt{:policy}\; \text{policy}\; e) : T @ \mathsf{Trusted} \;\mid\; E}$$

### 4.2 Audited Policy Registry (v1)

Every `sanitize` invocation must name a registered, deterministic, side-effect-free policy:

| Policy Name | Applicable Types | Validation & Canonicalization Contract |
| :--- | :--- | :--- |
| `"strict-text"` | `Str`, `Record` | Rejects or strips ASCII control chars (`< 0x20` except `\n`, `\t`), shell metacharacters (`;`, `\|`, `&`, `` ` ``, `$`, `$(`), path traversal (`..`), and enforces max length `4096` bytes. Applied recursively to all `Str` fields of a `Record`. |
| `"alnum-ident"` | `Str` | Requires every character to match `[a-zA-Z0-9_\-.]`, non-empty, no `..`, max length `128`. Fails at runtime if violated. |
| `"approval-token"` | `Str` | Trims whitespace and requires exact membership in `{"approved", "rejected"}`. Fails at runtime otherwise. |
| `"path-segment"` | `Str` | Rejects `/`, `\`, `..`, NUL bytes, and empty strings; max length `128`. |

### 4.3 Auditability & Non-Bypassability
1. Unknown policy names fail static verification with `E_UNKNOWN_SANITIZER_POLICY`.
2. Every runtime execution of `sanitize` emits a structured `TraceEvent::Sanitize { policy, input_hash, output_hash }` audit record.
3. Because the type checker prohibits `Untrusted -> Trusted` coercions anywhere outside `sanitize`, auditing an entire Habogay module's attack surface reduces to inspecting its explicit `(sanitize ...)` call sites and `(caps ...)` declarations.

---

## 5. Diagnostic Error Codes

`hbg check` emits deterministic JSON diagnostics using the following error codes:

| Code | Meaning |
| :--- | :--- |
| `E_TYPE_MISMATCH` | Operand or return base type does not match expected type. |
| `E_UNBOUND_VAR` | Reference to an undefined variable or function. |
| `E_EFFECT_UNHANDLED` | Performed effect is not in enclosing function's `(eff ...)` row or handler. |
| `E_CAP_MISSING` | Required capability token is missing or has the wrong capability kind. |
| `E_CAP_SCOPE_VIOLATION` | Performed operation exceeds capability host, HTTP method, directory prefix, or fs mode. |
| `E_CAP_ATTENUATION_VIOLATION` | `(attenuate c Target)` attempts to widen or change a capability outside $\preceq_{\text{cap}}$. |
| `E_TAINT_SINK_VIOLATION` | An `Untrusted` value flows directly into a sensitive sink parameter. |
| `E_TAINT_IMPLICIT_FLOW` | A sensitive sink is executed under an `Untrusted` control-flow context ($pc = \mathsf{Untrusted}$). |
| `E_TAINT_RETURN_MISMATCH` | Function body returns `Untrusted` when declared `(ret T@Trusted)`. |
| `E_UNKNOWN_SANITIZER_POLICY` | `(sanitize :policy ...)` references an unregistered sanitizer policy. |
| `E_LLM_BUDGET_EXCEEDED` | Static or dynamic `Infer` request exceeds `LlmCap` token budget. |
| `E_CONTINUATION_AFFINE_VIOLATION` | Delimited continuation `k` is resumed more than once. |
