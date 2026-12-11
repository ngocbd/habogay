# Habogay Neuro-Symbolic `Infer<T>` Specification

This document specifies `Infer`, Habogay's first-class neuro-symbolic algebraic effect for invoking Large Language Models (LLMs) with **static schema enforcement**, **bounded capability budgets (`LlmCap`)**, and **mandatory `Untrusted` output tainting**.

---

## 1. Design Goals

Calling an LLM from an autonomous agent is fundamentally different from calling a deterministic pure function:
1. **Unbounded Cost:** A runaway agent loop can exhaust API budgets unless token usage is bounded by a statically scoped capability.
2. **Unstructured Output:** Raw text completions break downstream parsers unless constrained to a typed schema `T`.
3. **Adversarial Input / Prompt Injection:** Any LLM completion conditioned on external text (`Net`, `Fs`) is an **untrusted data source**. Treating LLM output as trusted code or trusted sink arguments is the root cause of indirect prompt injection.

Habogay addresses all three at the type-and-effect level.

---

## 2. Syntax & Typing Rule (`Infer<T>`)

### 2.1 Surface Syntax (BNF Excerpt)

```bnf
<llm-cap>     ::= "(LlmCap" ":max-tokens" <int> ")"
<infer-expr>  ::= "(perform" "Infer" "infer" <ident> <schema-ref> <expr> <expr> ")"
<schema-ref>  ::= "Str" | <upper-ident>
```

Arguments to `(perform Infer infer cap Schema prompt input)`:
1. `cap`: variable bound to `(LlmCap :max-tokens N)` in the capability context $C$.
2. `Schema`: target output type (`Str` or a declared `(schema Name (field ...)+)`).
3. `prompt`: developer system/instruction template — **MUST have type `Str@Trusted`**.
4. `input`: data payload fed to the model — may have type `Str@Trusted` or `Str@Untrusted`.

### 2.2 Formal Typing Rule

$$\frac{
  \begin{array}{c}
  C(\text{cap}) = \mathsf{LlmCap}\langle N \rangle \qquad N > 0 \qquad \mathsf{Infer} \in E \\
  \Gamma;\; C;\; pc \vdash e_{\text{prompt}} : \mathsf{Str} @ \mathsf{Trusted} \mid E_1 \qquad pc = \mathsf{Trusted} \\
  \Gamma;\; C;\; pc \vdash e_{\text{input}} : \mathsf{Str} @ \tau_{\text{in}} \mid E_2 \qquad \mathsf{ValidSchema}(T)
  \end{array}
}{
  \Gamma;\; C;\; pc \vdash (\texttt{perform Infer infer cap } T\; e_{\text{prompt}}\; e_{\text{input}}) : T @ \mathsf{Untrusted} \mid E_1 \cup E_2 \cup \{\mathsf{Infer}\}
}$$

### 2.3 Key Invariants Enforced by This Rule

1. **System Prompt Integrity:** `e_prompt` MUST be `Str@Trusted` (and evaluated under $pc = \mathsf{Trusted}$). Untrusted data cannot be concatenated into the instruction prompt; it MUST be passed exclusively through the separated `e_input` data channel.
2. **Mandatory `Untrusted` Return Taint:** Even if `e_input` is `Trusted`, the return type of `Infer<T>` is **always** `T @ Untrusted`. An LLM is never trusted as a security authority.
3. **Mandatory `Sanitizer` Before Sinks:** Because `Infer<T>` returns `T @ Untrusted`, passing its result (or any field projected from a schema record via `(get result field)`) directly into `fs-write`, `net-post`, or an `if` branch guarding a sink is **statically rejected** with `E_TAINT_SINK_VIOLATION` / `E_TAINT_IMPLICIT_FLOW` unless routed through `(sanitize :policy "..." ...)`.

---

## 3. Structured Schema Enforcement

When `Schema` is a declared `(schema S (field f1 T1) ... (field fk Tk))`:
- The runtime compiles `S` into a constrained-decoding JSON schema (or grammar) passed to the inference backend.
- Every field returned by the backend is validated against its declared `base-type` (`Str`, `Int`, `Bool`, `Unit`). Missing fields or type mismatches abort the inference call cleanly before returning to Habogay code.
- All fields of the returned record carry taint `Untrusted` (inherited from the record's `S @ Untrusted` type).

Example schema + safe usage:
```lisp
(schema ActionPlan
  (field action Str)
  (field summary Str))

;; Inside a function with (caps (llm (LlmCap :max-tokens 512)) ...):
(let ((raw-plan   (perform Infer infer llm ActionPlan "Extract safe action" raw-email))
      (raw-sum    (get raw-plan summary))
      (clean-sum  (sanitize :policy "strict-text" raw-sum)))
  (perform Fs fs-write fs "/tmp/out/summary.txt" clean-sum))
```

---

## 4. `LlmCap` Token & Cost Budget Accounting

`LlmCap` enforces both **static attenuation** and **dynamic token accounting**:

1. **Static Attenuation:**
   A parent function with `(llm (LlmCap :max-tokens 2000))` may delegate a strict sub-budget to a helper via:
   ```lisp
   (let ((sub-llm (attenuate llm (LlmCap :max-tokens 500))))
     (call helper sub-llm raw-text))
   ```
   Attempting `(attenuate llm (LlmCap :max-tokens 4000))` fails `hbg check` with `E_CAP_ATTENUATION_VIOLATION`.

2. **Dynamic Budget Consumption:**
   Each runtime `LlmCap` instance maintains a remaining token counter initialized to `max_tokens`. Each `infer` call deducts `tokens_prompt + tokens_completion`. If the request would exceed remaining tokens, the runtime aborts with `E_LLM_BUDGET_EXCEEDED` before dispatching the backend call.

3. **Deterministic Simulation / Offline Testing Mode:**
   The reference runtime (`hbg run`) provides a deterministic, pure mock inference handler for offline testing and CI verification: given `(Schema, prompt, input)`, it produces a schema-conforming `Value` tagged `Untrusted`, deducts deterministic token counts from `LlmCap`, and records `TraceEvent::Infer { schema, tokens_used, output_taint: Untrusted }`. Because `Infer` is an algebraic effect, production deployments simply install a live LLM handler at the outer runtime boundary without changing a single line of `.hbg` code or altering its BLAKE3 content hash.
