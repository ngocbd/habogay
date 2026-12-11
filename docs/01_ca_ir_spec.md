# Habogay Content-Addressed IR Specification (`.hbg` & `.hbgb`)

This document specifies the surface S-expression grammar (`.hbg`), canonical De Bruijn normalization (including recursive definitions), binary wire format (`.hbgb`), and BLAKE3 content-addressing rules for Habogay v1.

---

## 1. Surface Syntax (`.hbg`) — Concrete BNF Grammar

Habogay uses an unambiguous, low-token S-expression syntax. Line comments start with `;` and extend to `\n`.

```bnf
<program>      ::= "(module" <ident> <decl>* ")"

<decl>         ::= <schema-decl>
                 | <fn-decl>

<schema-decl>  ::= "(schema" <upper-ident> <field-decl>+ ")"
<field-decl>   ::= "(field" <ident> <base-type> ")"

<fn-decl>      ::= "(fn" <ident>
                     "(params" <param-decl>* ")"
                     "(caps" <cap-param>* ")"
                     "(eff" <eff-label>* ")"
                     "(ret" <tainted-type> ")"
                     <expr> ")"

<param-decl>   ::= "(" <ident> <tainted-type> ")"
<cap-param>    ::= "(" <ident> <cap-type> ")"

<tainted-type> ::= <base-type> "@" <taint>
                 | <base-type>                      ; defaults to @Trusted

<base-type>    ::= "Unit" | "Bool" | "Int" | "Str"
                 | <upper-ident>                    ; named schema record type
                 | "(Record" <field-decl>+ ")"
                 | "(Fn" "(" <tainted-type>* ")"
                         "(caps" <cap-type>* ")"
                         "(eff" <eff-label>* ")"
                         "->" <tainted-type> ")"

<taint>        ::= "Trusted" | "Untrusted"

<eff-label>    ::= "Net" | "Fs" | "Clock" | "HumanApproval" | "Infer"

<cap-type>     ::= "(NetCap" ":host" <string> ":methods" "(" <string>+ ")" ")"
                 | "(FsCap" ":dir" <string> ":mode" <fs-mode> ")"
                 | "(LlmCap" ":max-tokens" <int> ")"
                 | "(ClockCap)"
                 | "(ApprovalCap" ":channel" <string> ")"

<fs-mode>      ::= "\"r\"" | "\"w\"" | "\"rw\""

<expr>         ::= <literal>
                 | <ident>                          ; variable or function reference
                 | "(let" "(" <binding>+ ")" <expr> ")"
                 | "(if" <expr> <expr> <expr> ")"
                 | "(lam" "(" <param-decl>* ")" <expr> ")"
                 | "(fix" <ident> "(" <param-decl>+ ")" <tainted-type> <expr> ")"
                 | "(call" <expr> <arg>* ")"
                 | "(binop" <op> <expr> <expr> ")"
                 | "(record" <upper-ident> <field-init>+ ")"
                 | "(get" <expr> <ident> ")"
                 | "(attenuate" <ident> <cap-type> ")"
                 | "(sanitize" ":policy" <string> <expr> ")"
                 | "(perform" "Infer" "infer" <ident> <schema-ref> <expr> <expr> ")"
                 | "(perform" <eff-label> <eff-op> <expr>* ")"
                 | "(handle" <expr> "(with" <ret-clause> <op-clause>* ")" ")"
                 | "(resume" <ident> <expr> ")"
                 | "(seq" <expr>+ ")"

<schema-ref>   ::= "Str" | <upper-ident>

<binding>      ::= "(" <ident> <expr> ")"
<field-init>   ::= "(" <ident> <expr> ")"
<arg>          ::= <expr>
<op>           ::= "+" | "-" | "*" | "==" | "!=" | "<" | "<=" | "concat" | "and" | "or"

<eff-op>       ::= "net-get" | "net-post"
                 | "fs-read" | "fs-write"
                 | "clock-now"
                 | "request-approval"
                 | "infer"

<ret-clause>   ::= "(return" "(" <ident> ")" <expr> ")"
<op-clause>    ::= "(op" <eff-label> <eff-op> "(" <ident> <ident> ")" <expr> ")"

<literal>      ::= "unit" | "true" | "false" | <int> | <string>
<ident>        ::= [a-z_][a-zA-Z0-9_\-?]*
<upper-ident>  ::= [A-Z][a-zA-Z0-9_]*
<int>          ::= "-"? [0-9]+
<string>       ::= "\"" ([^"\\] | "\\" .)* "\""
```

### 1.1 Effect Operation Signatures (Canonical Reference)

Every `(perform <Eff> <op> ...)` takes the authorizing capability token as its first argument:

| Effect | Operation | Arguments | Result Type & Taint |
| :--- | :--- | :--- | :--- |
| `Net` | `net-get` | `cap: NetCap`, `url: Str@τ` | `Str@Untrusted` |
| `Net` | `net-post` | `cap: NetCap`, `url: Str@Trusted`, `body: Str@Trusted` | `Str@Untrusted` |
| `Fs` | `fs-read` | `cap: FsCap`, `path: Str@Trusted` | `Str@Untrusted` |
| `Fs` | `fs-write` | `cap: FsCap`, `path: Str@Trusted`, `data: Str@Trusted` | `Unit@Trusted` |
| `Clock` | `clock-now` | `cap: ClockCap` | `Int@Trusted` |
| `HumanApproval` | `request-approval` | `cap: ApprovalCap`, `prompt: Str@Trusted` | `Str@Untrusted` |
| `Infer` | `infer` | `cap: LlmCap`, `schema: TypeRef`, `prompt: Str@Trusted`, `input: Str@τ` | `Schema@Untrusted` |

*(Note: `infer` accepts a schema type name or `Str` as its second operand; see [`docs/04_neuro_symbolic.md`](./04_neuro_symbolic.md).)*

---

## 2. Canonical De Bruijn Normalization

To guarantee **alpha-equivalence** (renaming local variables, parameters, or capability bindings yields the exact same content hash), every AST is normalized into a nameless **CA-IR** before hashing or binary serialization.

### 2.1 Variable Indexing Rules

Let $\rho : \text{List}\langle \text{Ident} \rangle$ be the lexical binding stack where index `0` is the innermost (most recently bound) identifier.

1. **Function Entry:** Parameters are pushed left-to-right, followed by capability parameters left-to-right. Thus, for `(params (x T1) (y T2))` and `(caps (c1 C1))`, `c1` gets index `0`, `y` gets index `1`, `x` gets index `2`.
2. **`let` Bindings:** `(let ((x1 e1) (x2 e2)) body)` is desugared sequentially (`let*` semantics): `e1` is normalized under $\rho$, `e2` under `x1 :: ρ`, and `body` under `x2 :: x1 :: ρ`.
3. **Lambda (`lam`):** Parameters `(p1 ... pk)` are pushed left-to-right onto $\rho$; the body is normalized under `pk :: ... :: p1 :: ρ`.
4. **Effect Handlers (`handle`):**
   - In `(return (x) e_ret)`, `e_ret` is normalized under `x :: ρ`.
   - In `(op E o (arg k) e_h)`, `e_h` is normalized under `k :: arg :: ρ` (`k` is index `0`, `arg` is index `1`).
5. **Free/Top-Level References:** References to other functions in the module (or external content-addressed definitions) are replaced by `(Ref <blake3-hash>)` in dependency order.

### 2.2 Recursion via Fixed-Point & Self-Hash

Direct recursion cannot embed its own hash literally without circularity. Habogay resolves recursion using two canonical mechanisms:

1. **Local Fixed-Point Combinator (`fix`):**
   `(fix f ((x1 T1) ...) Tret body)` binds the recursive self-reference `f` at the outermost slot of the `fix` binder (pushed before `x1 ... xk`), normalized as a nameless `Fix(param_types, ret_type, norm(body))`.
2. **Top-Level Self-Recursion (`SelfRef`):**
   When a top-level function `fn foo` references itself, the normalizer emits the sentinel node `SelfRef(0)` instead of `Ref(hash)`. For mutually recursive cycles $\{f_1, \dots, f_n\}$, functions are ordered lexicographically by their cycle-erased structural hash and normalized as a single SCC group `(MutualGroup [f_1, ..., f_n])` referencing cycle members via `SccRef(index)`.
   The final BLAKE3 hash of each member is `BLAKE3("habogay.v1.scc-member" || group_hash || u32_le(index))`.

### 2.3 Canonical Ordering of Unordered Sets

To make hashes invariant under harmless permutation of sets:
- **Effect Rows (`eff`):** Deduplicated and sorted canonically by discriminant (`Clock < Fs < HumanApproval < Infer < Net`).
- **Capability Methods (`NetCap.methods`):** Deduplicated and sorted lexicographically (`"DELETE" < "GET" < "POST" < "PUT"`).
- **Schema Fields:** Sorted lexicographically by field name when computing structural schema hashes.
- **Handler Clauses:** Sorted by `(Eff, eff-op)` discriminant.

---

## 3. Binary Encoding (`.hbgb`)

Every normalized CA-IR module or function serializes to a canonical, deterministic byte stream `.hbgb`:

```text
+---------------------------------------------------------------+
| Magic: 4 bytes = 0x48 0x42 0x47 0x31 ("HBG1")                 |
| Format Version: u8 = 0x01                                     |
| Kind: u8 (0x01 = Expr, 0x02 = Function, 0x03 = Module)        |
| Payload: Canonical Tagged TLV Stream (little-endian)          |
| Trailing Hash: 32 bytes (BLAKE3-256 of domain-tagged payload) |
+---------------------------------------------------------------+
```

### 3.1 Primitive Encodings
- `u8`: 1 raw byte.
- `u32`, `i64`: fixed-width little-endian (`4` / `8` bytes).
- `Str`: `u32_le(byte_len) || utf8_bytes`.
- `List<X>`: `u32_le(count) || encode(x_0) || ... || encode(x_{n-1})`.

### 3.2 AST & Type Node Tags (Selected Table)

| Tag | Node | Payload |
| :--- | :--- | :--- |
| `0x01` | `Var` | `u32(debruijn_index)` |
| `0x02` | `SelfRef` | `u32(scc_index)` |
| `0x03` | `HashRef` | `[u8; 32]` |
| `0x10` | `LitUnit` | *(empty)* |
| `0x11` | `LitBool` | `u8(0 \| 1)` |
| `0x12` | `LitInt` | `i64` |
| `0x13` | `LitStr` | `Str` |
| `0x20` | `Let` | `encode(rhs) \|\| encode(body)` |
| `0x21` | `If` | `encode(cond) \|\| encode(then) \|\| encode(else)` |
| `0x22` | `Lam` | `List<TaintedType> \|\| encode(body)` |
| `0x23` | `Fix` | `List<TaintedType> \|\| TaintedType \|\| encode(body)` |
| `0x24` | `Call` | `encode(callee) \|\| List<Expr>` |
| `0x25` | `BinOp` | `u8(op_tag) \|\| encode(lhs) \|\| encode(rhs)` |
| `0x26` | `Record` | `Str(schema_name) \|\| List<(Str, Expr)>` |
| `0x27` | `Get` | `encode(expr) \|\| Str(field)` |
| `0x28` | `Seq` | `List<Expr>` |
| `0x30` | `Attenuate` | `u32(cap_debruijn) \|\| encode(CapType)` |
| `0x31` | `Sanitize` | `Str(policy) \|\| encode(expr)` |
| `0x32` | `Perform` | `u8(eff_tag) \|\| u8(op_tag) \|\| List<Expr>` |
| `0x33` | `Handle` | `encode(body) \|\| encode(ret) \|\| List<OpClause>` |
| `0x34` | `Resume` | `u32(k_debruijn) \|\| encode(expr)` |

Function headers encode:
`List<TaintedType>(params) || List<CapType>(caps) || List<u8>(sorted_effs) || TaintedType(ret) || encode(body)`.

Notice that **parameter names and local variable names are completely absent** from `.hbgb`, while **types, effect rows, OCap constraints, and taint signatures are included verbatim**.

---

## 4. BLAKE3 Content Addressing & Domain Separation

All content hashes use **BLAKE3-256** (`derive_key` mode) with explicit versioned domain separation strings to prevent cross-context collision attacks:

| Artifact | BLAKE3 `derive_key` Context String | Hash Input |
| :--- | :--- | :--- |
| Expression / Term | `"habogay.v1.ast"` | Canonical binary encoding of normalized `Expr` |
| Function Definition | `"habogay.v1.fn"` | Canonical encoding of signature (`params`, `caps`, `eff`, `ret`) + normalized body |
| Schema Definition | `"habogay.v1.schema"` | Canonical encoding of sorted `(field, base_type)` list |
| Module Snapshot | `"habogay.v1.module"` | Sorted list of `(schema_hash)` + `(fn_name, fn_hash)` |
| Durable Checkpoint | `"habogay.v1.checkpoint"` | Program `fn_hash` + continuation frame stack + serialized environment |

Hashes are formatted in CLI output and JSON checkpoints as `hbg1:<64-lowercase-hex-chars>`.

### 4.1 Alpha-Equivalence Property

**Proposition (Alpha-Equivalence):** If functions $f$ and $f'$ differ solely by consistent $\alpha$-renaming of bound parameters, capability variables, `let`-bindings, or handler binders, then:
$$\text{Normalize}(f) = \text{Normalize}(f') \implies \text{BLAKE3}_{\text{fn}}(f) = \text{BLAKE3}_{\text{fn}}(f').$$

This property is enforced by construction and tested automatically in `crates/hbg/tests/integration.rs`.
