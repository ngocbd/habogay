# Habogay v2.0 — Complete Linux CLI & Backend Runtime Specification

Habogay v2.0 extends the formally verified core calculus ($\lambda_{\text{HBG}}$) into a complete, general-purpose Linux programming language capable of building **production CLI tools**, **HTTP + SQLite REST backends**, and **standalone ELF executables** — while preserving 100% of Habogay's static Object Capability (OCap), Information-Flow Taint (`Trusted ⊑ Untrusted`), Algebraic Effect, and BLAKE3 Content-Addressed IR guarantees.

---

## 1. Multi-File Modules (`import`)

Modules can import schemas and helper functions from other `.hbg` files using relative paths:

```lisp
(module my_cli
  (import "lib/format.hbg")
  ...)
```

- `hbg check`, `hbg hash`, `hbg run`, `hbg serve`, and `hbg build` automatically resolve `(import ...)` recursively with cycle detection (`E_IMPORT_CYCLE`) and merge all definitions into a single canonical content-addressed module.
- Imported modules' `main` functions are ignored so runnable files can also be reused as libraries.

---

## 2. Standard Types, Lists, Recursion, and Pure Stdlib (`std`)

### Types
- Primitives: `Unit`, `Bool`, `Int`, `Str`
- Lists: `List<T>` or `(List T)` (e.g., `List<Str>`, `List<Str>@Untrusted`)
- Built-in Schemas (automatically available in every module):
  - `HttpRequest`: `(field method Str) (field path Str) (field query Str) (field body Str)`
  - `HttpResponse`: `(field status Int) (field content_type Str) (field body Str)`

### Extended Binary Operators (`binop`)
`+`, `-`, `*`, `/`, `%`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `concat`, `and`, `or`

### Pure Taint-Preserving Stdlib (`std`)
Every `(std <op> ...)` operation propagates taint monotonically (`out_taint = join(arg_1.taint, ..., arg_n.taint)`):

| Category | Operations |
|---|---|
| Boolean | `not` |
| Strings | `str-len`, `str-contains`, `str-starts-with`, `str-ends-with`, `str-trim`, `str-lower`, `str-upper`, `str-split`, `str-replace`, `str-slice`, `int-to-str`, `str-to-int` |
| Lists | `(list <T> ...)`, `list-len`, `list-get`, `list-push`, `list-join`, `list-contains` |
| JSON (`serde_json`) | `json-get`, `json-obj`, `json-escape`, `json-array-len`, `json-array-get` |
| Hashing (`blake3`) | `blake3` |

---

## 3. Linux OS Effects & Capabilities

All Linux OS resources are strictly gated by capability tokens and static taint tracking:

### 3.1 `Cli` Effect & `CliCap`
```lisp
(CliCap :allow-env ("USER" "PORT") :allow-args true :allow-stdio true)
```
- `cli-args` → `List<Str>@Untrusted`
- `cli-arg` `(cap, idx: Int, default: Str)` → `Str@Untrusted`
- `cli-env` `(cap, key: Str@Trusted)` → `Str@Untrusted` (must be in `:allow-env`)
- `cli-print` / `cli-eprint` `(cap, msg: Str@Trusted)` → `Unit@Trusted`
- `cli-read-line` `(cap)` → `Str@Untrusted`

### 3.2 `Proc` Effect & `ProcCap` (Zero Shell Injection)
```lisp
(ProcCap :bins ("uname" "git"))
```
- `proc-exec` `(cap, bin: Str@Trusted, args: List<Str>@Trusted)` → `Str@Untrusted`
- Executed directly via `execve` (`std::process::Command`), never via `/bin/sh -c`.
- Rejects any binary outside `:bins` (`E_CAP_SCOPE_VIOLATION`) and any `Untrusted` binary or argument (`E_TAINT_SINK_VIOLATION`).

### 3.3 `Sql` Effect & `SqlCap` (Bundled SQLite via `rusqlite`)
```lisp
(SqlCap :db "/tmp/app.db" :tables ("tasks" "audit") :mode "rw")
```
- `sql-exec` `(cap, sql: Str@Trusted, params: List<Str>@Trusted)` → `Int@Trusted`
- `sql-query` `(cap, sql: Str@Trusted, params: List<Str>@Trusted)` → `Str@Untrusted` (JSON array)
- Static + runtime enforcement:
  1. SQL query template MUST be `Trusted` (string concatenation with untrusted HTTP/CLI/LLM data fails `hbg check`).
  2. Multi-statement `;` SQL is rejected.
  3. Every referenced table MUST be in `SqlCap :tables`.
  4. Parameters are bound safely via SQLite `?` prepared statements.

### 3.4 `Http` Effect & `HttpServerCap` (Linux HTTP/1.1 Server via `tiny_http`)
```lisp
(HttpServerCap :bind "127.0.0.1:8080" :routes ("/health" "/api/tasks" "/api/tasks/*"))
```
- `(perform Http http-serve http_cap handle_request db_cap ...)`
- Handler signature enforced statically:
  - `(params (req HttpRequest@Untrusted))`
  - `(ret HttpResponse@Trusted)`
  - All capabilities required by the handler must be attenuated from capabilities passed to `http-serve`.
- Requests to routes outside `:routes` are automatically rejected with HTTP `404` before invoking handler code.

### 3.5 Extended `Fs` & Live `Net` (`ureq`) / `Clock`
- New `Fs` ops: `fs-exists`, `fs-list` (`List<Str>@Untrusted`), `fs-append`
- Pass `--live` to `hbg run` (automatically enabled in `hbg serve` and `hbg build` executables) for live HTTP/HTTPS via `ureq` and real Unix epoch wall-clock time.

---

## 4. Expanded Audited Sanitizers

| Policy | Guarantee |
|---|---|
| `strict-text` | Strips control chars, `;`, `\|`, `&`, `` ` ``, `$`, `..` (up to 16 KiB) |
| `alnum-ident` | `[A-Za-z0-9_.-]+`, no `..`, max 128 chars |
| `approval-token` | Exact `"approved"` or `"rejected"` |
| `path-segment` | Single clean filename without `/`, `\`, `..`, NUL |
| `int-str` | Valid canonical 64-bit signed integer string |
| `safe-json` | Parses via `serde_json` and re-serializes canonical JSON |
| `sql-param` | Validated UTF-8 parameter (no NUL, <= 8 KiB) for prepared statements |
| `cli-flag` | Safe `execve` CLI argument without control chars or NUL |
| `http-route` | Clean `/...` route path without `..`, CRLF, or NUL |

---

## 5. Standalone Linux Binaries & Developer CLI

```bash
# Scaffold a new Linux CLI or HTTP+SQLite backend project
hbg init ./my-service --template backend

# Statically verify (resolves all imports)
hbg check examples/08_linux_http_backend.hbg

# Run a Linux CLI tool with real args
hbg run --live --quiet-outcome examples/07_linux_cli_tool.hbg -- prod_node_01

# Serve a Linux HTTP+SQLite backend
hbg serve examples/08_linux_http_backend.hbg --bind 127.0.0.1:8080

# Compile a verified .hbg project into a tamper-evident standalone Linux ELF binary
hbg build examples/07_linux_cli_tool.hbg -o ./hbg-sysinfo
./hbg-sysinfo prod_node_01

# Interactive REPL
hbg repl
```

Every binary produced by `hbg build` embeds the verified module with a `HBGEXE1` trailer sealed by a domain-separated **BLAKE3** integrity digest (`habogay.v1.exe`). Tampering with the executable fails startup integrity verification immediately.
