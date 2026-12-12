# Contributing to Habogay (`hbg`)

Contributions across the formal specification, Lean 4 proofs, Rust kernel, and BunJS SDK are welcome!

## Verification Checklist Before Opening a PR

1. **Rust Kernel (`crates/hbg/`):**
   ```bash
   cargo test --all-targets
   cargo clippy --all-targets -- -D warnings
   ```
   `#![forbid(unsafe_code)]` must remain enabled on both library and binary targets.

2. **Lean 4 Proofs (`paper/proofs/`):**
   ```bash
   cd paper/proofs && lake build
   grep -rnE "\b(sorry|admit|axiom)\b" Hbg/ && exit 1 || true
   ```
   Zero `sorry`, zero `admit`, and zero custom `axiom` declarations are permitted.

3. **BunJS SDK (`packages/habogay-bun/`):**
   ```bash
   cargo build
   cd packages/habogay-bun && bun test
   ```

4. **Academic Paper (`paper/`):**
   ```bash
   cd paper && make
   ```
