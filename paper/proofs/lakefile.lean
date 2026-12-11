import Lake
open Lake DSL

package «hbg_proofs» where
  leanOptions := #[
    ⟨`autoImplicit, false⟩
  ]

@[default_target]
lean_lib «Hbg» where
  srcDir := "."
