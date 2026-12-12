import Hbg.Syntax
import Hbg.Semantics

namespace Hbg

/-- Variable typing context mapping De Bruijn indices to `(Ty × Taint)`. -/
abbrev Ctx := List (Ty × Taint)

/-- Static capability context mapping capability indices to `CapScope`. -/
abbrev CapCtx := List CapScope

/--
Inductive static typing judgment `HasTypePC Γ C pc e t τ` unifying:
- Base types (`Ty`),
- Fine-grained OCap scope & attenuation (`NetCap`, `FsCap`, `LlmCap`, `McpCap`, `BreakGlassCap`),
- Explicit taint propagation (`Taint.join`) and `Sanitizer` declassification,
- Implicit-flow control-context tracking (`pc : Taint`, raised in `ifElse`),
- Strict `Trusted` payload and `pc = Trusted` requirements on sensitive sinks
  (`fsWrite`, `netPost`, `infer` system prompt, and `breakGlass`).
-/
inductive HasTypePC : Ctx → CapCtx → Taint → Expr → Ty → Taint → Prop where
  | litUnit {Γ C pc τ} :
      HasTypePC Γ C pc (.litUnit τ) .unit τ
  | litBool {Γ C pc b τ} :
      HasTypePC Γ C pc (.litBool b τ) .bool τ
  | litInt {Γ C pc n τ} :
      HasTypePC Γ C pc (.litInt n τ) .int τ
  | litStr {Γ C pc s τ} :
      HasTypePC Γ C pc (.litStr s τ) .str τ
  | var {Γ C pc idx t τ} :
      Γ[idx]? = some (t, τ) →
      HasTypePC Γ C pc (.var idx) t τ
  | letIn {Γ C pc rhs body t1 τ1 t2 τ2} :
      HasTypePC Γ C pc rhs t1 τ1 →
      HasTypePC ((t1, τ1) :: Γ) C pc body t2 τ2 →
      HasTypePC Γ C pc (.letIn rhs body) t2 τ2
  | ifElse {Γ C pc cond tBranch eBranch t τc τ1 τ2} :
      HasTypePC Γ C pc cond .bool τc →
      HasTypePC Γ C (Taint.join pc τc) tBranch t τ1 →
      HasTypePC Γ C (Taint.join pc τc) eBranch t τ2 →
      HasTypePC Γ C pc (.ifElse cond tBranch eBranch) t (Taint.join τc (Taint.join τ1 τ2))
  | binAdd {Γ C pc e1 e2 τ1 τ2} :
      HasTypePC Γ C pc e1 .int τ1 →
      HasTypePC Γ C pc e2 .int τ2 →
      HasTypePC Γ C pc (.binAdd e1 e2) .int (Taint.join τ1 τ2)
  | strConcat {Γ C pc e1 e2 τ1 τ2} :
      HasTypePC Γ C pc e1 .str τ1 →
      HasTypePC Γ C pc e2 .str τ2 →
      HasTypePC Γ C pc (.strConcat e1 e2) .str (Taint.join τ1 τ2)
  | sanitize {Γ C pc policy e t τ} :
      HasTypePC Γ C pc e t τ →
      HasTypePC Γ C pc (.sanitize policy e) t Taint.Trusted
  | attenuate {Γ C pc capIdx parent child body t τ} :
      C[capIdx]? = some parent →
      child.attenuates parent →
      HasTypePC Γ (child :: C) pc body t τ →
      HasTypePC Γ C pc (.attenuate capIdx child body) t τ
  | netGet {Γ C pc capIdx h0 allowPost host path τp} :
      C[capIdx]? = some (.net h0 true allowPost) →
      hostMatch host h0 →
      HasTypePC Γ C pc path .str τp →
      HasTypePC Γ C pc (.netGet capIdx host path) .str Taint.Untrusted
  | netPost {Γ C capIdx h0 allowGet host body} :
      C[capIdx]? = some (.net h0 allowGet true) →
      hostMatch host h0 →
      HasTypePC Γ C Taint.Trusted body .str Taint.Trusted →
      HasTypePC Γ C Taint.Trusted (.netPost capIdx host body) .str Taint.Untrusted
  | fsWrite {Γ C capIdx d0 allowRead dir payload} :
      C[capIdx]? = some (.fs d0 allowRead true) →
      dirSubpath dir d0 →
      HasTypePC Γ C Taint.Trusted payload .str Taint.Trusted →
      HasTypePC Γ C Taint.Trusted (.fsWrite capIdx dir payload) .unit Taint.Trusted
  | infer {Γ C capIdx maxTok tok prompt input τin} :
      C[capIdx]? = some (.llm maxTok) →
      tok ≤ maxTok →
      HasTypePC Γ C Taint.Trusted prompt .str Taint.Trusted →
      HasTypePC Γ C Taint.Trusted input .str τin →
      HasTypePC Γ C Taint.Trusted (.infer capIdx tok prompt input) .str Taint.Untrusted
  | mcpCall {Γ C pc capIdx sv tools cl0 tl cl payload τp} :
      C[capIdx]? = some (.mcp sv tools cl0) →
      tl ∈ tools →
      clearanceLe cl cl0 →
      HasTypePC Γ C pc payload .str τp →
      HasTypePC Γ C pc (.mcpCall capIdx sv tl cl payload) .str Taint.Untrusted
  | breakGlass {Γ C capIdx sc0 ac maxU sc reason} :
      C[capIdx]? = some (.breakGlass sc0 ac maxU) →
      scopeMatch sc sc0 →
      0 < maxU →
      HasTypePC Γ C Taint.Trusted reason .str Taint.Trusted →
      HasTypePC Γ C Taint.Trusted (.breakGlass capIdx sc reason) .bool Taint.Trusted

/-- Top-level typing judgment at `pc = Trusted`. -/
abbrev HasType (Γ : Ctx) (C : CapCtx) (e : Expr) (t : Ty) (τ : Taint) : Prop :=
  HasTypePC Γ C Taint.Trusted e t τ

/--
Authorization predicate: a `TraceEvent` is authorized by static capability
context `C` iff no capability is required (`none`, `sanitize`) or there exists
a capability `c ∈ C` whose scope (and organizational clearance) permits the event.
-/
def Authorized (C : CapCtx) : TraceEvent → Prop
  | .none              => True
  | .sanitize _        => True
  | .net host          => ∃ h0 ap, (CapScope.net h0 true ap) ∈ C ∧ hostMatch host h0
  | .netPost host _    => ∃ h0 ag, (CapScope.net h0 ag true) ∈ C ∧ hostMatch host h0
  | .fsWrite dir _     => ∃ d0 ar, (CapScope.fs d0 ar true) ∈ C ∧ dirSubpath dir d0
  | .infer tok         => ∃ maxTok, (CapScope.llm maxTok) ∈ C ∧ tok ≤ maxTok
  | .mcpCall sv tl cl  => ∃ tools cl0, (CapScope.mcp sv tools cl0) ∈ C ∧ tl ∈ tools ∧ clearanceLe cl cl0
  | .breakGlass sc _   => ∃ sc0 ac maxU, (CapScope.breakGlass sc0 ac maxU) ∈ C ∧ scopeMatch sc sc0 ∧ 0 < maxU

/-- Every capability in `C'` is attenuated from some capability in `C`. -/
def CapBounded (C' C : CapCtx) : Prop :=
  ∀ c', c' ∈ C' → ∃ c, c ∈ C ∧ c'.attenuates c

/-- Runtime state `s` is capability-consistent with static context `C`. -/
def CapConsistent (s : State) (C : CapCtx) : Prop :=
  s.caps.length = C.length ∧
  ∀ (i : Nat) (c_s c_t : CapScope), s.caps[i]? = some c_s → C[i]? = some c_t → c_s.attenuates c_t

end Hbg
