import Hbg.Syntax
import Hbg.Semantics

namespace Hbg

/-- Variable typing context mapping De Bruijn indices to `(Ty × Taint)`. -/
abbrev Ctx := List (Ty × Taint)

/-- Static capability context mapping capability indices to `CapScope`. -/
abbrev CapCtx := List CapScope

/--
Inductive static typing judgment `HasType Γ C e t τ` unifying base types,
fine-grained OCap scope & attenuation checks, taint propagation, mandatory
`Untrusted` returns from `Net`/`Infer`, `Sanitizer` declassification, and
strict `Trusted` requirements on sensitive sinks (`FsWrite`, `NetPost`).
-/
inductive HasType : Ctx → CapCtx → Expr → Ty → Taint → Prop where
  | litUnit {Γ C τ} :
      HasType Γ C (.litUnit τ) .unit τ
  | litBool {Γ C b τ} :
      HasType Γ C (.litBool b τ) .bool τ
  | litInt {Γ C n τ} :
      HasType Γ C (.litInt n τ) .int τ
  | litStr {Γ C s τ} :
      HasType Γ C (.litStr s τ) .str τ
  | var {Γ C idx t τ} :
      Γ[idx]? = some (t, τ) →
      HasType Γ C (.var idx) t τ
  | letIn {Γ C rhs body t1 τ1 t2 τ2} :
      HasType Γ C rhs t1 τ1 →
      HasType ((t1, τ1) :: Γ) C body t2 τ2 →
      HasType Γ C (.letIn rhs body) t2 τ2
  | ifElse {Γ C cond tBranch eBranch t τc τ1 τ2} :
      HasType Γ C cond .bool τc →
      HasType Γ C tBranch t τ1 →
      HasType Γ C eBranch t τ2 →
      HasType Γ C (.ifElse cond tBranch eBranch) t (Taint.join τc (Taint.join τ1 τ2))
  | binAdd {Γ C e1 e2 τ1 τ2} :
      HasType Γ C e1 .int τ1 →
      HasType Γ C e2 .int τ2 →
      HasType Γ C (.binAdd e1 e2) .int (Taint.join τ1 τ2)
  | strConcat {Γ C e1 e2 τ1 τ2} :
      HasType Γ C e1 .str τ1 →
      HasType Γ C e2 .str τ2 →
      HasType Γ C (.strConcat e1 e2) .str (Taint.join τ1 τ2)
  | sanitize {Γ C policy e t τ} :
      HasType Γ C e t τ →
      HasType Γ C (.sanitize policy e) t Taint.Trusted
  | attenuate {Γ C capIdx parent child body t τ} :
      C[capIdx]? = some parent →
      child.attenuates parent →
      HasType Γ (child :: C) body t τ →
      HasType Γ C (.attenuate capIdx child body) t τ
  | netGet {Γ C capIdx h0 allowPost host path τp} :
      C[capIdx]? = some (.net h0 true allowPost) →
      hostMatch host h0 →
      HasType Γ C path .str τp →
      HasType Γ C (.netGet capIdx host path) .str Taint.Untrusted
  | netPost {Γ C capIdx h0 allowGet host body} :
      C[capIdx]? = some (.net h0 allowGet true) →
      hostMatch host h0 →
      HasType Γ C body .str Taint.Trusted →
      HasType Γ C (.netPost capIdx host body) .str Taint.Untrusted
  | fsWrite {Γ C capIdx d0 allowRead dir payload} :
      C[capIdx]? = some (.fs d0 allowRead true) →
      dirSubpath dir d0 →
      HasType Γ C payload .str Taint.Trusted →
      HasType Γ C (.fsWrite capIdx dir payload) .unit Taint.Trusted
  | infer {Γ C capIdx maxTok tok prompt input τin} :
      C[capIdx]? = some (.llm maxTok) →
      tok ≤ maxTok →
      HasType Γ C prompt .str Taint.Trusted →
      HasType Γ C input .str τin →
      HasType Γ C (.infer capIdx tok prompt input) .str Taint.Untrusted

/--
Authorization predicate: a `TraceEvent` is authorized by static capability
context `C` iff no capability is required (`none`, `sanitize`) or there exists
a capability `c ∈ C` whose scope permits the performed operation.
-/
def Authorized (C : CapCtx) : TraceEvent → Prop
  | .none          => True
  | .sanitize _    => True
  | .net host      => ∃ h0 ap, (CapScope.net h0 true ap) ∈ C ∧ hostMatch host h0
  | .netPost host _ => ∃ h0 ag, (CapScope.net h0 ag true) ∈ C ∧ hostMatch host h0
  | .fsWrite dir _ => ∃ d0 ar, (CapScope.fs d0 ar true) ∈ C ∧ dirSubpath dir d0
  | .infer tok     => ∃ maxTok, (CapScope.llm maxTok) ∈ C ∧ tok ≤ maxTok

/-- Every capability in `C'` is attenuated from some capability in `C`. -/
def CapBounded (C' C : CapCtx) : Prop :=
  ∀ c', c' ∈ C' → ∃ c, c ∈ C ∧ c'.attenuates c

/-- Runtime state `s` is capability-consistent with static context `C`. -/
def CapConsistent (s : State) (C : CapCtx) : Prop :=
  s.caps.length = C.length ∧
  ∀ (i : Nat) (c_s c_t : CapScope), s.caps[i]? = some c_s → C[i]? = some c_t → c_s.attenuates c_t

end Hbg
