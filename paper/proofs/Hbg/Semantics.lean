import Hbg.Syntax

namespace Hbg

/-- Observable audit trace events emitted by small-step transitions. -/
inductive TraceEvent where
  | none       : TraceEvent
  | net        (host : String) : TraceEvent
  | netPost    (host : String) (taint : Taint) : TraceEvent
  | fsWrite    (dir : String) (taint : Taint) : TraceEvent
  | infer      (tokens : Nat) : TraceEvent
  | sanitize   (policy : String) : TraceEvent
  | mcpCall    (server : String) (tool : String) (clearance : String) : TraceEvent
  | breakGlass (scope : String) (reasonTaint : Taint) : TraceEvent
  deriving DecidableEq, Repr

/-- Predicate identifying sensitive sink events that require `pc = Trusted`. -/
def TraceEvent.isSensitiveSink : TraceEvent → Prop
  | fsWrite _ _    => True
  | netPost _ _    => True
  | breakGlass _ _ => True
  | _              => False

/-- Runtime capability environment holding active attenuated tokens. -/
abbrev CapEnv := List CapScope

/-- Runtime state of λ_HBG. -/
structure State where
  caps     : CapEnv
  netReply : String := "external-payload"
  llmReply : String := "llm-generated-payload"
  mcpReply : String := "atlas-policy-reply"
  deriving Repr

/--
Small-step operational semantics `Step s e ev s' e'`.
Every effectful transition requires an authorizing capability in `s.caps`
and records its observable effect (including payload taint for sensitive sinks)
in `TraceEvent`.
-/
inductive Step : State → Expr → TraceEvent → State → Expr → Prop where
  | letStep {s s' rhs rhs' body ev} :
      Step s rhs ev s' rhs' →
      Step s (.letIn rhs body) ev s' (.letIn rhs' body)
  | letVal {s v body} :
      v.isValue →
      Step s (.letIn v body) .none s (body.subst 0 v)
  | ifCond {s s' c c' t e ev} :
      Step s c ev s' c' →
      Step s (.ifElse c t e) ev s' (.ifElse c' t e)
  | ifTrue {s τ t e} :
      Step s (.ifElse (.litBool true τ) t e) .none s t
  | ifFalse {s τ t e} :
      Step s (.ifElse (.litBool false τ) t e) .none s e
  | addL {s s' e1 e1' e2 ev} :
      Step s e1 ev s' e1' →
      Step s (.binAdd e1 e2) ev s' (.binAdd e1' e2)
  | addR {s s' n1 τ1 e2 e2' ev} :
      Step s e2 ev s' e2' →
      Step s (.binAdd (.litInt n1 τ1) e2) ev s' (.binAdd (.litInt n1 τ1) e2')
  | addVal {s n1 τ1 n2 τ2} :
      Step s (.binAdd (.litInt n1 τ1) (.litInt n2 τ2)) .none s
        (.litInt (n1 + n2) (Taint.join τ1 τ2))
  | concatL {s s' e1 e1' e2 ev} :
      Step s e1 ev s' e1' →
      Step s (.strConcat e1 e2) ev s' (.strConcat e1' e2)
  | concatR {s s' s1 τ1 e2 e2' ev} :
      Step s e2 ev s' e2' →
      Step s (.strConcat (.litStr s1 τ1) e2) ev s' (.strConcat (.litStr s1 τ1) e2')
  | concatVal {s s1 τ1 s2 τ2} :
      Step s (.strConcat (.litStr s1 τ1) (.litStr s2 τ2)) .none s
        (.litStr (s1 ++ s2) (Taint.join τ1 τ2))
  | sanitizeStep {s s' p e e' ev} :
      Step s e ev s' e' →
      Step s (.sanitize p e) ev s' (.sanitize p e')
  | sanitizeStr {s p str τ} :
      Step s (.sanitize p (.litStr str τ)) (.sanitize p) s (.litStr str Taint.Trusted)
  | sanitizeInt {s p n τ} :
      Step s (.sanitize p (.litInt n τ)) (.sanitize p) s (.litInt n Taint.Trusted)
  | sanitizeBool {s p b τ} :
      Step s (.sanitize p (.litBool b τ)) (.sanitize p) s (.litBool b Taint.Trusted)
  | sanitizeUnit {s p τ} :
      Step s (.sanitize p (.litUnit τ)) (.sanitize p) s (.litUnit Taint.Trusted)
  | attenuateStep {s s' capIdx parent child body body' ev} :
      s.caps[capIdx]? = some parent →
      child.attenuates parent →
      Step { s with caps := child :: s.caps } body ev s' body' →
      Step s (.attenuate capIdx child body) ev s (.attenuate capIdx child body')
  | attenuateVal {s capIdx parent child v} :
      s.caps[capIdx]? = some parent →
      child.attenuates parent →
      v.isValue →
      Step s (.attenuate capIdx child v) .none s v
  | netGetStep {s s' capIdx host path path' ev} :
      Step s path ev s' path' →
      Step s (.netGet capIdx host path) ev s' (.netGet capIdx host path')
  | netGetExec {s capIdx h0 allowPost host pathStr τp} :
      s.caps[capIdx]? = some (.net h0 true allowPost) →
      hostMatch host h0 →
      Step s (.netGet capIdx host (.litStr pathStr τp)) (.net host) s
        (.litStr s.netReply Taint.Untrusted)
  | netPostStep {s s' capIdx host body body' ev} :
      Step s body ev s' body' →
      Step s (.netPost capIdx host body) ev s' (.netPost capIdx host body')
  | netPostExec {s capIdx h0 allowGet host bodyStr τb} :
      s.caps[capIdx]? = some (.net h0 allowGet true) →
      hostMatch host h0 →
      Step s (.netPost capIdx host (.litStr bodyStr τb)) (.netPost host τb) s
        (.litStr s.netReply Taint.Untrusted)
  | fsWriteStep {s s' capIdx dir pay pay' ev} :
      Step s pay ev s' pay' →
      Step s (.fsWrite capIdx dir pay) ev s' (.fsWrite capIdx dir pay')
  | fsWriteExec {s capIdx d0 allowRead dir payStr τp} :
      s.caps[capIdx]? = some (.fs d0 allowRead true) →
      dirSubpath dir d0 →
      Step s (.fsWrite capIdx dir (.litStr payStr τp)) (.fsWrite dir τp) s
        (.litUnit Taint.Trusted)
  | inferPromptStep {s s' capIdx tok pr pr' inp ev} :
      Step s pr ev s' pr' →
      Step s (.infer capIdx tok pr inp) ev s' (.infer capIdx tok pr' inp)
  | inferInputStep {s s' capIdx tok prStr τpr inp inp' ev} :
      Step s inp ev s' inp' →
      Step s (.infer capIdx tok (.litStr prStr τpr) inp) ev s'
        (.infer capIdx tok (.litStr prStr τpr) inp')
  | inferExec {s capIdx maxTok tok prStr τpr inpStr τin} :
      s.caps[capIdx]? = some (.llm maxTok) →
      tok ≤ maxTok →
      Step s (.infer capIdx tok (.litStr prStr τpr) (.litStr inpStr τin))
        (.infer tok) s (.litStr s.llmReply Taint.Untrusted)
  | mcpCallStep {s s' capIdx sv tl cl pay pay' ev} :
      Step s pay ev s' pay' →
      Step s (.mcpCall capIdx sv tl cl pay) ev s' (.mcpCall capIdx sv tl cl pay')
  | mcpCallExec {s capIdx sv tools cl0 tl cl payStr τp} :
      s.caps[capIdx]? = some (.mcp sv tools cl0) →
      tl ∈ tools →
      clearanceLe cl cl0 →
      Step s (.mcpCall capIdx sv tl cl (.litStr payStr τp)) (.mcpCall sv tl cl) s
        (.litStr s.mcpReply Taint.Untrusted)
  | breakGlassStep {s s' capIdx sc rsn rsn' ev} :
      Step s rsn ev s' rsn' →
      Step s (.breakGlass capIdx sc rsn) ev s' (.breakGlass capIdx sc rsn')
  | breakGlassExec {s capIdx sc0 ac maxU sc rsnStr τr} :
      s.caps[capIdx]? = some (.breakGlass sc0 ac maxU) →
      scopeMatch sc sc0 →
      0 < maxU →
      Step s (.breakGlass capIdx sc (.litStr rsnStr τr)) (.breakGlass sc τr) s
        (.litBool true Taint.Trusted)

/-- Multi-step reflexive-transitive closure collecting all trace events. -/
inductive StarStep : State → Expr → List TraceEvent → State → Expr → Prop where
  | refl {s e} :
      StarStep s e [] s e
  | step {s1 e1 ev s2 e2 evs s3 e3} :
      Step s1 e1 ev s2 e2 →
      StarStep s2 e2 evs s3 e3 →
      StarStep s1 e1 (ev :: evs) s3 e3

end Hbg
