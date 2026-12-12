namespace Hbg

/-- Core base types of λ_HBG. -/
inductive Ty where
  | unit : Ty
  | bool : Ty
  | int  : Ty
  | str  : Ty
  deriving DecidableEq, Repr

/-- Two-point information-flow security lattice: Trusted ⊑ Untrusted. -/
inductive Taint where
  | Trusted   : Taint
  | Untrusted : Taint
  deriving DecidableEq, Repr

namespace Taint

/-- Lattice join (⊔): Trusted ⊔ Trusted = Trusted; otherwise Untrusted. -/
def join : Taint → Taint → Taint
  | Trusted, Trusted => Trusted
  | _,       _       => Untrusted

/-- Lattice partial order (⊑): Trusted ⊑ τ and Untrusted ⊑ Untrusted. -/
def le : Taint → Taint → Prop
  | Trusted,   _         => True
  | Untrusted, Trusted   => False
  | Untrusted, Untrusted => True

theorem le_refl (τ : Taint) : le τ τ := by
  cases τ <;> trivial

theorem le_trans {a b c : Taint} (hab : le a b) (hbc : le b c) : le a c := by
  cases a <;> cases b <;> cases c <;> simp [le] at hab hbc ⊢

theorem le_trusted_eq {τ : Taint} (h : le τ Trusted) : τ = Trusted := by
  cases τ
  · rfl
  · exact False.elim h

theorem join_le_left (a b : Taint) : le a (join a b) := by
  cases a <;> cases b <;> trivial

theorem join_le_right (a b : Taint) : le b (join a b) := by
  cases a <;> cases b <;> trivial

theorem join_mono {a a' b b' : Taint} (ha : le a a') (hb : le b b') :
    le (join a b) (join a' b') := by
  cases a <;> cases a' <;> cases b <;> cases b' <;> simp [le, join] at ha hb ⊢

end Taint

/-- Built-in algebraic effect labels (including enterprise MCP and BreakGlass). -/
inductive Eff where
  | net           : Eff
  | fs            : Eff
  | clock         : Eff
  | humanApproval : Eff
  | infer         : Eff
  | mcp           : Eff
  | breakGlass    : Eff
  deriving DecidableEq, Repr

/-- Host scope containment: exact match or strict subdomain suffix. -/
def hostMatch (child parent : String) : Prop :=
  child = parent ∨ ∃ sub : String, child = sub ++ "." ++ parent

theorem hostMatch_refl (h : String) : hostMatch h h :=
  Or.inl rfl

theorem hostMatch_trans {a b c : String}
    (hab : hostMatch a b) (hbc : hostMatch b c) : hostMatch a c := by
  rcases hab with rfl | ⟨s1, rfl⟩
  · exact hbc
  · rcases hbc with rfl | ⟨s2, rfl⟩
    · exact Or.inr ⟨s1, rfl⟩
    · refine Or.inr ⟨s1 ++ "." ++ s2, ?_⟩
      simp [String.append_assoc]

/-- Directory subpath containment: exact match or strict child subpath. -/
def dirSubpath (child parent : String) : Prop :=
  child = parent ∨ ∃ suffix : String, child = parent ++ "/" ++ suffix

theorem dirSubpath_refl (d : String) : dirSubpath d d :=
  Or.inl rfl

theorem dirSubpath_trans {a b c : String}
    (hab : dirSubpath a b) (hbc : dirSubpath b c) : dirSubpath a c := by
  rcases hab with rfl | ⟨s1, rfl⟩
  · exact hbc
  · rcases hbc with rfl | ⟨s2, rfl⟩
    · exact Or.inr ⟨s1, rfl⟩
    · refine Or.inr ⟨s2 ++ "/" ++ s1, ?_⟩
      simp [String.append_assoc]

/-- Dotted enterprise scope containment (`"erp.po"` matches `"erp"` or `"erp.po"`). -/
def scopeMatch (child parent : String) : Prop :=
  child = parent ∨ ∃ suffix : String, child = parent ++ "." ++ suffix

theorem scopeMatch_refl (s : String) : scopeMatch s s :=
  Or.inl rfl

theorem scopeMatch_trans {a b c : String}
    (hab : scopeMatch a b) (hbc : scopeMatch b c) : scopeMatch a c := by
  rcases hab with rfl | ⟨s1, rfl⟩
  · exact hbc
  · rcases hbc with rfl | ⟨s2, rfl⟩
    · exact Or.inr ⟨s1, rfl⟩
    · refine Or.inr ⟨s2 ++ "." ++ s1, ?_⟩
      simp [String.append_assoc]

/--
Organizational clearance partial order (`public ⊑ internal ⊑ dept ⊑ executive`).
Distinct departments are incomparable, preventing cross-department Confused Deputy
escalation when departmental agents call global intelligence hubs (e.g., Atlas MCP).
-/
def clearanceLe (child parent : String) : Prop :=
  child = parent ∨ child = "public" ∨ parent = "executive" ∨
  (child = "internal" ∧ parent ≠ "public")

theorem clearanceLe_refl (c : String) : clearanceLe c c :=
  Or.inl rfl

theorem clearanceLe_trans {a b c : String}
    (hab : clearanceLe a b) (hbc : clearanceLe b c) : clearanceLe a c := by
  rcases hab with rfl | rfl | rfl | ⟨rfl, hbn⟩
  · exact hbc
  · exact Or.inr (Or.inl rfl)
  · rcases hbc with rfl | hbe | rfl | ⟨hbi, _⟩
    · exact Or.inr (Or.inr (Or.inl rfl))
    · exact absurd hbe (by decide)
    · exact Or.inr (Or.inr (Or.inl rfl))
    · exact absurd hbi (by decide)
  · rcases hbc with rfl | rfl | rfl | ⟨_, hcn⟩
    · exact Or.inr (Or.inr (Or.inr ⟨rfl, hbn⟩))
    · exact absurd rfl hbn
    · exact Or.inr (Or.inr (Or.inl rfl))
    · exact Or.inr (Or.inr (Or.inr ⟨rfl, hcn⟩))

/-- List subset predicate for MCP tool allowlists. -/
def toolsSubset (child parent : List String) : Prop :=
  ∀ t, t ∈ child → t ∈ parent

theorem toolsSubset_refl (ts : List String) : toolsSubset ts ts :=
  fun _ h => h

theorem toolsSubset_trans {a b c : List String}
    (hab : toolsSubset a b) (hbc : toolsSubset b c) : toolsSubset a c :=
  fun t ht => hbc t (hab t ht)

/-- Boolean permission implication (child permission requires parent permission). -/
def permLe (child parent : Bool) : Prop :=
  child = true → parent = true

theorem permLe_refl (b : Bool) : permLe b b := id

theorem permLe_trans {a b c : Bool} (hab : permLe a b) (hbc : permLe b c) : permLe a c :=
  fun ha => hbc (hab ha)

/-- Fine-grained Object Capability scopes (core + enterprise governance). -/
inductive CapScope where
  | net        (host : String) (allowGet : Bool) (allowPost : Bool) : CapScope
  | fs         (dir : String) (allowRead : Bool) (allowWrite : Bool) : CapScope
  | llm        (maxTokens : Nat) : CapScope
  | clock      : CapScope
  | approval   (channel : String) : CapScope
  | mcp        (server : String) (tools : List String) (clearance : String) : CapScope
  | breakGlass (scope : String) (auditChannel : String) (maxUses : Nat) : CapScope
  deriving DecidableEq, Repr

namespace CapScope

/-- Capability attenuation preorder: `child.attenuates parent` iff `child ⪯_cap parent`. -/
def attenuates : CapScope → CapScope → Prop
  | net hc gc pc, net hp gp pp =>
      hostMatch hc hp ∧ permLe gc gp ∧ permLe pc pp
  | fs dc rc wc, fs dp rp wp =>
      dirSubpath dc dp ∧ permLe rc rp ∧ permLe wc wp
  | llm nc, llm np =>
      nc ≤ np
  | clock, clock =>
      True
  | approval chc, approval chp =>
      chc = chp
  | mcp sc tc clc, mcp sp tp clp =>
      sc = sp ∧ toolsSubset tc tp ∧ clearanceLe clc clp
  | breakGlass scc ac uc, breakGlass scp ap up =>
      scopeMatch scc scp ∧ ac = ap ∧ uc ≤ up
  | _, _ =>
      False

theorem attenuates_refl (c : CapScope) : attenuates c c := by
  cases c with
  | net h g p => exact ⟨hostMatch_refl h, permLe_refl g, permLe_refl p⟩
  | fs d r w => exact ⟨dirSubpath_refl d, permLe_refl r, permLe_refl w⟩
  | llm n => exact Nat.le_refl n
  | clock => trivial
  | approval ch => rfl
  | mcp s ts cl => exact ⟨rfl, toolsSubset_refl ts, clearanceLe_refl cl⟩
  | breakGlass sc ac u => exact ⟨scopeMatch_refl sc, rfl, Nat.le_refl u⟩

theorem attenuates_trans {a b c : CapScope}
    (hab : attenuates a b) (hbc : attenuates b c) : attenuates a c := by
  cases a <;> cases b <;> cases c <;> simp only [attenuates] at hab hbc ⊢
  · exact ⟨hostMatch_trans hab.1 hbc.1,
           permLe_trans hab.2.1 hbc.2.1,
           permLe_trans hab.2.2 hbc.2.2⟩
  · exact ⟨dirSubpath_trans hab.1 hbc.1,
           permLe_trans hab.2.1 hbc.2.1,
           permLe_trans hab.2.2 hbc.2.2⟩
  · exact Nat.le_trans hab hbc
  · exact hab.trans hbc
  · exact ⟨hab.1.trans hbc.1,
           toolsSubset_trans hab.2.1 hbc.2.1,
           clearanceLe_trans hab.2.2 hbc.2.2⟩
  · exact ⟨scopeMatch_trans hab.1 hbc.1,
           hab.2.1.trans hbc.2.1,
           Nat.le_trans hab.2.2 hbc.2.2⟩

end CapScope

/--
Core expressions of λ_HBG using De Bruijn indices (`Nat`) to match the
Content-Addressed IR (CA-IR). Runtime literals carry their dynamic taint tag.
-/
inductive Expr where
  | litUnit    (τ : Taint) : Expr
  | litBool    (b : Bool) (τ : Taint) : Expr
  | litInt     (n : Int) (τ : Taint) : Expr
  | litStr     (s : String) (τ : Taint) : Expr
  | var        (idx : Nat) : Expr
  | letIn      (rhs : Expr) (body : Expr) : Expr
  | ifElse     (cond : Expr) (tBranch : Expr) (eBranch : Expr) : Expr
  | binAdd     (e1 : Expr) (e2 : Expr) : Expr
  | strConcat  (e1 : Expr) (e2 : Expr) : Expr
  | sanitize   (policy : String) (e : Expr) : Expr
  | attenuate  (capIdx : Nat) (child : CapScope) (body : Expr) : Expr
  | netGet     (capIdx : Nat) (host : String) (path : Expr) : Expr
  | netPost    (capIdx : Nat) (host : String) (body : Expr) : Expr
  | fsWrite    (capIdx : Nat) (dir : String) (payload : Expr) : Expr
  | infer      (capIdx : Nat) (tokens : Nat) (prompt : Expr) (input : Expr) : Expr
  | mcpCall    (capIdx : Nat) (server : String) (tool : String) (clearance : String) (payload : Expr) : Expr
  | breakGlass (capIdx : Nat) (scope : String) (reason : Expr) : Expr
  deriving DecidableEq, Repr

/-- Predicate identifying irreducible values in λ_HBG. -/
def Expr.isValue : Expr → Prop
  | litUnit _    => True
  | litBool _ _  => True
  | litInt _ _   => True
  | litStr _ _   => True
  | _            => False

/-- De Bruijn index shifting for value variables above cutoff `c`. -/
def Expr.shift (e : Expr) (d c : Nat) : Expr :=
  match e with
  | litUnit τ               => litUnit τ
  | litBool b τ             => litBool b τ
  | litInt n τ              => litInt n τ
  | litStr s τ              => litStr s τ
  | var k                   => if k < c then var k else var (k + d)
  | letIn rhs body          => letIn (rhs.shift d c) (body.shift d (c + 1))
  | ifElse cond t e'        => ifElse (cond.shift d c) (t.shift d c) (e'.shift d c)
  | binAdd e1 e2            => binAdd (e1.shift d c) (e2.shift d c)
  | strConcat e1 e2         => strConcat (e1.shift d c) (e2.shift d c)
  | sanitize p e'           => sanitize p (e'.shift d c)
  | attenuate ci ch body    => attenuate ci ch (body.shift d c)
  | netGet ci h path        => netGet ci h (path.shift d c)
  | netPost ci h body       => netPost ci h (body.shift d c)
  | fsWrite ci d' pay       => fsWrite ci d' (pay.shift d c)
  | infer ci tok pr inp     => infer ci tok (pr.shift d c) (inp.shift d c)
  | mcpCall ci sv tl cl pay => mcpCall ci sv tl cl (pay.shift d c)
  | breakGlass ci sc rsn    => breakGlass ci sc (rsn.shift d c)

/-- De Bruijn capture-avoiding substitution `e[j ↦ s]`. -/
def Expr.subst (e : Expr) (j : Nat) (s : Expr) : Expr :=
  match e with
  | litUnit τ               => litUnit τ
  | litBool b τ             => litBool b τ
  | litInt n τ              => litInt n τ
  | litStr s' τ             => litStr s' τ
  | var k                   =>
      if k == j then s
      else if j < k then var (k - 1)
      else var k
  | letIn rhs body          => letIn (rhs.subst j s) (body.subst (j + 1) (s.shift 1 0))
  | ifElse cond t e'        => ifElse (cond.subst j s) (t.subst j s) (e'.subst j s)
  | binAdd e1 e2            => binAdd (e1.subst j s) (e2.subst j s)
  | strConcat e1 e2         => strConcat (e1.subst j s) (e2.subst j s)
  | sanitize p e'           => sanitize p (e'.subst j s)
  | attenuate ci ch body    => attenuate ci ch (body.subst j s)
  | netGet ci h path        => netGet ci h (path.subst j s)
  | netPost ci h body       => netPost ci h (body.subst j s)
  | fsWrite ci d' pay       => fsWrite ci d' (pay.subst j s)
  | infer ci tok pr inp     => infer ci tok (pr.subst j s) (inp.subst j s)
  | mcpCall ci sv tl cl pay => mcpCall ci sv tl cl (pay.subst j s)
  | breakGlass ci sc rsn    => breakGlass ci sc (rsn.subst j s)

end Hbg
