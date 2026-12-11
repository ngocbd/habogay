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

/-- Built-in algebraic effect labels. -/
inductive Eff where
  | net           : Eff
  | fs            : Eff
  | clock         : Eff
  | humanApproval : Eff
  | infer         : Eff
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

/-- Boolean permission implication (child permission requires parent permission). -/
def permLe (child parent : Bool) : Prop :=
  child = true → parent = true

theorem permLe_refl (b : Bool) : permLe b b := id

theorem permLe_trans {a b c : Bool} (hab : permLe a b) (hbc : permLe b c) : permLe a c :=
  fun ha => hbc (hab ha)

/-- Fine-grained Object Capability scopes. -/
inductive CapScope where
  | net      (host : String) (allowGet : Bool) (allowPost : Bool) : CapScope
  | fs       (dir : String) (allowRead : Bool) (allowWrite : Bool) : CapScope
  | llm      (maxTokens : Nat) : CapScope
  | clock    : CapScope
  | approval (channel : String) : CapScope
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
  | _, _ =>
      False

theorem attenuates_refl (c : CapScope) : attenuates c c := by
  cases c with
  | net h g p => exact ⟨hostMatch_refl h, permLe_refl g, permLe_refl p⟩
  | fs d r w => exact ⟨dirSubpath_refl d, permLe_refl r, permLe_refl w⟩
  | llm n => exact Nat.le_refl n
  | clock => trivial
  | approval ch => rfl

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

end CapScope

/--
Core expressions of λ_HBG using De Bruijn indices (`Nat`) to match the
Content-Addressed IR (CA-IR). Runtime literals carry their dynamic taint tag.
-/
inductive Expr where
  | litUnit   (τ : Taint) : Expr
  | litBool   (b : Bool) (τ : Taint) : Expr
  | litInt    (n : Int) (τ : Taint) : Expr
  | litStr    (s : String) (τ : Taint) : Expr
  | var       (idx : Nat) : Expr
  | letIn     (rhs : Expr) (body : Expr) : Expr
  | ifElse    (cond : Expr) (tBranch : Expr) (eBranch : Expr) : Expr
  | binAdd    (e1 : Expr) (e2 : Expr) : Expr
  | strConcat (e1 : Expr) (e2 : Expr) : Expr
  | sanitize  (policy : String) (e : Expr) : Expr
  | attenuate (capIdx : Nat) (child : CapScope) (body : Expr) : Expr
  | netGet    (capIdx : Nat) (host : String) (path : Expr) : Expr
  | netPost   (capIdx : Nat) (host : String) (body : Expr) : Expr
  | fsWrite   (capIdx : Nat) (dir : String) (payload : Expr) : Expr
  | infer     (capIdx : Nat) (tokens : Nat) (prompt : Expr) (input : Expr) : Expr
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
  | litUnit τ             => litUnit τ
  | litBool b τ           => litBool b τ
  | litInt n τ            => litInt n τ
  | litStr s τ            => litStr s τ
  | var k                 => if k < c then var k else var (k + d)
  | letIn rhs body        => letIn (rhs.shift d c) (body.shift d (c + 1))
  | ifElse cond t e'      => ifElse (cond.shift d c) (t.shift d c) (e'.shift d c)
  | binAdd e1 e2          => binAdd (e1.shift d c) (e2.shift d c)
  | strConcat e1 e2       => strConcat (e1.shift d c) (e2.shift d c)
  | sanitize p e'         => sanitize p (e'.shift d c)
  | attenuate ci ch body  => attenuate ci ch (body.shift d c)
  | netGet ci h path      => netGet ci h (path.shift d c)
  | netPost ci h body     => netPost ci h (body.shift d c)
  | fsWrite ci d' pay     => fsWrite ci d' (pay.shift d c)
  | infer ci tok pr inp   => infer ci tok (pr.shift d c) (inp.shift d c)

/-- De Bruijn capture-avoiding substitution `e[j ↦ s]`. -/
def Expr.subst (e : Expr) (j : Nat) (s : Expr) : Expr :=
  match e with
  | litUnit τ             => litUnit τ
  | litBool b τ           => litBool b τ
  | litInt n τ            => litInt n τ
  | litStr s' τ           => litStr s' τ
  | var k                 =>
      if k == j then s
      else if j < k then var (k - 1)
      else var k
  | letIn rhs body        => letIn (rhs.subst j s) (body.subst (j + 1) (s.shift 1 0))
  | ifElse cond t e'      => ifElse (cond.subst j s) (t.subst j s) (e'.subst j s)
  | binAdd e1 e2          => binAdd (e1.subst j s) (e2.subst j s)
  | strConcat e1 e2       => strConcat (e1.subst j s) (e2.subst j s)
  | sanitize p e'         => sanitize p (e'.subst j s)
  | attenuate ci ch body  => attenuate ci ch (body.subst j s)
  | netGet ci h path      => netGet ci h (path.subst j s)
  | netPost ci h body     => netPost ci h (body.subst j s)
  | fsWrite ci d' pay     => fsWrite ci d' (pay.subst j s)
  | infer ci tok pr inp   => infer ci tok (pr.subst j s) (inp.subst j s)

end Hbg
