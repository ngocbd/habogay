import Hbg.Syntax
import Hbg.Semantics
import Hbg.TypeSystem

namespace Hbg

/-! ## Helper Lemmas on Capability Bounds and Authorization -/

theorem capBounded_refl (C : CapCtx) : CapBounded C C :=
  fun c hc => ⟨c, hc, CapScope.attenuates_refl c⟩

theorem capBounded_trans {C1 C2 C3 : CapCtx}
    (h12 : CapBounded C1 C2) (h23 : CapBounded C2 C3) : CapBounded C1 C3 := by
  intro c1 hc1
  obtain ⟨c2, hc2, h12'⟩ := h12 c1 hc1
  obtain ⟨c3, hc3, h23'⟩ := h23 c2 hc2
  exact ⟨c3, hc3, CapScope.attenuates_trans h12' h23'⟩

theorem capBounded_cons_attenuated {C : CapCtx} {parent child : CapScope}
    (hp : parent ∈ C) (hatt : child.attenuates parent) :
    CapBounded (child :: C) C := by
  intro c hc
  rcases List.mem_cons.mp hc with rfl | hc'
  · exact ⟨parent, hp, hatt⟩
  · exact ⟨c, hc', CapScope.attenuates_refl c⟩

/-- Authorization is preserved upward along `CapBounded` (via transitivity of `attenuates`). -/
theorem authorized_of_capBounded {C' C : CapCtx} {ev : TraceEvent}
    (hb : CapBounded C' C) (hauth : Authorized C' ev) : Authorized C ev := by
  cases ev with
  | none => trivial
  | sanitize _ => trivial
  | net host =>
      obtain ⟨h0, ap, hmem, hmatch⟩ := hauth
      obtain ⟨cp, hcp, hatt⟩ := hb _ hmem
      cases cp with
      | net hp gp pp =>
          simp only [CapScope.attenuates, permLe] at hatt
          have hgp : gp = true := hatt.2.1 trivial
          subst hgp
          exact ⟨hp, pp, hcp, hostMatch_trans hmatch hatt.1⟩
      | fs _ _ _ => simp [CapScope.attenuates] at hatt
      | llm _ => simp [CapScope.attenuates] at hatt
      | clock => simp [CapScope.attenuates] at hatt
      | approval _ => simp [CapScope.attenuates] at hatt
      | mcp _ _ _ => simp [CapScope.attenuates] at hatt
      | breakGlass _ _ _ => simp [CapScope.attenuates] at hatt
  | netPost host _ =>
      obtain ⟨h0, ag, hmem, hmatch⟩ := hauth
      obtain ⟨cp, hcp, hatt⟩ := hb _ hmem
      cases cp with
      | net hp gp pp =>
          simp only [CapScope.attenuates, permLe] at hatt
          have hpp : pp = true := hatt.2.2 trivial
          subst hpp
          exact ⟨hp, gp, hcp, hostMatch_trans hmatch hatt.1⟩
      | fs _ _ _ => simp [CapScope.attenuates] at hatt
      | llm _ => simp [CapScope.attenuates] at hatt
      | clock => simp [CapScope.attenuates] at hatt
      | approval _ => simp [CapScope.attenuates] at hatt
      | mcp _ _ _ => simp [CapScope.attenuates] at hatt
      | breakGlass _ _ _ => simp [CapScope.attenuates] at hatt
  | fsWrite dir _ =>
      obtain ⟨d0, ar, hmem, hsub⟩ := hauth
      obtain ⟨cp, hcp, hatt⟩ := hb _ hmem
      cases cp with
      | fs dp rp wp =>
          simp only [CapScope.attenuates, permLe] at hatt
          have hwp : wp = true := hatt.2.2 trivial
          subst hwp
          exact ⟨dp, rp, hcp, dirSubpath_trans hsub hatt.1⟩
      | net _ _ _ => simp [CapScope.attenuates] at hatt
      | llm _ => simp [CapScope.attenuates] at hatt
      | clock => simp [CapScope.attenuates] at hatt
      | approval _ => simp [CapScope.attenuates] at hatt
      | mcp _ _ _ => simp [CapScope.attenuates] at hatt
      | breakGlass _ _ _ => simp [CapScope.attenuates] at hatt
  | infer tok =>
      obtain ⟨maxTok, hmem, hle⟩ := hauth
      obtain ⟨cp, hcp, hatt⟩ := hb _ hmem
      cases cp with
      | llm np =>
          simp only [CapScope.attenuates] at hatt
          exact ⟨np, hcp, Nat.le_trans hle hatt⟩
      | net _ _ _ => simp [CapScope.attenuates] at hatt
      | fs _ _ _ => simp [CapScope.attenuates] at hatt
      | clock => simp [CapScope.attenuates] at hatt
      | approval _ => simp [CapScope.attenuates] at hatt
      | mcp _ _ _ => simp [CapScope.attenuates] at hatt
      | breakGlass _ _ _ => simp [CapScope.attenuates] at hatt
  | mcpCall sv tl cl =>
      obtain ⟨tools, cl0, hmem, htl, hclr⟩ := hauth
      obtain ⟨cp, hcp, hatt⟩ := hb _ hmem
      cases cp with
      | mcp sp tp clp =>
          simp only [CapScope.attenuates] at hatt
          rcases hatt with ⟨rfl, hsub, hcle⟩
          exact ⟨tp, clp, hcp, hsub tl htl, clearanceLe_trans hclr hcle⟩
      | net _ _ _ => simp [CapScope.attenuates] at hatt
      | fs _ _ _ => simp [CapScope.attenuates] at hatt
      | llm _ => simp [CapScope.attenuates] at hatt
      | clock => simp [CapScope.attenuates] at hatt
      | approval _ => simp [CapScope.attenuates] at hatt
      | breakGlass _ _ _ => simp [CapScope.attenuates] at hatt
  | breakGlass sc _ =>
      obtain ⟨sc0, ac, maxU, hmem, hsm, hpos⟩ := hauth
      obtain ⟨cp, hcp, hatt⟩ := hb _ hmem
      cases cp with
      | breakGlass scp ap up =>
          simp only [CapScope.attenuates] at hatt
          rcases hatt with ⟨hsm', rfl, hle⟩
          exact ⟨scp, ac, up, hcp, scopeMatch_trans hsm hsm', Nat.lt_of_lt_of_le hpos hle⟩
      | net _ _ _ => simp [CapScope.attenuates] at hatt
      | fs _ _ _ => simp [CapScope.attenuates] at hatt
      | llm _ => simp [CapScope.attenuates] at hatt
      | clock => simp [CapScope.attenuates] at hatt
      | approval _ => simp [CapScope.attenuates] at hatt
      | mcp _ _ _ => simp [CapScope.attenuates] at hatt

/-! ## PC Antimonotonicity, Context Monotonicity, De Bruijn Shifting & Substitution -/

/-- Lowering `pc` (`pc' ⊑ pc`) preserves `HasTypePC` with identical type and taint. -/
theorem hasTypePC_pc_antimono {Γ : Ctx} {C : CapCtx} {pc' pc : Taint}
    {e : Expr} {t : Ty} {τ : Taint}
    (hpc : Taint.le pc' pc) (ht : HasTypePC Γ C pc e t τ) :
    HasTypePC Γ C pc' e t τ := by
  induction ht generalizing pc' with
  | litUnit => exact .litUnit
  | litBool => exact .litBool
  | litInt => exact .litInt
  | litStr => exact .litStr
  | var hidx => exact .var hidx
  | letIn _ _ ih1 ih2 => exact .letIn (ih1 hpc) (ih2 hpc)
  | ifElse _ _ _ ihc iht ihe =>
      exact .ifElse (ihc hpc)
        (iht (Taint.join_mono hpc (Taint.le_refl _)))
        (ihe (Taint.join_mono hpc (Taint.le_refl _)))
  | binAdd _ _ ih1 ih2 => exact .binAdd (ih1 hpc) (ih2 hpc)
  | strConcat _ _ ih1 ih2 => exact .strConcat (ih1 hpc) (ih2 hpc)
  | sanitize _ ih => exact .sanitize (ih hpc)
  | attenuate hc hatt _ ih => exact .attenuate hc hatt (ih hpc)
  | netGet hc hmatch _ ih => exact .netGet hc hmatch (ih hpc)
  | netPost hc hmatch htb _ =>
      have htr := Taint.le_trusted_eq hpc
      subst htr
      exact .netPost hc hmatch htb
  | fsWrite hc hsub htp _ =>
      have htr := Taint.le_trusted_eq hpc
      subst htr
      exact .fsWrite hc hsub htp
  | infer hc htok htp hti _ _ =>
      have htr := Taint.le_trusted_eq hpc
      subst htr
      exact .infer hc htok htp hti
  | mcpCall hc htl hclr _ ih => exact .mcpCall hc htl hclr (ih hpc)
  | breakGlass hc hsm hpos htr' _ =>
      have htr := Taint.le_trusted_eq hpc
      subst htr
      exact .breakGlass hc hsm hpos htr'

/-- Pointwise taint ordering between typing contexts of the same base types. -/
def CtxLe (Γ' Γ : Ctx) : Prop :=
  ∀ (i : Nat) (t : Ty) (τ : Taint), Γ[i]? = some (t, τ) → ∃ τ', Γ'[i]? = some (t, τ') ∧ Taint.le τ' τ

theorem ctxLe_refl (Γ : Ctx) : CtxLe Γ Γ :=
  fun _ _ τ h => ⟨τ, h, Taint.le_refl τ⟩

theorem ctxLe_cons {Γ' Γ : Ctx} {t : Ty} {τ' τ : Taint}
    (hτ : Taint.le τ' τ) (hΓ : CtxLe Γ' Γ) :
    CtxLe ((t, τ') :: Γ') ((t, τ) :: Γ) := by
  intro i ti τi hi
  cases i with
  | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq, Prod.mk.injEq] at hi
      rcases hi with ⟨rfl, rfl⟩
      exact ⟨τ', by simp, hτ⟩
  | succ k =>
      simp only [List.getElem?_cons_succ] at hi ⊢
      exact hΓ k ti τi hi

/-- Lowering variable taints in `Γ` preserves typability with at-most-as-tainted result. -/
theorem hasTypePC_ctx_mono {Γ Γ' : Ctx} {C : CapCtx} {pc : Taint}
    {e : Expr} {t : Ty} {τ : Taint}
    (hΓ : CtxLe Γ' Γ) (ht : HasTypePC Γ C pc e t τ) :
    ∃ τ', Taint.le τ' τ ∧ HasTypePC Γ' C pc e t τ' := by
  induction ht generalizing Γ' with
  | litUnit => exact ⟨_, Taint.le_refl _, .litUnit⟩
  | litBool => exact ⟨_, Taint.le_refl _, .litBool⟩
  | litInt => exact ⟨_, Taint.le_refl _, .litInt⟩
  | litStr => exact ⟨_, Taint.le_refl _, .litStr⟩
  | var hidx =>
      obtain ⟨τ', hidx', hle⟩ := hΓ _ _ _ hidx
      exact ⟨τ', hle, .var hidx'⟩
  | letIn _ _ ih1 ih2 =>
      obtain ⟨τ1', hle1, ht1'⟩ := ih1 hΓ
      obtain ⟨τ2', hle2, ht2'⟩ := ih2 (ctxLe_cons hle1 hΓ)
      exact ⟨τ2', hle2, .letIn ht1' ht2'⟩
  | ifElse _ _ _ ihc iht ihe =>
      obtain ⟨τc', hlec, htc'⟩ := ihc hΓ
      obtain ⟨τ1', hle1, ht1'⟩ := iht hΓ
      obtain ⟨τ2', hle2, ht2'⟩ := ihe hΓ
      exact ⟨Taint.join τc' (Taint.join τ1' τ2'),
             Taint.join_mono hlec (Taint.join_mono hle1 hle2),
             .ifElse htc' (hasTypePC_pc_antimono (Taint.join_mono (Taint.le_refl _) hlec) ht1')
                          (hasTypePC_pc_antimono (Taint.join_mono (Taint.le_refl _) hlec) ht2')⟩
  | binAdd _ _ ih1 ih2 =>
      obtain ⟨τ1', hle1, ht1'⟩ := ih1 hΓ
      obtain ⟨τ2', hle2, ht2'⟩ := ih2 hΓ
      exact ⟨Taint.join τ1' τ2', Taint.join_mono hle1 hle2, .binAdd ht1' ht2'⟩
  | strConcat _ _ ih1 ih2 =>
      obtain ⟨τ1', hle1, ht1'⟩ := ih1 hΓ
      obtain ⟨τ2', hle2, ht2'⟩ := ih2 hΓ
      exact ⟨Taint.join τ1' τ2', Taint.join_mono hle1 hle2, .strConcat ht1' ht2'⟩
  | sanitize _ ih =>
      obtain ⟨_, _, ht'⟩ := ih hΓ
      exact ⟨Taint.Trusted, Taint.le_refl _, .sanitize ht'⟩
  | attenuate hc hatt _ ih =>
      obtain ⟨τ', hle, ht'⟩ := ih hΓ
      exact ⟨τ', hle, .attenuate hc hatt ht'⟩
  | netGet hc hmatch _ ih =>
      obtain ⟨_, _, ht'⟩ := ih hΓ
      exact ⟨Taint.Untrusted, Taint.le_refl _, .netGet hc hmatch ht'⟩
  | netPost hc hmatch _ ih =>
      obtain ⟨τ', hle, ht'⟩ := ih hΓ
      have htr := Taint.le_trusted_eq hle
      subst htr
      exact ⟨Taint.Untrusted, Taint.le_refl _, .netPost hc hmatch ht'⟩
  | fsWrite hc hsub _ ih =>
      obtain ⟨τ', hle, ht'⟩ := ih hΓ
      have htr := Taint.le_trusted_eq hle
      subst htr
      exact ⟨Taint.Trusted, Taint.le_refl _, .fsWrite hc hsub ht'⟩
  | infer hc htok _ _ ihp ihi =>
      obtain ⟨τp', hlep, htp'⟩ := ihp hΓ
      have htr := Taint.le_trusted_eq hlep
      subst htr
      obtain ⟨_, _, hti'⟩ := ihi hΓ
      exact ⟨Taint.Untrusted, Taint.le_refl _, .infer hc htok htp' hti'⟩
  | mcpCall hc htl hclr _ ih =>
      obtain ⟨_, _, ht'⟩ := ih hΓ
      exact ⟨Taint.Untrusted, Taint.le_refl _, .mcpCall hc htl hclr ht'⟩
  | breakGlass hc hsm hpos _ ih =>
      obtain ⟨τr', hler, htr'⟩ := ih hΓ
      have htr := Taint.le_trusted_eq hler
      subst htr
      exact ⟨Taint.Trusted, Taint.le_refl _, .breakGlass hc hsm hpos htr'⟩

/-- Weakening (De Bruijn shifting) lemma for `HasTypePC`. -/
theorem hasTypePC_shift {Γ1 Γ2 Δ : Ctx} {C : CapCtx} {pc : Taint}
    {e : Expr} {t : Ty} {τ : Taint}
    (ht : HasTypePC (Γ1 ++ Γ2) C pc e t τ) :
    HasTypePC (Γ1 ++ Δ ++ Γ2) C pc (e.shift Δ.length Γ1.length) t τ := by
  generalize hΓ : Γ1 ++ Γ2 = Γ at ht
  induction ht generalizing Γ1 with
  | litUnit => exact .litUnit
  | litBool => exact .litBool
  | litInt => exact .litInt
  | litStr => exact .litStr
  | var hidx =>
      rename_i idx ti τi
      subst hΓ
      simp only [Expr.shift]
      split
      · rename_i hlt
        apply HasTypePC.var
        rw [List.getElem?_append_left hlt] at hidx
        rw [List.append_assoc, List.getElem?_append_left hlt]
        exact hidx
      · rename_i hge
        have hle : Γ1.length ≤ idx := Nat.le_of_not_lt hge
        apply HasTypePC.var
        rw [List.getElem?_append_right hle] at hidx
        rw [List.append_assoc, List.getElem?_append_right (by omega)]
        have hge2 : Δ.length ≤ idx + Δ.length - Γ1.length := by omega
        rw [List.getElem?_append_right hge2]
        have heq : idx + Δ.length - Γ1.length - Δ.length = idx - Γ1.length := by omega
        rw [heq]
        exact hidx
  | letIn _ _ ih1 ih2 =>
      subst hΓ
      apply HasTypePC.letIn (ih1 rfl)
      have h2 := @ih2 (_ :: Γ1) rfl
      simpa [List.cons_append] using h2
  | ifElse _ _ _ ihc iht ihe =>
      exact .ifElse (ihc hΓ) (iht hΓ) (ihe hΓ)
  | binAdd _ _ ih1 ih2 =>
      exact .binAdd (ih1 hΓ) (ih2 hΓ)
  | strConcat _ _ ih1 ih2 =>
      exact .strConcat (ih1 hΓ) (ih2 hΓ)
  | sanitize _ ih =>
      exact .sanitize (ih hΓ)
  | attenuate hc hatt _ ih =>
      exact .attenuate hc hatt (ih hΓ)
  | netGet hc hmatch _ ih =>
      exact .netGet hc hmatch (ih hΓ)
  | netPost hc hmatch _ ih =>
      exact .netPost hc hmatch (ih hΓ)
  | fsWrite hc hsub _ ih =>
      exact .fsWrite hc hsub (ih hΓ)
  | infer hc htok _ _ ihp ihi =>
      exact .infer hc htok (ihp hΓ) (ihi hΓ)
  | mcpCall hc htl hclr _ ih =>
      exact .mcpCall hc htl hclr (ih hΓ)
  | breakGlass hc hsm hpos _ ih =>
      exact .breakGlass hc hsm hpos (ih hΓ)

/-- Closed values are independent of both capability context `C` and control taint `pc`. -/
theorem hasTypePC_value_weaken {Γ : Ctx} {C C' : CapCtx} {pc pc' : Taint}
    {v : Expr} {t : Ty} {τ : Taint}
    (hv : v.isValue) (ht : HasTypePC Γ C pc v t τ) :
    HasTypePC Γ C' pc' v t τ := by
  cases v <;> simp [Expr.isValue] at hv
  · cases ht; exact .litUnit
  · cases ht; exact .litBool
  · cases ht; exact .litInt
  · cases ht; exact .litStr

/-- Substitution lemma for `HasTypePC` (with `v` a value). -/
theorem hasTypePC_subst {Γ1 Γ2 : Ctx} {C : CapCtx} {pc : Taint}
    {e v : Expr} {t1 t2 : Ty} {τ1 τ2 : Taint}
    (hv : v.isValue)
    (htv : HasTypePC Γ2 C pc v t1 τ1)
    (hte : HasTypePC (Γ1 ++ (t1, τ1) :: Γ2) C pc e t2 τ2) :
    HasTypePC (Γ1 ++ Γ2) C pc (e.subst Γ1.length v) t2 τ2 := by
  have htv_all : ∀ C' pc', HasTypePC Γ2 C' pc' v t1 τ1 :=
    fun C' pc' => hasTypePC_value_weaken hv htv
  clear htv
  generalize hΓ : Γ1 ++ (t1, τ1) :: Γ2 = Γ at hte
  induction hte generalizing Γ1 with
  | litUnit => exact .litUnit
  | litBool => exact .litBool
  | litInt => exact .litInt
  | litStr => exact .litStr
  | var hidx =>
      rename_i C_cur pc_cur idx ti τi
      subst hΓ
      simp only [Expr.subst]
      by_cases heq : idx = Γ1.length
      · subst heq
        simp only [beq_self_eq_true, ↓reduceIte]
        rw [List.getElem?_append_right (Nat.le_refl _)] at hidx
        simp only [Nat.sub_self, List.getElem?_cons_zero, Option.some.injEq, Prod.mk.injEq] at hidx
        rcases hidx with ⟨rfl, rfl⟩
        have hshift := @hasTypePC_shift [] Γ2 Γ1 C_cur pc_cur v t1 τ1 (htv_all C_cur pc_cur)
        simp only [List.nil_append, List.length_nil] at hshift
        have hvshift : v.shift Γ1.length 0 = v := by
          cases v <;> simp [Expr.isValue] at hv <;> rfl
        rw [hvshift] at hshift
        exact hshift
      · have hbeq : (idx == Γ1.length) = false := beq_false_of_ne heq
        simp only [hbeq, Bool.false_eq_true, ↓reduceIte]
        by_cases hgt : Γ1.length < idx
        · simp only [hgt, ↓reduceIte]
          apply HasTypePC.var
          rw [List.getElem?_append_right (Nat.le_of_lt hgt)] at hidx
          have hpos : idx - Γ1.length = (idx - 1 - Γ1.length) + 1 := by omega
          rw [hpos, List.getElem?_cons_succ] at hidx
          rw [List.getElem?_append_right (by omega)]
          exact hidx
        · simp only [hgt, ↓reduceIte]
          have hlt : idx < Γ1.length := by omega
          apply HasTypePC.var
          rw [List.getElem?_append_left hlt] at hidx
          rw [List.getElem?_append_left hlt]
          exact hidx
  | @letIn _ _ _ _ _ tr τr _ _ _ _ ih1 ih2 =>
      subst hΓ
      apply HasTypePC.letIn (ih1 rfl)
      have hvshift : v.shift 1 0 = v := by
        cases v <;> simp [Expr.isValue] at hv <;> rfl
      rw [hvshift]
      have h2 := @ih2 ((tr, τr) :: Γ1) (by simp)
      simpa [List.cons_append] using h2
  | ifElse _ _ _ ihc iht ihe =>
      exact .ifElse (ihc hΓ) (iht hΓ) (ihe hΓ)
  | binAdd _ _ ih1 ih2 =>
      exact .binAdd (ih1 hΓ) (ih2 hΓ)
  | strConcat _ _ ih1 ih2 =>
      exact .strConcat (ih1 hΓ) (ih2 hΓ)
  | sanitize _ ih =>
      exact .sanitize (ih hΓ)
  | attenuate hc hatt _ ih =>
      exact .attenuate hc hatt (ih hΓ)
  | netGet hc hmatch _ ih =>
      exact .netGet hc hmatch (ih hΓ)
  | netPost hc hmatch _ ih =>
      exact .netPost hc hmatch (ih hΓ)
  | fsWrite hc hsub _ ih =>
      exact .fsWrite hc hsub (ih hΓ)
  | infer hc htok _ _ ihp ihi =>
      exact .infer hc htok (ihp hΓ) (ihi hΓ)
  | mcpCall hc htl hclr _ ih =>
      exact .mcpCall hc htl hclr (ih hΓ)
  | breakGlass hc hsm hpos _ ih =>
      exact .breakGlass hc hsm hpos (ih hΓ)

/-! ## Theorem 1: Capability Safety (Including MCP Clearance & BreakGlass) -/

/--
**Theorem 1 (Capability Safety, arbitrary `pc`):**
If `HasTypePC Γ C pc e t τ` and `Step s e ev s' e'`, then any effect recorded
in `ev` (including `Net`, `Fs`, `Infer`, `Mcp` tool & clearance, and `BreakGlass`)
is strictly authorized by a capability in `C`.
-/
theorem capability_safety_pc {Γ : Ctx} {C : CapCtx} {pc : Taint} {e : Expr} {t : Ty} {τ : Taint}
    {s s' : State} {ev : TraceEvent} {e' : Expr}
    (ht : HasTypePC Γ C pc e t τ)
    (hstep : Step s e ev s' e') :
    Authorized C ev := by
  induction hstep generalizing Γ C pc t τ with
  | letStep _ ih =>
      cases ht with
      | letIn ht1 _ => exact ih ht1
  | letVal _ => trivial
  | ifCond _ ih =>
      cases ht with
      | ifElse htc _ _ => exact ih htc
  | ifTrue => trivial
  | ifFalse => trivial
  | addL _ ih =>
      cases ht with
      | binAdd ht1 _ => exact ih ht1
  | addR _ ih =>
      cases ht with
      | binAdd _ ht2 => exact ih ht2
  | addVal => trivial
  | concatL _ ih =>
      cases ht with
      | strConcat ht1 _ => exact ih ht1
  | concatR _ ih =>
      cases ht with
      | strConcat _ ht2 => exact ih ht2
  | concatVal => trivial
  | sanitizeStep _ ih =>
      cases ht with
      | sanitize hte => exact ih hte
  | sanitizeStr => trivial
  | sanitizeInt => trivial
  | sanitizeBool => trivial
  | sanitizeUnit => trivial
  | attenuateStep _ _ _ ih =>
      cases ht with
      | attenuate hc hatt htb =>
          have hauth' : Authorized (_ :: C) _ := ih htb
          have hbound : CapBounded (_ :: C) C :=
            capBounded_cons_attenuated (List.mem_of_getElem? hc) hatt
          exact authorized_of_capBounded hbound hauth'
  | attenuateVal _ _ _ => trivial
  | netGetStep _ ih =>
      cases ht with
      | netGet _ _ htp => exact ih htp
  | netGetExec _ _ =>
      cases ht with
      | netGet hc hmatch _ =>
          exact ⟨_, _, List.mem_of_getElem? hc, hmatch⟩
  | netPostStep _ ih =>
      cases ht with
      | netPost _ _ htb => exact ih htb
  | netPostExec _ _ =>
      cases ht with
      | netPost hc hmatch _ =>
          exact ⟨_, _, List.mem_of_getElem? hc, hmatch⟩
  | fsWriteStep _ ih =>
      cases ht with
      | fsWrite _ _ htp => exact ih htp
  | fsWriteExec _ _ =>
      cases ht with
      | fsWrite hc hsub _ =>
          exact ⟨_, _, List.mem_of_getElem? hc, hsub⟩
  | inferPromptStep _ ih =>
      cases ht with
      | infer _ _ htp _ => exact ih htp
  | inferInputStep _ ih =>
      cases ht with
      | infer _ _ _ hti => exact ih hti
  | inferExec _ _ =>
      cases ht with
      | infer hc htok _ _ =>
          exact ⟨_, List.mem_of_getElem? hc, htok⟩
  | mcpCallStep _ ih =>
      cases ht with
      | mcpCall _ _ _ htp => exact ih htp
  | mcpCallExec _ _ _ =>
      cases ht with
      | mcpCall hc htl hclr _ =>
          exact ⟨_, _, List.mem_of_getElem? hc, htl, hclr⟩
  | breakGlassStep _ ih =>
      cases ht with
      | breakGlass _ _ _ htr => exact ih htr
  | breakGlassExec _ _ _ =>
      cases ht with
      | breakGlass hc hsm hpos _ =>
          exact ⟨_, _, _, List.mem_of_getElem? hc, hsm, hpos⟩

/-- Top-level Theorem 1 (`capability_safety`) at `HasType Γ C e t τ`. -/
theorem capability_safety {Γ : Ctx} {C : CapCtx} {e : Expr} {t : Ty} {τ : Taint}
    {s s' : State} {ev : TraceEvent} {e' : Expr}
    (ht : HasType Γ C e t τ)
    (hstep : Step s e ev s' e') :
    Authorized C ev :=
  capability_safety_pc ht hstep

/-! ## Theorem 2: Explicit Taint Non-Interference (FsWrite, NetPost, BreakGlass) -/

theorem taint_non_interference_pc {Γ : Ctx} {C : CapCtx} {pc : Taint} {e : Expr} {t : Ty} {τ : Taint}
    {s s' : State} {dir : String} {v_taint : Taint} {e' : Expr}
    (ht : HasTypePC Γ C pc e t τ)
    (hstep : Step s e (.fsWrite dir v_taint) s' e') :
    v_taint = Taint.Trusted := by
  generalize hev : TraceEvent.fsWrite dir v_taint = ev at hstep
  induction hstep generalizing Γ C pc t τ with
  | letStep _ ih => cases ht with | letIn ht1 _ => exact ih ht1 hev
  | letVal _ => cases hev
  | ifCond _ ih => cases ht with | ifElse htc _ _ => exact ih htc hev
  | ifTrue => cases hev
  | ifFalse => cases hev
  | addL _ ih => cases ht with | binAdd ht1 _ => exact ih ht1 hev
  | addR _ ih => cases ht with | binAdd _ ht2 => exact ih ht2 hev
  | addVal => cases hev
  | concatL _ ih => cases ht with | strConcat ht1 _ => exact ih ht1 hev
  | concatR _ ih => cases ht with | strConcat _ ht2 => exact ih ht2 hev
  | concatVal => cases hev
  | sanitizeStep _ ih => cases ht with | sanitize hte => exact ih hte hev
  | sanitizeStr => cases hev
  | sanitizeInt => cases hev
  | sanitizeBool => cases hev
  | sanitizeUnit => cases hev
  | attenuateStep _ _ _ ih => cases ht with | attenuate _ _ htb => exact ih htb hev
  | attenuateVal _ _ _ => cases hev
  | netGetStep _ ih => cases ht with | netGet _ _ htp => exact ih htp hev
  | netGetExec _ _ => cases hev
  | netPostStep _ ih => cases ht with | netPost _ _ htb => exact ih htb hev
  | netPostExec _ _ => cases hev
  | fsWriteStep _ ih => cases ht with | fsWrite _ _ htp => exact ih htp hev
  | fsWriteExec _ _ =>
      cases hev
      cases ht with
      | fsWrite _ _ htp => cases htp; rfl
  | inferPromptStep _ ih => cases ht with | infer _ _ htp _ => exact ih htp hev
  | inferInputStep _ ih => cases ht with | infer _ _ _ hti => exact ih hti hev
  | inferExec _ _ => cases hev
  | mcpCallStep _ ih => cases ht with | mcpCall _ _ _ htp => exact ih htp hev
  | mcpCallExec _ _ _ => cases hev
  | breakGlassStep _ ih => cases ht with | breakGlass _ _ _ htr => exact ih htr hev
  | breakGlassExec _ _ _ => cases hev

/--
**Theorem 2 (Taint Non-Interference for `FsWrite`):**
If `HasType Γ C e t τ` and `Step s e (TraceEvent.fsWrite dir v_taint) s' e'`,
then `v_taint = Taint.Trusted`.
-/
theorem taint_non_interference {Γ : Ctx} {C : CapCtx} {e : Expr} {t : Ty} {τ : Taint}
    {s s' : State} {dir : String} {v_taint : Taint} {e' : Expr}
    (ht : HasType Γ C e t τ)
    (hstep : Step s e (.fsWrite dir v_taint) s' e') :
    v_taint = Taint.Trusted :=
  taint_non_interference_pc ht hstep

/-- Companion Taint Non-Interference theorem for sensitive `NetPost` sinks. -/
theorem taint_non_interference_net_post {Γ : Ctx} {C : CapCtx} {pc : Taint} {e : Expr} {t : Ty} {τ : Taint}
    {s s' : State} {host : String} {v_taint : Taint} {e' : Expr}
    (ht : HasTypePC Γ C pc e t τ)
    (hstep : Step s e (.netPost host v_taint) s' e') :
    v_taint = Taint.Trusted := by
  generalize hev : TraceEvent.netPost host v_taint = ev at hstep
  induction hstep generalizing Γ C pc t τ with
  | letStep _ ih => cases ht with | letIn ht1 _ => exact ih ht1 hev
  | letVal _ => cases hev
  | ifCond _ ih => cases ht with | ifElse htc _ _ => exact ih htc hev
  | ifTrue => cases hev
  | ifFalse => cases hev
  | addL _ ih => cases ht with | binAdd ht1 _ => exact ih ht1 hev
  | addR _ ih => cases ht with | binAdd _ ht2 => exact ih ht2 hev
  | addVal => cases hev
  | concatL _ ih => cases ht with | strConcat ht1 _ => exact ih ht1 hev
  | concatR _ ih => cases ht with | strConcat _ ht2 => exact ih ht2 hev
  | concatVal => cases hev
  | sanitizeStep _ ih => cases ht with | sanitize hte => exact ih hte hev
  | sanitizeStr => cases hev
  | sanitizeInt => cases hev
  | sanitizeBool => cases hev
  | sanitizeUnit => cases hev
  | attenuateStep _ _ _ ih => cases ht with | attenuate _ _ htb => exact ih htb hev
  | attenuateVal _ _ _ => cases hev
  | netGetStep _ ih => cases ht with | netGet _ _ htp => exact ih htp hev
  | netGetExec _ _ => cases hev
  | netPostStep _ ih => cases ht with | netPost _ _ htb => exact ih htb hev
  | netPostExec _ _ =>
      cases hev
      cases ht with
      | netPost _ _ htb => cases htb; rfl
  | fsWriteStep _ ih => cases ht with | fsWrite _ _ htp => exact ih htp hev
  | fsWriteExec _ _ => cases hev
  | inferPromptStep _ ih => cases ht with | infer _ _ htp _ => exact ih htp hev
  | inferInputStep _ ih => cases ht with | infer _ _ _ hti => exact ih hti hev
  | inferExec _ _ => cases hev
  | mcpCallStep _ ih => cases ht with | mcpCall _ _ _ htp => exact ih htp hev
  | mcpCallExec _ _ _ => cases hev
  | breakGlassStep _ ih => cases ht with | breakGlass _ _ _ htr => exact ih htr hev
  | breakGlassExec _ _ _ => cases hev

/-- Companion Taint Non-Interference theorem for `BreakGlass` emergency bypass reasons. -/
theorem taint_non_interference_break_glass {Γ : Ctx} {C : CapCtx} {pc : Taint} {e : Expr} {t : Ty} {τ : Taint}
    {s s' : State} {sc : String} {v_taint : Taint} {e' : Expr}
    (ht : HasTypePC Γ C pc e t τ)
    (hstep : Step s e (.breakGlass sc v_taint) s' e') :
    v_taint = Taint.Trusted := by
  generalize hev : TraceEvent.breakGlass sc v_taint = ev at hstep
  induction hstep generalizing Γ C pc t τ with
  | letStep _ ih => cases ht with | letIn ht1 _ => exact ih ht1 hev
  | letVal _ => cases hev
  | ifCond _ ih => cases ht with | ifElse htc _ _ => exact ih htc hev
  | ifTrue => cases hev
  | ifFalse => cases hev
  | addL _ ih => cases ht with | binAdd ht1 _ => exact ih ht1 hev
  | addR _ ih => cases ht with | binAdd _ ht2 => exact ih ht2 hev
  | addVal => cases hev
  | concatL _ ih => cases ht with | strConcat ht1 _ => exact ih ht1 hev
  | concatR _ ih => cases ht with | strConcat _ ht2 => exact ih ht2 hev
  | concatVal => cases hev
  | sanitizeStep _ ih => cases ht with | sanitize hte => exact ih hte hev
  | sanitizeStr => cases hev
  | sanitizeInt => cases hev
  | sanitizeBool => cases hev
  | sanitizeUnit => cases hev
  | attenuateStep _ _ _ ih => cases ht with | attenuate _ _ htb => exact ih htb hev
  | attenuateVal _ _ _ => cases hev
  | netGetStep _ ih => cases ht with | netGet _ _ htp => exact ih htp hev
  | netGetExec _ _ => cases hev
  | netPostStep _ ih => cases ht with | netPost _ _ htb => exact ih htb hev
  | netPostExec _ _ => cases hev
  | fsWriteStep _ ih => cases ht with | fsWrite _ _ htp => exact ih htp hev
  | fsWriteExec _ _ => cases hev
  | inferPromptStep _ ih => cases ht with | infer _ _ htp _ => exact ih htp hev
  | inferInputStep _ ih => cases ht with | infer _ _ _ hti => exact ih hti hev
  | inferExec _ _ => cases hev
  | mcpCallStep _ ih => cases ht with | mcpCall _ _ _ htp => exact ih htp hev
  | mcpCallExec _ _ _ => cases hev
  | breakGlassStep _ ih => cases ht with | breakGlass _ _ _ htr => exact ih htr hev
  | breakGlassExec _ _ _ =>
      cases hev
      cases ht with
      | breakGlass _ _ _ htr => cases htr; rfl

/-! ## Theorem 3: Implicit-Flow Sink Protection -/

/--
**Theorem 3 (Implicit-Flow Sink Protection):**
No expression executing under an `Untrusted` control-flow context (`pc = Untrusted`,
such as inside a branch conditioned on untrusted `Net`, `Infer`, or `Mcp` data)
can ever emit a sensitive sink event (`fsWrite`, `netPost`, or `breakGlass`).
-/
theorem implicit_flow_sink_protection {Γ : Ctx} {C : CapCtx} {e : Expr} {t : Ty} {τ : Taint}
    {s s' : State} {ev : TraceEvent} {e' : Expr}
    (ht : HasTypePC Γ C Taint.Untrusted e t τ)
    (hstep : Step s e ev s' e') :
    ¬ ev.isSensitiveSink := by
  generalize hpc : Taint.Untrusted = pc at ht
  induction hstep generalizing Γ C pc t τ with
  | letStep _ ih => cases ht with | letIn ht1 _ => exact ih pc hpc ht1
  | letVal _ => simp [TraceEvent.isSensitiveSink]
  | ifCond _ ih => cases ht with | ifElse htc _ _ => exact ih pc hpc htc
  | ifTrue => simp [TraceEvent.isSensitiveSink]
  | ifFalse => simp [TraceEvent.isSensitiveSink]
  | addL _ ih => cases ht with | binAdd ht1 _ => exact ih pc hpc ht1
  | addR _ ih => cases ht with | binAdd _ ht2 => exact ih pc hpc ht2
  | addVal => simp [TraceEvent.isSensitiveSink]
  | concatL _ ih => cases ht with | strConcat ht1 _ => exact ih pc hpc ht1
  | concatR _ ih => cases ht with | strConcat _ ht2 => exact ih pc hpc ht2
  | concatVal => simp [TraceEvent.isSensitiveSink]
  | sanitizeStep _ ih => cases ht with | sanitize hte => exact ih pc hpc hte
  | sanitizeStr => simp [TraceEvent.isSensitiveSink]
  | sanitizeInt => simp [TraceEvent.isSensitiveSink]
  | sanitizeBool => simp [TraceEvent.isSensitiveSink]
  | sanitizeUnit => simp [TraceEvent.isSensitiveSink]
  | attenuateStep _ _ _ ih => cases ht with | attenuate _ _ htb => exact ih pc hpc htb
  | attenuateVal _ _ _ => simp [TraceEvent.isSensitiveSink]
  | netGetStep _ ih => cases ht with | netGet _ _ htp => exact ih pc hpc htp
  | netGetExec _ _ => simp [TraceEvent.isSensitiveSink]
  | netPostStep _ _ => cases ht; cases hpc
  | netPostExec _ _ => cases ht; cases hpc
  | fsWriteStep _ _ => cases ht; cases hpc
  | fsWriteExec _ _ => cases ht; cases hpc
  | inferPromptStep _ _ => cases ht; cases hpc
  | inferInputStep _ _ => cases ht; cases hpc
  | inferExec _ _ => cases ht; cases hpc
  | mcpCallStep _ ih => cases ht with | mcpCall _ _ _ htp => exact ih pc hpc htp
  | mcpCallExec _ _ _ => simp [TraceEvent.isSensitiveSink]
  | breakGlassStep _ _ => cases ht; cases hpc
  | breakGlassExec _ _ _ => cases ht; cases hpc

/-! ## Type Preservation and Multi-Step Security Extensions -/

/--
Supporting Lemma (`type_preservation_pc`):
Small-step reduction preserves base type `t`, capability context `C`, control
context `pc`, and never escalates taint (`τ' ⊑ τ`).
-/
theorem type_preservation_pc {Γ : Ctx} {C : CapCtx} {pc : Taint} {e : Expr} {t : Ty} {τ : Taint}
    {s s' : State} {ev : TraceEvent} {e' : Expr}
    (ht : HasTypePC Γ C pc e t τ)
    (hstep : Step s e ev s' e') :
    ∃ τ', Taint.le τ' τ ∧ HasTypePC Γ C pc e' t τ' := by
  induction hstep generalizing Γ C pc t τ with
  | letStep _ ih =>
      cases ht with
      | letIn ht1 ht2 =>
          obtain ⟨τ1', hle1, ht1'⟩ := ih ht1
          obtain ⟨τ2', hle2, ht2'⟩ := hasTypePC_ctx_mono (ctxLe_cons hle1 (ctxLe_refl Γ)) ht2
          exact ⟨τ2', hle2, .letIn ht1' ht2'⟩
  | letVal hv =>
      cases ht with
      | letIn ht1 ht2 =>
          have hsub := @hasTypePC_subst [] Γ C pc _ _ _ _ _ _ hv ht1 ht2
          exact ⟨τ, Taint.le_refl τ, hsub⟩
  | ifCond _ ih =>
      cases ht with
      | ifElse htc ht1 ht2 =>
          obtain ⟨τc', hlec, htc'⟩ := ih htc
          have hpc_le := Taint.join_mono (Taint.le_refl pc) hlec
          exact ⟨Taint.join τc' (Taint.join _ _),
                 Taint.join_mono hlec (Taint.le_refl _),
                 .ifElse htc' (hasTypePC_pc_antimono hpc_le ht1)
                              (hasTypePC_pc_antimono hpc_le ht2)⟩
  | ifTrue =>
      cases ht with
      | ifElse _ ht1 _ =>
          exact ⟨_, Taint.le_trans (Taint.join_le_left _ _) (Taint.join_le_right _ _),
                 hasTypePC_pc_antimono (Taint.join_le_left pc _) ht1⟩
  | ifFalse =>
      cases ht with
      | ifElse _ _ ht2 =>
          exact ⟨_, Taint.le_trans (Taint.join_le_right _ _) (Taint.join_le_right _ _),
                 hasTypePC_pc_antimono (Taint.join_le_left pc _) ht2⟩
  | addL _ ih =>
      cases ht with
      | binAdd ht1 ht2 =>
          obtain ⟨τ1', hle1, ht1'⟩ := ih ht1
          exact ⟨Taint.join τ1' _, Taint.join_mono hle1 (Taint.le_refl _), .binAdd ht1' ht2⟩
  | addR _ ih =>
      cases ht with
      | binAdd ht1 ht2 =>
          obtain ⟨τ2', hle2, ht2'⟩ := ih ht2
          exact ⟨Taint.join _ τ2', Taint.join_mono (Taint.le_refl _) hle2, .binAdd ht1 ht2'⟩
  | addVal =>
      cases ht with
      | binAdd ht1 ht2 =>
          cases ht1; cases ht2
          exact ⟨_, Taint.le_refl _, .litInt⟩
  | concatL _ ih =>
      cases ht with
      | strConcat ht1 ht2 =>
          obtain ⟨τ1', hle1, ht1'⟩ := ih ht1
          exact ⟨Taint.join τ1' _, Taint.join_mono hle1 (Taint.le_refl _), .strConcat ht1' ht2⟩
  | concatR _ ih =>
      cases ht with
      | strConcat ht1 ht2 =>
          obtain ⟨τ2', hle2, ht2'⟩ := ih ht2
          exact ⟨Taint.join _ τ2', Taint.join_mono (Taint.le_refl _) hle2, .strConcat ht1 ht2'⟩
  | concatVal =>
      cases ht with
      | strConcat ht1 ht2 =>
          cases ht1; cases ht2
          exact ⟨_, Taint.le_refl _, .litStr⟩
  | sanitizeStep _ ih =>
      cases ht with
      | sanitize hte =>
          obtain ⟨_, _, hte'⟩ := ih hte
          exact ⟨Taint.Trusted, Taint.le_refl _, .sanitize hte'⟩
  | sanitizeStr =>
      cases ht with
      | sanitize hte => cases hte; exact ⟨Taint.Trusted, Taint.le_refl _, .litStr⟩
  | sanitizeInt =>
      cases ht with
      | sanitize hte => cases hte; exact ⟨Taint.Trusted, Taint.le_refl _, .litInt⟩
  | sanitizeBool =>
      cases ht with
      | sanitize hte => cases hte; exact ⟨Taint.Trusted, Taint.le_refl _, .litBool⟩
  | sanitizeUnit =>
      cases ht with
      | sanitize hte => cases hte; exact ⟨Taint.Trusted, Taint.le_refl _, .litUnit⟩
  | attenuateStep _ _ _ ih =>
      cases ht with
      | attenuate hc hatt htb =>
          obtain ⟨τ', hle, htb'⟩ := ih htb
          exact ⟨τ', hle, .attenuate hc hatt htb'⟩
  | attenuateVal _ _ hv =>
      cases ht with
      | attenuate _ _ htb =>
          exact ⟨τ, Taint.le_refl τ, hasTypePC_value_weaken hv htb⟩
  | netGetStep _ ih =>
      cases ht with
      | netGet hc hmatch htp =>
          obtain ⟨_, _, htp'⟩ := ih htp
          exact ⟨Taint.Untrusted, Taint.le_refl _, .netGet hc hmatch htp'⟩
  | netGetExec _ _ =>
      cases ht with
      | netGet _ _ _ => exact ⟨Taint.Untrusted, Taint.le_refl _, .litStr⟩
  | netPostStep _ ih =>
      cases ht with
      | netPost hc hmatch htb =>
          obtain ⟨τb', hleb, htb'⟩ := ih htb
          have htr := Taint.le_trusted_eq hleb
          subst htr
          exact ⟨Taint.Untrusted, Taint.le_refl _, .netPost hc hmatch htb'⟩
  | netPostExec _ _ =>
      cases ht with
      | netPost _ _ _ => exact ⟨Taint.Untrusted, Taint.le_refl _, .litStr⟩
  | fsWriteStep _ ih =>
      cases ht with
      | fsWrite hc hsub htp =>
          obtain ⟨τp', hlep, htp'⟩ := ih htp
          have htr := Taint.le_trusted_eq hlep
          subst htr
          exact ⟨Taint.Trusted, Taint.le_refl _, .fsWrite hc hsub htp'⟩
  | fsWriteExec _ _ =>
      cases ht with
      | fsWrite _ _ _ => exact ⟨Taint.Trusted, Taint.le_refl _, .litUnit⟩
  | inferPromptStep _ ih =>
      cases ht with
      | infer hc htok htp hti =>
          obtain ⟨τp', hlep, htp'⟩ := ih htp
          have htr := Taint.le_trusted_eq hlep
          subst htr
          exact ⟨Taint.Untrusted, Taint.le_refl _, .infer hc htok htp' hti⟩
  | inferInputStep _ ih =>
      cases ht with
      | infer hc htok htp hti =>
          obtain ⟨_, _, hti'⟩ := ih hti
          exact ⟨Taint.Untrusted, Taint.le_refl _, .infer hc htok htp hti'⟩
  | inferExec _ _ =>
      cases ht with
      | infer _ _ _ _ => exact ⟨Taint.Untrusted, Taint.le_refl _, .litStr⟩
  | mcpCallStep _ ih =>
      cases ht with
      | mcpCall hc htl hclr htp =>
          obtain ⟨_, _, htp'⟩ := ih htp
          exact ⟨Taint.Untrusted, Taint.le_refl _, .mcpCall hc htl hclr htp'⟩
  | mcpCallExec _ _ _ =>
      cases ht with
      | mcpCall _ _ _ _ => exact ⟨Taint.Untrusted, Taint.le_refl _, .litStr⟩
  | breakGlassStep _ ih =>
      cases ht with
      | breakGlass hc hsm hpos htr' =>
          obtain ⟨τr', hler, htr''⟩ := ih htr'
          have htr := Taint.le_trusted_eq hler
          subst htr
          exact ⟨Taint.Trusted, Taint.le_refl _, .breakGlass hc hsm hpos htr''⟩
  | breakGlassExec _ _ _ =>
      cases ht with
      | breakGlass _ _ _ _ => exact ⟨Taint.Trusted, Taint.le_refl _, .litBool⟩

/-- Top-level `type_preservation` lemma at `HasType`. -/
theorem type_preservation {Γ : Ctx} {C : CapCtx} {e : Expr} {t : Ty} {τ : Taint}
    {s s' : State} {ev : TraceEvent} {e' : Expr}
    (ht : HasType Γ C e t τ)
    (hstep : Step s e ev s' e') :
    ∃ τ', Taint.le τ' τ ∧ HasType Γ C e' t τ' :=
  type_preservation_pc ht hstep

/-- Multi-step Capability Safety: every event along a `StarStep` trace is authorized by `C`. -/
theorem star_capability_safety {Γ : Ctx} {C : CapCtx} {e : Expr} {t : Ty} {τ : Taint}
    {s s' : State} {evs : List TraceEvent} {e' : Expr}
    (ht : HasType Γ C e t τ)
    (hstar : StarStep s e evs s' e') :
    ∀ ev, ev ∈ evs → Authorized C ev := by
  induction hstar generalizing τ with
  | refl => intro _ hmem; cases hmem
  | step hstep _ ih =>
      intro ev hmem
      rcases List.mem_cons.mp hmem with rfl | htail
      · exact capability_safety ht hstep
      · obtain ⟨_, _, ht'⟩ := type_preservation ht hstep
        exact ih ht' ev htail

/-- Multi-step Taint Non-Interference: every `fsWrite` along a `StarStep` trace is `Trusted`. -/
theorem star_taint_non_interference {Γ : Ctx} {C : CapCtx} {e : Expr} {t : Ty} {τ : Taint}
    {s s' : State} {evs : List TraceEvent} {e' : Expr}
    (ht : HasType Γ C e t τ)
    (hstar : StarStep s e evs s' e') :
    ∀ dir v_taint, TraceEvent.fsWrite dir v_taint ∈ evs → v_taint = Taint.Trusted := by
  induction hstar generalizing τ with
  | refl => intro _ _ hmem; cases hmem
  | step hstep _ ih =>
      intro dir v_taint hmem
      rcases List.mem_cons.mp hmem with heq | htail
      · rw [← heq] at hstep
        exact taint_non_interference ht hstep
      · obtain ⟨_, _, ht'⟩ := type_preservation ht hstep
        exact ih ht' dir v_taint htail

/-- Multi-step Implicit-Flow Sink Protection: no sensitive sink can fire along any `StarStep` under `pc = Untrusted`. -/
theorem star_implicit_flow_sink_protection {Γ : Ctx} {C : CapCtx} {e : Expr} {t : Ty} {τ : Taint}
    {s s' : State} {evs : List TraceEvent} {e' : Expr}
    (ht : HasTypePC Γ C Taint.Untrusted e t τ)
    (hstar : StarStep s e evs s' e') :
    ∀ ev, ev ∈ evs → ¬ ev.isSensitiveSink := by
  induction hstar generalizing τ with
  | refl => intro _ hmem; cases hmem
  | step hstep _ ih =>
      intro ev hmem
      rcases List.mem_cons.mp hmem with rfl | htail
      · exact implicit_flow_sink_protection ht hstep
      · obtain ⟨_, _, ht'⟩ := type_preservation_pc ht hstep
        exact ih ht' ev htail

end Hbg
