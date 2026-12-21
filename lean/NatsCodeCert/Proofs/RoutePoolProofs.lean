/-
  NatsCodeCert.Proofs.RoutePoolProofs — Disjoint Proofs for Pillar IV (N12)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, <= {propext}).
-/
import NatsCodeCert.Spec.RoutePool
import NatsCodeCert.Spec.SecuritySpec

namespace NatsCodeCert.Proofs.RoutePoolProofs

open NatsCodeCert.Spec.RoutePool
open NatsCodeCert.Spec.SecuritySpec

private theorem intIsZero_false_of_ne_zero (x : Int) (hnz : x ≠ 0) :
    intIsZero x = false := by
  cases x with
  | ofNat n =>
    cases n with
    | zero => exact False.elim (hnz rfl)
    | succ k => rfl
  | negSucc k => rfl

private theorem intLeZero_true_of_le (x : Int) (hle : x ≤ 0) :
    intLeZero x = true := by
  cases x with
  | ofNat n =>
    cases n with
    | zero => rfl
    | succ k =>
      have hnat : k + 1 ≤ 0 := Int.ofNat_le.mp hle
      exact False.elim (Nat.not_succ_le_zero k hnat)
  | negSucc k => rfl

private theorem intIsNeg_true_of_lt (x : Int) (hlt : x < 0) :
    intIsNeg x = true := by
  cases x with
  | ofNat n =>
    have hnat : n < 0 := Int.ofNat_lt.mp hlt
    exact False.elim (Nat.not_lt_zero n hnat)
  | negSucc k => rfl

private theorem nat_lt_of_ble_false {a b : Nat} (h : Nat.ble a b = false) : b < a := by
  have hle : ¬ (a ≤ b) := by
    intro hab
    have htrue : Nat.ble a b = true := Nat.ble_eq_true_of_le hab
    rw [htrue] at h
    contradiction
  exact Nat.gt_of_not_le hle

/-! ### N12 (GHSA-4fpp-8grw-j976): Non-Pooled Cluster Route `RoutePoolIdx` Bounds Safety -/

theorem n12_effective_pool_size_pos (ctx : RouteAddCtx) (hpos : 0 < ctx.localRoutesPoolSize) :
    0 < effectivePoolSize ctx := by
  unfold effectivePoolSize
  cases ctx.infoRoutePoolSize with
  | ofNat k => exact Nat.lt_of_lt_of_le hpos (Nat.le_max_left _ _)
  | negSucc _ => exact hpos

theorem n12_non_pooled_nonzero_idx_rejected (ctx : RouteAddCtx)
    (hnoPool : ctx.infoRoutePoolSize ≤ 0 ∨ ctx.localClusterPoolOpt < 0)
    (hnz : ctx.infoRoutePoolIdx ≠ 0) :
    addRouteValidate ctx = .rejectProtoViolation := by
  unfold addRouteValidate
  have hcond : (intLeZero ctx.infoRoutePoolSize || intIsNeg ctx.localClusterPoolOpt) = true := by
    cases hnoPool with
    | inl h => rw [intLeZero_true_of_le _ h]; rfl
    | inr h => rw [intIsNeg_true_of_lt _ h]; cases intLeZero ctx.infoRoutePoolSize <;> rfl
  have hz : intIsZero ctx.infoRoutePoolIdx = false := intIsZero_false_of_ne_zero _ hnz
  rw [hcond, hz]
  cases ctx.hasAccountName <;> rfl

theorem n12_accepted_idx_always_in_bounds (ctx : RouteAddCtx) (hpos : 0 < ctx.localRoutesPoolSize) :
    ∀ idx np, addRouteValidate ctx = .accept idx np → idx < effectivePoolSize ctx := by
  intro idx np hacc
  have heffPos : 0 < effectivePoolSize ctx := n12_effective_pool_size_pos ctx hpos
  unfold addRouteValidate at hacc
  cases hnp : (intLeZero ctx.infoRoutePoolSize || intIsNeg ctx.localClusterPoolOpt) with
  | true =>
    rw [hnp] at hacc
    cases ha : ctx.hasAccountName with
    | true => rw [ha] at hacc; contradiction
    | false =>
      rw [ha] at hacc
      cases hz : intIsZero ctx.infoRoutePoolIdx with
      | false => rw [hz] at hacc; contradiction
      | true =>
        rw [hz] at hacc
        injection hacc with hidx _
        rw [← hidx]
        exact heffPos
  | false =>
    rw [hnp] at hacc
    cases hsol : ctx.didSolicit with
    | true =>
      rw [hsol] at hacc
      cases hz : intIsZero ctx.infoRoutePoolIdx with
      | false => rw [hz] at hacc; contradiction
      | true =>
        rw [hz] at hacc
        injection hacc with hidx _
        rw [← hidx]
        exact heffPos
    | false =>
      rw [hsol] at hacc
      cases hidxInt : ctx.infoRoutePoolIdx with
      | negSucc k =>
        rw [hidxInt] at hacc
        contradiction
      | ofNat k =>
        rw [hidxInt] at hacc
        cases hge : Nat.ble (effectivePoolSize ctx) k with
        | true =>
          change (if false || Nat.ble (effectivePoolSize ctx) k then _ else _) = _ at hacc
          rw [hge] at hacc
          contradiction
        | false =>
          change (if false || Nat.ble (effectivePoolSize ctx) k then _ else _) = _ at hacc
          rw [hge] at hacc
          injection hacc with hidx _
          rw [← hidx]
          exact nat_lt_of_ble_false hge

theorem n12_route_pool_safe_sound (ctx : RouteAddCtx) :
    SpecN12_RoutePoolSafe ctx :=
  ⟨n12_non_pooled_nonzero_idx_rejected ctx, n12_accepted_idx_always_in_bounds ctx⟩

theorem n12_non_pooled_zero_idx_no_account_accepted (ctx : RouteAddCtx)
    (hnoPool : ctx.infoRoutePoolSize ≤ 0 ∨ ctx.localClusterPoolOpt < 0)
    (hnoAcc : ctx.hasAccountName = false) (hzero : ctx.infoRoutePoolIdx = 0) :
    addRouteValidate ctx = .accept 0 true := by
  unfold addRouteValidate
  have hcond : (intLeZero ctx.infoRoutePoolSize || intIsNeg ctx.localClusterPoolOpt) = true := by
    cases hnoPool with
    | inl h => rw [intLeZero_true_of_le _ h]; rfl
    | inr h => rw [intIsNeg_true_of_lt _ h]; cases intLeZero ctx.infoRoutePoolSize <;> rfl
  rw [hcond, hnoAcc, hzero]
  rfl

theorem n12_solicited_nonzero_idx_rejected (ctx : RouteAddCtx)
    (hsol : ctx.didSolicit = true) (hnz : ctx.infoRoutePoolIdx ≠ 0) :
    addRouteValidate ctx = .rejectProtoViolation := by
  unfold addRouteValidate
  have hz : intIsZero ctx.infoRoutePoolIdx = false := intIsZero_false_of_ne_zero _ hnz
  rw [hsol, hz]
  cases (intLeZero ctx.infoRoutePoolSize || intIsNeg ctx.localClusterPoolOpt) with
  | true => cases ctx.hasAccountName <;> rfl
  | false => rfl

end NatsCodeCert.Proofs.RoutePoolProofs
