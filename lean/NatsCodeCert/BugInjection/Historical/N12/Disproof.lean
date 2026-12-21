import NatsCodeCert.BugInjection.Historical.N12.Witness

namespace NatsCodeCert.BugInjection.Historical.N12

open NatsCodeCert.Spec.RoutePool

theorem n12_buggy_accepts_oob_idx :
    addRouteValidate_buggy_N12 ctxN12 = .acceptRaw 5 true := rfl

theorem n12_disproof_buggy_violates_bounds :
    ¬ (∀ (ctx : RouteAddCtx) (idx : Int) (np : Bool),
      0 < ctx.localRoutesPoolSize →
      addRouteValidate_buggy_N12 ctx = .acceptRaw idx np →
      rawIdxInBounds ctx idx) := by
  intro hall
  have h := hall ctxN12 5 true (by decide) n12_buggy_accepts_oob_idx
  unfold rawIdxInBounds effectivePoolSize at h
  have hlt := h.2
  exact (by decide : ¬ ((5 : Int) < (1 : Int))) hlt

end NatsCodeCert.BugInjection.Historical.N12
