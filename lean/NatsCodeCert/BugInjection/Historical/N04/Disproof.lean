import NatsCodeCert.BugInjection.Historical.N04.Witness

namespace NatsCodeCert.BugInjection.Historical.N04

open NatsCodeCert.Spec.AuthCallout

theorem n04_buggy_bypasses_callout :
    (handlePingFirstNoAuth_buggy_N04 ctxN04).authorized = true := rfl

theorem n04_disproof_buggy_violates_spec :
    ¬ (∀ ctx : PingFirstCtx, ctx.hasAuthCallout = true → ctx.calloutAuthorized = false →
      (handlePingFirstNoAuth_buggy_N04 ctx).authorized = false) := by
  intro hall
  have h := hall ctxN04 rfl rfl
  rw [n04_buggy_bypasses_callout] at h
  contradiction

end NatsCodeCert.BugInjection.Historical.N04
