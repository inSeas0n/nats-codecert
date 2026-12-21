import NatsCodeCert.BugInjection.Historical.N11.Witness

namespace NatsCodeCert.BugInjection.Historical.N11

open NatsCodeCert.Spec.LeafnodeIsolation

theorem n11_buggy_exempts_js_ack :
    leafMsgAllowed_buggy_N11 ctxN11 = true := rfl

theorem n11_disproof_buggy_violates_spec :
    ¬ (∀ ctx : LeafMsgCtx, ctx.subjectClass = .jsAck → ctx.isSpoke = false →
      ctx.sendAllowed = false → ctx.responseTracked = false →
      leafMsgAllowed_buggy_N11 ctx = false) := by
  intro hall
  have h := hall ctxN11 rfl rfl rfl rfl
  rw [n11_buggy_exempts_js_ack] at h
  contradiction

end NatsCodeCert.BugInjection.Historical.N11
