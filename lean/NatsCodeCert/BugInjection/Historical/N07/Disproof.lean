import NatsCodeCert.BugInjection.Historical.N07.Witness

namespace NatsCodeCert.BugInjection.Historical.N07

open NatsCodeCert.Spec.OcspListener
open NatsCodeCert.Spec.AuthCallout

theorem n07_buggy_ignores_allowed_conn_types :
    calloutConnTypeAdmitted_buggy_N07 ctxN07 = true := rfl

theorem n07_disproof_buggy_violates_spec :
    ¬ (∀ ctx : CalloutConnTypeCtx, calloutConnTypeAdmitted_buggy_N07 ctx = true →
      connTypePermitted (effectiveAllowedConnTypes ctx.baseAllowed ctx.templateAllowed) ctx.clientConnType = true) := by
  intro hall
  have h := hall ctxN07 n07_buggy_ignores_allowed_conn_types
  contradiction

end NatsCodeCert.BugInjection.Historical.N07
