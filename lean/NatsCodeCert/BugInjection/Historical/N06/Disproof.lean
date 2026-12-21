import NatsCodeCert.BugInjection.Historical.N06.Witness

namespace NatsCodeCert.BugInjection.Historical.N06

open NatsCodeCert.Spec.AuthCallout

theorem n06_buggy_allows_untrusted_jwt_and_callout :
    checkScopedProxy_buggy_N06 ctxN06Jwt = true ∧
    checkScopedProxy_buggy_N06 ctxN06Callout = true :=
  ⟨rfl, rfl⟩

theorem n06_disproof_buggy_violates_spec :
    ¬ (∀ ctx : ScopedProxyCtx, ctx.templateProxyRequired = true → ctx.trustedProxy = false →
      checkScopedProxy_buggy_N06 ctx = false) := by
  intro hall
  have h := hall ctxN06Callout rfl rfl
  rw [n06_buggy_allows_untrusted_jwt_and_callout.2] at h
  contradiction

end NatsCodeCert.BugInjection.Historical.N06
