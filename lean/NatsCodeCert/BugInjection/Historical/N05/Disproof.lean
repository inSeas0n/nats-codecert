import NatsCodeCert.BugInjection.Historical.N05.Witness

namespace NatsCodeCert.BugInjection.Historical.N05

open NatsCodeCert.Spec.AuthCallout

theorem n05_buggy_skips_on_spoofed_raw_user :
    shouldSkipAuthCallout_buggy_N05 ctxN05 = true := rfl

theorem n05_disproof_buggy_violates_spec :
    ¬ (∀ ctx : CalloutBypassCtx, shouldSkipAuthCallout_buggy_N05 ctx = true →
      ∃ uid, authenticatedUserId ctx.cred ctx.hasToken = some uid ∧
        listContainsNat ctx.authUsers uid = true) := by
  intro hall
  rcases hall ctxN05 n05_buggy_skips_on_spoofed_raw_user with ⟨uid, hauth, hmem⟩
  injection hauth with h500
  rw [← h500] at hmem
  contradiction

end NatsCodeCert.BugInjection.Historical.N05
