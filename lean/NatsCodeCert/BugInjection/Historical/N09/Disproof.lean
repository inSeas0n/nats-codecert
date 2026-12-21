import NatsCodeCert.BugInjection.Historical.N09.Witness

namespace NatsCodeCert.BugInjection.Historical.N09

open NatsCodeCert.Spec.AuthCallout

theorem n09a_buggy_leaves_sub_and_reply_open :
    (applyDenyAuthCalloutSubjects_buggy_N09a stN09a).subDeniedReqAuth = false ∧
    (applyDenyAuthCalloutSubjects_buggy_N09a stN09a).pubDeniedReplyInbox = false ∧
    (applyDenyAuthCalloutSubjects_buggy_N09a stN09a).subDeniedReplyInbox = false :=
  ⟨rfl, rfl, rfl⟩

theorem n09b_buggy_misses_programmatic_global_account :
    inAuthCalloutAccount_buggy_N09b stN09b = false := rfl

theorem n09c_buggy_refresh_drops_denies :
    (updateDefaultPermsStep_buggy_N09c stN09c true).pubDeniedReqAuth = false ∧
    (updateDefaultPermsStep_buggy_N09c stN09c true).subDeniedReqAuth = false :=
  ⟨rfl, rfl⟩

theorem n09_disproof_buggy_violates_spec :
    ¬ (∀ s : AuthClientState, inAuthCalloutAccount s = true → s.isAuthServiceUser = false →
      (applyDenyAuthCalloutSubjects_buggy_N09a s).subDeniedReqAuth = true ∧
      (updateDefaultPermsStep_buggy_N09c (applyDenyAuthCalloutSubjects s) true).pubDeniedReqAuth = true) := by
  intro hall
  have h := hall stN09a rfl rfl
  have hsub := h.1
  rw [n09a_buggy_leaves_sub_and_reply_open.1] at hsub
  contradiction

end NatsCodeCert.BugInjection.Historical.N09
