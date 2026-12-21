import NatsCodeCert.BugInjection.Historical.N09.Witness

namespace NatsCodeCert.BugInjection.Historical.N09

open NatsCodeCert.Spec.AuthCallout

theorem n09_non_vacuity :
    (applyDenyAuthCalloutSubjects stN09a).subDeniedReqAuth = true ∧
    (applyDenyAuthCalloutSubjects stN09a).subDeniedReplyInbox = true ∧
    inAuthCalloutAccount stN09b = true ∧
    (applyDenyAuthCalloutSubjects stN09b).pubDeniedReqAuth = true ∧
    (updateDefaultPermsStep stN09c true).subDeniedReqAuth = true :=
  ⟨rfl, rfl, rfl, rfl, rfl⟩

end NatsCodeCert.BugInjection.Historical.N09
