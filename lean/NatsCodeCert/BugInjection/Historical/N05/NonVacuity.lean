import NatsCodeCert.BugInjection.Historical.N05.Witness

namespace NatsCodeCert.BugInjection.Historical.N05

open NatsCodeCert.Spec.AuthCallout

theorem n05_non_vacuity :
    authenticatedUserId ctxN05.cred ctxN05.hasToken = some 500 ∧
    listContainsNat ctxN05.authUsers 500 = false ∧
    shouldSkipAuthCallout ctxN05 = false :=
  ⟨rfl, rfl, rfl⟩

end NatsCodeCert.BugInjection.Historical.N05
