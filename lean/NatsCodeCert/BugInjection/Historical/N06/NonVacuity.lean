import NatsCodeCert.BugInjection.Historical.N06.Witness

namespace NatsCodeCert.BugInjection.Historical.N06

open NatsCodeCert.Spec.AuthCallout

theorem n06_non_vacuity :
    checkScopedProxy ctxN06Jwt = false ∧
    checkScopedProxy ctxN06Callout = false :=
  ⟨rfl, rfl⟩

end NatsCodeCert.BugInjection.Historical.N06
