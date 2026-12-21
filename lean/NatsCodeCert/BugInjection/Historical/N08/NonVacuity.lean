import NatsCodeCert.BugInjection.Historical.N08.Witness

namespace NatsCodeCert.BugInjection.Historical.N08

open NatsCodeCert.Spec.AuthCallout

theorem n08_non_vacuity :
    cidrsN08 ≠ [] ∧
    anyCidrContains cidrsN08 2130706433 = false ∧
    calloutValidateSrc cidrsN08 clientIpN08 = false :=
  ⟨by decide, rfl, rfl⟩

end NatsCodeCert.BugInjection.Historical.N08
