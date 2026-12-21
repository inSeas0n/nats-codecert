import NatsCodeCert.BugInjection.Historical.N07.Witness

namespace NatsCodeCert.BugInjection.Historical.N07

open NatsCodeCert.Spec.OcspListener
open NatsCodeCert.Spec.AuthCallout

theorem n07_non_vacuity :
    connTypePermitted (effectiveAllowedConnTypes ctxN07.baseAllowed ctxN07.templateAllowed) ctxN07.clientConnType = false ∧
    calloutConnTypeAdmitted ctxN07 = false :=
  ⟨rfl, rfl⟩

end NatsCodeCert.BugInjection.Historical.N07
