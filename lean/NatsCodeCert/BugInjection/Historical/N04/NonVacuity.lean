import NatsCodeCert.BugInjection.Historical.N04.Witness

namespace NatsCodeCert.BugInjection.Historical.N04

open NatsCodeCert.Spec.AuthCallout

theorem n04_non_vacuity :
    ctxN04.hasAuthCallout = true ∧
    ctxN04.calloutAuthorized = false ∧
    (handlePingFirstNoAuth ctxN04).authorized = false ∧
    (handlePingFirstNoAuth ctxN04).ranAuthPipeline = true :=
  ⟨rfl, rfl, rfl, rfl⟩

end NatsCodeCert.BugInjection.Historical.N04
