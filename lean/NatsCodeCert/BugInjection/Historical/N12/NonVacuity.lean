import NatsCodeCert.BugInjection.Historical.N12.Witness

namespace NatsCodeCert.BugInjection.Historical.N12

open NatsCodeCert.Spec.RoutePool

theorem n12_non_vacuity :
    ctxN12.infoRoutePoolSize ≤ 0 ∧
    ctxN12.infoRoutePoolIdx ≠ 0 ∧
    addRouteValidate ctxN12 = .rejectProtoViolation :=
  ⟨by decide, by decide, rfl⟩

end NatsCodeCert.BugInjection.Historical.N12
