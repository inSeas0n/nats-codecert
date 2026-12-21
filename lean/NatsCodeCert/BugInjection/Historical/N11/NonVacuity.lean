import NatsCodeCert.BugInjection.Historical.N11.Witness

namespace NatsCodeCert.BugInjection.Historical.N11

open NatsCodeCert.Spec.LeafnodeIsolation

theorem n11_non_vacuity :
    ctxN11.subjectClass = .jsAck ∧
    ctxN11.isSpoke = false ∧
    ctxN11.sendAllowed = false ∧
    leafMsgAllowed ctxN11 = false :=
  ⟨rfl, rfl, rfl, rfl⟩

end NatsCodeCert.BugInjection.Historical.N11
