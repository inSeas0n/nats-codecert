import NatsCodeCert.BugInjection.Historical.N03.Witness

namespace NatsCodeCert.BugInjection.Historical.N03

open NatsCodeCert.Spec.OcspListener

theorem n03_non_vacuity :
    respN03.respSerial ≠ leafN03.serial ∧
    respN03.issuerId = leafN03.issuerId ∧
    evalOcspGood respN03 leafN03 = false :=
  ⟨by decide, rfl, rfl⟩

end NatsCodeCert.BugInjection.Historical.N03
