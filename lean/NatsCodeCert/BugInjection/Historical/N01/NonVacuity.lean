import NatsCodeCert.Spec.SecuritySpec
import NatsCodeCert.BugInjection.Historical.N01.Witness

namespace NatsCodeCert.BugInjection.Historical.N01

open NatsCodeCert.Spec.OcspListener
open NatsCodeCert.Spec.SecuritySpec

theorem n01_non_vacuity :
    witnessN01.mqttTlsConfig = true ∧
    witnessN01.topLevelOpts ≠ witnessN01.mqttOpts ∧
    findMqttBinding (configureOCSP witnessN01) = some witnessN01.mqttOpts :=
  ⟨rfl, by decide, rfl⟩

end NatsCodeCert.BugInjection.Historical.N01
