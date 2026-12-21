import NatsCodeCert.BugInjection.Historical.N01.Witness

namespace NatsCodeCert.BugInjection.Historical.N01

open NatsCodeCert.Spec.OcspListener

theorem n01_buggy_drops_mqtt_ocsp_opts :
    findMqttBinding (configureOCSP_buggy_N01 witnessN01) ≠ some witnessN01.mqttOpts := by
  decide

theorem n01_disproof_buggy_violates_spec :
    ¬ (∀ sopts : ServerTlsOpts, sopts.mqttTlsConfig = true →
      findMqttBinding (configureOCSP_buggy_N01 sopts) = some sopts.mqttOpts) := by
  intro hall
  exact n01_buggy_drops_mqtt_ocsp_opts (hall witnessN01 rfl)

end NatsCodeCert.BugInjection.Historical.N01
