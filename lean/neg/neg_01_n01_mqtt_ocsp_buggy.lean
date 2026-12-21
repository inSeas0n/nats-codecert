import NatsCodeCert.BugInjection.Historical.N01.Witness

open NatsCodeCert.Spec.OcspListener NatsCodeCert.BugInjection.Historical.N01

theorem neg_01_must_fail : findMqttBinding (configureOCSP_buggy_N01 witnessN01) = some witnessN01.mqttOpts := by decide
