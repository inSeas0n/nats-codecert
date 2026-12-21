import NatsCodeCert.BugInjection.Historical.N03.Witness

open NatsCodeCert.Spec.OcspListener NatsCodeCert.BugInjection.Historical.N03

theorem neg_03_must_fail : evalOcspGood_buggy_N03 respN03 leafN03 = false := by decide
