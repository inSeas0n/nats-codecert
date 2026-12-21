import NatsCodeCert.BugInjection.Historical.N02.Witness

open NatsCodeCert.Spec.OcspListener NatsCodeCert.BugInjection.Historical.N02

theorem neg_02_must_fail : authUserPasswordPath_buggy_N02 optsN02 userN02 false false false 0 = false := by decide
