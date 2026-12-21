import NatsCodeCert.BugInjection.Historical.N06.Witness

open NatsCodeCert.Spec.AuthCallout NatsCodeCert.BugInjection.Historical.N06

theorem neg_06_must_fail : checkScopedProxy_buggy_N06 ctxN06Callout = false := by decide
