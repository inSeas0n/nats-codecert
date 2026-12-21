import NatsCodeCert.BugInjection.Historical.N04.Witness

open NatsCodeCert.Spec.AuthCallout NatsCodeCert.BugInjection.Historical.N04

theorem neg_04_must_fail : (handlePingFirstNoAuth_buggy_N04 ctxN04).authorized = false := by decide
