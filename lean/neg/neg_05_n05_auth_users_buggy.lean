import NatsCodeCert.BugInjection.Historical.N05.Witness

open NatsCodeCert.Spec.AuthCallout NatsCodeCert.BugInjection.Historical.N05

theorem neg_05_must_fail : shouldSkipAuthCallout_buggy_N05 ctxN05 = false := by decide
