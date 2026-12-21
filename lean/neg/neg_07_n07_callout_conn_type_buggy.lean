import NatsCodeCert.BugInjection.Historical.N07.Witness

open NatsCodeCert.Spec.AuthCallout NatsCodeCert.BugInjection.Historical.N07

theorem neg_07_must_fail : calloutConnTypeAdmitted_buggy_N07 ctxN07 = false := by decide
