import NatsCodeCert.BugInjection.Historical.N09.Witness

open NatsCodeCert.Spec.AuthCallout NatsCodeCert.BugInjection.Historical.N09

theorem neg_09_must_fail : (applyDenyAuthCalloutSubjects_buggy_N09a stN09a).subDeniedReqAuth = true := by decide
