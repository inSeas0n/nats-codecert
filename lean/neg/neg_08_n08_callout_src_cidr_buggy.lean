import NatsCodeCert.BugInjection.Historical.N08.Witness

open NatsCodeCert.Spec.AuthCallout NatsCodeCert.BugInjection.Historical.N08

theorem neg_08_must_fail : calloutValidateSrc_buggy_N08 cidrsN08 clientIpN08 = false := by decide
