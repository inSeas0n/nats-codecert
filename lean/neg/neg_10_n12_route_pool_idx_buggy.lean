import NatsCodeCert.BugInjection.Historical.N12.Witness

open NatsCodeCert.Spec.RoutePool NatsCodeCert.BugInjection.Historical.N12

theorem neg_10_must_fail : addRouteValidate_buggy_N12 ctxN12 = .rejectProtoViolation := by decide
