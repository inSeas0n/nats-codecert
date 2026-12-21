import NatsCodeCert.BugInjection.Historical.N11.Witness

open NatsCodeCert.Spec.LeafnodeIsolation NatsCodeCert.BugInjection.Historical.N11

theorem neg_12_must_fail : leafMsgAllowed_buggy_N11 ctxN11 = false := by decide
