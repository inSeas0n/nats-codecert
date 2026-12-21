import NatsCodeCert.BugInjection.Historical.N10.Witness

open NatsCodeCert.Spec.LeafnodeIsolation NatsCodeCert.BugInjection.Historical.N10

theorem neg_11_must_fail : (appendHubDeny (initHubLeafPerms_buggy_N10 subCellN10 pubCellN10) 99 88).userSubCell = subCellN10 := by decide
