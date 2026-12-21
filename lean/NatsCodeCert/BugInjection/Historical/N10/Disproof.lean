import NatsCodeCert.BugInjection.Historical.N10.Witness

namespace NatsCodeCert.BugInjection.Historical.N10

open NatsCodeCert.Spec.LeafnodeIsolation

theorem n10_buggy_corrupts_shared_user_perms :
    (appendHubDeny (initHubLeafPerms_buggy_N10 subCellN10 pubCellN10) 99 88).userSubCell ≠ subCellN10 := by
  decide

theorem n10_disproof_buggy_violates_spec :
    ¬ (∀ (sub pub : SubjectPermCell) (di de : Nat),
      (appendHubDeny (initHubLeafPerms_buggy_N10 sub pub) di de).userSubCell = sub) := by
  intro hall
  exact n10_buggy_corrupts_shared_user_perms (hall subCellN10 pubCellN10 99 88)

end NatsCodeCert.BugInjection.Historical.N10
