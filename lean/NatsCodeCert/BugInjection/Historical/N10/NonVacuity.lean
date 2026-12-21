import NatsCodeCert.BugInjection.Historical.N10.Witness

namespace NatsCodeCert.BugInjection.Historical.N10

open NatsCodeCert.Spec.LeafnodeIsolation

theorem n10_non_vacuity :
    (appendHubDeny (initHubLeafPerms subCellN10 pubCellN10) 99 88).userSubCell = subCellN10 ∧
    (appendHubDeny (initHubLeafPerms subCellN10 pubCellN10) 99 88).userPubCell = pubCellN10 :=
  ⟨rfl, rfl⟩

end NatsCodeCert.BugInjection.Historical.N10
