import NatsCodeCert.Spec.LeafnodeIsolation

namespace NatsCodeCert.BugInjection.Historical.N10

open NatsCodeCert.Spec.LeafnodeIsolation

/-- Concrete witness for N10 (`GHSA-p849-62j6-rhc5`, commit `e9f28a518e25`):
    Shared user permission cells aliased by hub leafnode `setPermissions`, then mutated via hub deny rule. -/
def subCellN10 : SubjectPermCell := { cellId := 1, allow := [10], deny := [] }
def pubCellN10 : SubjectPermCell := { cellId := 2, allow := [20], deny := [] }

end NatsCodeCert.BugInjection.Historical.N10
