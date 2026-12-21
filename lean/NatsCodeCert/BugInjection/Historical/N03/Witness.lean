import NatsCodeCert.Spec.OcspListener

namespace NatsCodeCert.BugInjection.Historical.N03

open NatsCodeCert.Spec.OcspListener

/-- Concrete witness for N03 (`GHSA-65q4-982r-rm5c`, commit `a9ea2481f5be`):
    Revoked leaf certificate (serial 1001, issuer 77) paired with a replayed Good OCSP response
    for sibling certificate serial 2002 signed by the same CA issuer 77. -/
def leafN03 : CertInfo :=
  { serial := 1001, issuerId := 77, subjectId := 10 }

def respN03 : OcspResp :=
  { respSerial := 2002
    issuerId := 77
    sigValid := true
    delegationValid := true
    current := true
    status := .good }

end NatsCodeCert.BugInjection.Historical.N03
