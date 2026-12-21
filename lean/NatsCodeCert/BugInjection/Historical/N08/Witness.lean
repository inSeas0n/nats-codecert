import NatsCodeCert.Spec.AuthCallout

namespace NatsCodeCert.BugInjection.Historical.N08

open NatsCodeCert.Spec.AuthCallout

/-- Concrete witness for N08 (`GHSA-p29q-ccgc-hcg7`, commit `086353029126`):
    Callout user JWT allows `10.0.0.0/8` (`167772160/8`), client connects from `127.0.0.1` (`2130706433`). -/
def cidrsN08 : List Cidr4 :=
  [{ netAddr := 167772160, prefixLen := 8 }]

def clientIpN08 : Option Nat :=
  some 2130706433

end NatsCodeCert.BugInjection.Historical.N08
