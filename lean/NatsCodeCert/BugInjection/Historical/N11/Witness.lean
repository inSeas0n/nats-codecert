import NatsCodeCert.Spec.LeafnodeIsolation

namespace NatsCodeCert.BugInjection.Historical.N11

open NatsCodeCert.Spec.LeafnodeIsolation

/-- Concrete witness for N11 (`GHSA-fwrx-9r9q-h7p4`, commit `6c270ba0b987`):
    Inbound hub leafnode publishes `$JS.ACK.*` without explicit publish permission or tracked reply. -/
def ctxN11 : LeafMsgCtx :=
  { subjectClass := .jsAck
    isSpoke := false
    isGatewayRouted := false
    receiveAllowed := false
    sendAllowed := false
    responseTracked := false }

end NatsCodeCert.BugInjection.Historical.N11
