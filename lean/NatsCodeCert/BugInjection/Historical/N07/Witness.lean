import NatsCodeCert.Spec.AuthCallout

namespace NatsCodeCert.BugInjection.Historical.N07

open NatsCodeCert.Spec.OcspListener
open NatsCodeCert.Spec.AuthCallout

/-- Concrete witness for N07 (`GHSA-724w-jvcm-4c58`, commit `32f1ab3de11a`):
    Standard TCP client connects while callout scoped template restricts `AllowedConnectionTypes` to WebSocket only. -/
def ctxN07 : CalloutConnTypeCtx :=
  { clientConnType := .standard
    baseAllowed := []
    templateAllowed := [.websocket] }

end NatsCodeCert.BugInjection.Historical.N07
