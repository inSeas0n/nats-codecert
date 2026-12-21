import NatsCodeCert.Spec.AuthCallout

namespace NatsCodeCert.BugInjection.Historical.N04

open NatsCodeCert.Spec.AuthCallout

/-- Concrete witness for N04 (`GHSA-g9p6-654w-mr9v`, commit `544a1ec0d7d5`):
    `no_auth_user` exists, auth callout is active and rejects client, client sends `PING` before `CONNECT`. -/
def ctxN04 : PingFirstCtx :=
  { noAuthUserExists := true
    proxyRequired := false
    connTypeAllowed := true
    hasAuthCallout := true
    calloutAuthorized := false }

end NatsCodeCert.BugInjection.Historical.N04
