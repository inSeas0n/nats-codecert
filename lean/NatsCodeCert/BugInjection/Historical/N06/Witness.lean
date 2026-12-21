import NatsCodeCert.Spec.AuthCallout

namespace NatsCodeCert.BugInjection.Historical.N06

open NatsCodeCert.Spec.AuthCallout

/-- Concrete witnesses for N06 (`GHSA-2wxw-wgx7-4ffx`, commit `32765d2b74d5`):
    Scoped signing key template introduces `ProxyRequired = true` on both direct JWT and callout paths
    while the client is not on a trusted proxy (`trustedProxy = false`). -/
def ctxN06Jwt : ScopedProxyCtx :=
  { baseProxyRequired := false
    templateProxyRequired := true
    trustedProxy := false
    isCalloutPath := false }

def ctxN06Callout : ScopedProxyCtx :=
  { baseProxyRequired := false
    templateProxyRequired := true
    trustedProxy := false
    isCalloutPath := true }

end NatsCodeCert.BugInjection.Historical.N06
