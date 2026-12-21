import NatsCodeCert.Spec.AuthCallout

namespace NatsCodeCert.BugInjection.Historical.N05

open NatsCodeCert.Spec.AuthCallout

/-- Concrete witness for N05 (`GHSA-vqv6-8g5v-c9c4`, commit `cdc14e2f6f3f`):
    Client authenticates as JWT subject `500` (not in `auth_users = [99]`),
    but supplies raw CONNECT username `99` attempting to skip auth callout. -/
def ctxN05 : CalloutBypassCtx :=
  { rawClientSuppliedUser := some 99
    cred := .jwtSub 500
    hasToken := false
    authUsers := [99] }

end NatsCodeCert.BugInjection.Historical.N05
