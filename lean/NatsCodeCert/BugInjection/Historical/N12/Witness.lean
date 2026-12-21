import NatsCodeCert.Spec.RoutePool

namespace NatsCodeCert.BugInjection.Historical.N12

open NatsCodeCert.Spec.RoutePool

/-- Concrete witness for N12 (`GHSA-4fpp-8grw-j976`, commit `58d39a548c6e`):
    Non-pooled route (`infoRoutePoolSize = 0`, `localClusterPoolOpt = -1`, `localRoutesPoolSize = 1`)
    receiving `infoRoutePoolIdx = 5` (out of range for `make([]*client, 1)`). -/
def ctxN12 : RouteAddCtx :=
  { localRoutesPoolSize := 1
    localClusterPoolOpt := -1
    infoRoutePoolSize := 0
    infoRoutePoolIdx := 5
    hasAccountName := false
    didSolicit := false }

end NatsCodeCert.BugInjection.Historical.N12
