# N12 — `GHSA-4fpp-8grw-j976` (HIGH, CVSS 7.5, CWE-129)

- **Upstream Fix Commit:** `58d39a548c6e5156ce5331f65ea54befbdd89abd` (first fixed in `v2.15.3`, ancestor of `v2.15.4`)
- **Target Go File(s):** `server/route.go`
- **Reverse Patch:** `patches/N12_route_nonpooled_idx.diff` (`sha256:3b7771fd02d136664ffc0dc63fc833431292bec9db51273cca21b63004d566f1`)
- **Go Witness Test:** `TestCodeCert_N12` (`WITNESS_N12_ROUTE_NONPOOLED_IDX`)
- **Lean Disproof:** `NatsCodeCert.BugInjection.Historical.N12.n12_disproof_buggy_violates_bounds` (`0 sorry`, `<= {propext}`)

Non-pooled cluster addRoute omitted info.RoutePoolIdx != 0 validation causing out-of-range slice index panic.
