# N06 — `GHSA-2wxw-wgx7-4ffx` (HIGH, CVSS 8.1, CWE-284)

- **Upstream Fix Commit:** `32765d2b74d53482cc1ce45be4ce6b7d8d074aec` (first fixed in `v2.15.1`, ancestor of `v2.15.4`)
- **Target Go File(s):** `server/auth.go`, `server/auth_callout.go`
- **Reverse Patch:** `patches/N06_scoped_proxy_required.diff` (`sha256:c3ff0d1b29a30dda58ec17d59a7f974fc40a7b8adc19e61f3b73de31867b29fb`)
- **Go Witness Test:** `TestCodeCert_N06` (`WITNESS_N06_SCOPED_PROXY_REQUIRED`)
- **Lean Disproof:** `NatsCodeCert.BugInjection.Historical.N06.n06_disproof_buggy_violates_spec` (`0 sorry`, `<= {propext}`)

Scoped signing key template ProxyRequired=true was not enforced post-merge in JWT and callout paths.
