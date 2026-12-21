# N07 — `GHSA-724w-jvcm-4c58` (HIGH, CVSS 8.1, CWE-863)

- **Upstream Fix Commit:** `32f1ab3de11a5a868c0d3e62cd9c5cecb66b7d94` (first fixed in `v2.15.2`, ancestor of `v2.15.4`)
- **Target Go File(s):** `server/auth_callout.go`
- **Reverse Patch:** `patches/N07_callout_conn_type.diff` (`sha256:822b0dd69b07de30ced40b7f3b23420f5c5bf77a37354de9b856fcc5399872ea`)
- **Go Witness Test:** `TestCodeCert_N07` (`WITNESS_N07_CALLOUT_CONN_TYPE`)
- **Lean Disproof:** `NatsCodeCert.BugInjection.Historical.N07.n07_disproof_buggy_violates_spec` (`0 sorry`, `<= {propext}`)

Auth callout response ignored AllowedConnectionTypes and ran before scoped template application.
