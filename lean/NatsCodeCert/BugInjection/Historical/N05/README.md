# N05 — `GHSA-vqv6-8g5v-c9c4` (HIGH, CVSS 8.1, CWE-284)

- **Upstream Fix Commit:** `cdc14e2f6f3f190d7fc2ca354426948d1cdcf413` (first fixed in `v2.15.1`, ancestor of `v2.15.4`)
- **Target Go File(s):** `server/accounts.go`, `server/auth.go`
- **Reverse Patch:** `patches/N05_auth_users_raw_spoof.diff` (`sha256:c15769abd6f75ff9b719702dbe61e1d972f3ec3a115812d1593f436c4efdf491`)
- **Go Witness Test:** `TestCodeCert_N05` (`WITNESS_N05_AUTH_USERS_RAW_SPOOF`)
- **Lean Disproof:** `NatsCodeCert.BugInjection.Historical.N05.n05_disproof_buggy_violates_spec` (`0 sorry`, `<= {propext}`)

Auth-callout auth_users exemption matched untrusted c.getRawAuthUser() instead of authenticated identity.
