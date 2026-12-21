# N04 — `GHSA-g9p6-654w-mr9v` (CRITICAL, CVSS 9.1, CWE-288)

- **Upstream Fix Commit:** `544a1ec0d7d5421fec2ddc3194a382e08e3f5628` (first fixed in `v2.15.0`, ancestor of `v2.15.4`)
- **Target Go File(s):** `server/parser.go`
- **Reverse Patch:** `patches/N04_ping_first_callout_bypass.diff` (`sha256:bf1111f582f832b85cdec49c5b95576dede00aa0557bb3cd3664910c91d85819`)
- **Go Witness Test:** `TestCodeCert_N04` (`WITNESS_N04_PING_FIRST_CALLOUT_BYPASS`)
- **Lean Disproof:** `NatsCodeCert.BugInjection.Historical.N04.n04_disproof_buggy_violates_spec` (`0 sorry`, `<= {propext}`)

Pre-CONNECT PING-first no_auth_user path directly registered user bypassing auth callout pipeline.
