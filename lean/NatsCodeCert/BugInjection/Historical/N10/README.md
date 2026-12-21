# N10 — `GHSA-p849-62j6-rhc5` (HIGH, CVSS 8.1, CWE-863)

- **Upstream Fix Commit:** `e9f28a518e25324706ec6fdc5fddce16ce3f2dd0` (first fixed in `v2.15.3`, ancestor of `v2.15.4`)
- **Target Go File(s):** `server/client.go`
- **Reverse Patch:** `patches/N10_leaf_perms_aliasing.diff` (`sha256:a59a7f742abede4e205901f77a2d66089acc256ed814597d26b16fbf30e91d45`)
- **Go Witness Test:** `TestCodeCert_N10` (`WITNESS_N10_LEAF_PERMS_ALIASING`)
- **Lean Disproof:** `NatsCodeCert.BugInjection.Historical.N10.n10_disproof_buggy_violates_spec` (`0 sorry`, `<= {propext}`)

Hub leafnode setPermissions aliased shared perms.Subscribe/Publish pointers without deep cloning.
