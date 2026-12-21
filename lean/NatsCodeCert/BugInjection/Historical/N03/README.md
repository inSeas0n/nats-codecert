# N03 — `GHSA-65q4-982r-rm5c` (HIGH, CVSS 7.4, CWE-295)

- **Upstream Fix Commit:** `a9ea2481f5be8fef6de8dfc8f3165f99912b45d3` (first fixed in `v2.15.2`, ancestor of `v2.15.4`)
- **Target Go File(s):** `server/ocsp.go`, `server/ocsp_peer.go`
- **Reverse Patch:** `patches/N03_ocsp_serial_binding.diff` (`sha256:b0f0187d2a4d6d3949568b056560578e2d9bc21fa87d07eafe3578aaa80bc7ad`)
- **Go Witness Test:** `TestCodeCert_N03` (`WITNESS_N03_OCSP_SERIAL_REPLAY`)
- **Lean Disproof:** `NatsCodeCert.BugInjection.Historical.N03.n03_disproof_buggy_violates_spec` (`0 sorry`, `<= {propext}`)

ocsp.ParseResponse accepted a valid CA OCSP Good response for a different certificate serial number.
