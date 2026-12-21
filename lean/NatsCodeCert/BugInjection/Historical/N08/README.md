# N08 — `GHSA-p29q-ccgc-hcg7` (HIGH, CVSS 8.1, CWE-284)

- **Upstream Fix Commit:** `086353029126a97e48ca600cc3c5d2690624ad29` (first fixed in `v2.15.3`, ancestor of `v2.15.4`)
- **Target Go File(s):** `server/auth_callout.go`
- **Reverse Patch:** `patches/N08_callout_src_cidr.diff` (`sha256:34b22705c809174807a423fdbe55275aa28072c807d212fafa84cfd6092303c0`)
- **Go Witness Test:** `TestCodeCert_N08` (`WITNESS_N08_CALLOUT_SRC_CIDR`)
- **Lean Disproof:** `NatsCodeCert.BugInjection.Historical.N08.n08_disproof_buggy_violates_spec` (`0 sorry`, `<= {propext}`)

Auth callout omitted validateSrc(arc, c.host) check for user JWT Src CIDR network allowlists.
