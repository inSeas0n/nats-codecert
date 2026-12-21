# N02 — `GHSA-q57r-qh7g-9wgm` (CRITICAL, CVSS 9.1, CWE-287)

- **Upstream Fix Commit:** `ccd898ea86accf40861f1dd651df8e7fb9c0e5f3` (first fixed in `v2.15.0`, ancestor of `v2.15.4`)
- **Target Go File(s):** `server/auth.go`
- **Reverse Patch:** `patches/N02_cert_mapped_empty_pwd.diff` (`sha256:7ffabb027cd64782003d285825bc9d52c739c85856eb1367b038da9d42758506`)
- **Go Witness Test:** `TestCodeCert_N02` (`WITNESS_N02_CERT_MAPPED_EMPTY_PWD`)
- **Lean Disproof:** `NatsCodeCert.BugInjection.Historical.N02.n02_disproof_buggy_violates_spec` (`0 sorry`, `<= {propext}`)

Empty-password TLS-certificate-mapped user authenticated on non-mapping listeners via empty password.
