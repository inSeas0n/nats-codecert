# N09 — `GHSA-7mrx-vpq7-fhmp` (HIGH, CVSS 8.1, CWE-285)

- **Upstream Fix Commit:** `e1b5b7e92b74d5c88e68ef6df8053be5ed7294c8` (first fixed in `v2.15.3`, ancestor of `v2.15.4`)
- **Target Go File(s):** `server/auth.go`, `server/auth_callout.go`, `server/opts.go`, `server/client.go`
- **Reverse Patch:** `patches/N09_callout_subject_deny.diff` (`sha256:e74439fbff3305393247f79d72d93cdc70364c4aaecea88c7a631597b2668f2c`)
- **Go Witness Test:** `TestCodeCert_N09` (`WITNESS_N09_CALLOUT_SUBJECT_DENY`)
- **Lean Disproof:** `NatsCodeCert.BugInjection.Historical.N09.n09_disproof_buggy_violates_spec` (`0 sorry`, `<= {propext}`)

Callout users lacked $SYS.REQ.USER.AUTH sub / $SYS._INBOX.> denies, programmatic $G default, and refresh persistence.
