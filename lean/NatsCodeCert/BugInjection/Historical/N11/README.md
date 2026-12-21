# N11 — `GHSA-fwrx-9r9q-h7p4` (HIGH, CVSS 8.1, CWE-285)

- **Upstream Fix Commit:** `6c270ba0b987d6129e922a5ad2b60deab09ee545` (first fixed in `v2.15.3`, ancestor of `v2.15.4`)
- **Target Go File(s):** `server/leafnode.go`
- **Reverse Patch:** `patches/N11_leaf_js_ack_exempt.diff` (`sha256:9d8f2cdd7cec95ed2732f234e7825bcbf4268b4a233e28b9829ae226527e8692`)
- **Go Witness Test:** `TestCodeCert_N11` (`WITNESS_N11_LEAF_JS_ACK_EXEMPT`)
- **Lean Disproof:** `NatsCodeCert.BugInjection.Historical.N11.n11_disproof_buggy_violates_spec` (`0 sorry`, `<= {propext}`)

Inbound leafnode leafMsgAllowed unconditionally exempted $JS.ACK.* subjects from publish permissions.
