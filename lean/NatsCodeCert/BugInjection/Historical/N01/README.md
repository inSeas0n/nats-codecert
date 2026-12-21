# N01 — `GHSA-8xmc-886f-g496` (CRITICAL, CVSS 9.1, CWE-295)

- **Upstream Fix Commit:** `74a69e666fca59d97bdeb06d84a61183694458b4` (first fixed in `v2.15.2`, ancestor of `v2.15.4`)
- **Target Go File(s):** `server/ocsp.go`
- **Reverse Patch:** `patches/N01_mqtt_ocsp_scope.diff` (`sha256:6b65c99c692ac75d493f4015c30a0b054122eca411bdf5975d1716e9e6a06374`)
- **Go Witness Test:** `TestCodeCert_N01` (`WITNESS_N01_MQTT_OCSP_SCOPE`)
- **Lean Disproof:** `NatsCodeCert.BugInjection.Historical.N01.n01_disproof_buggy_violates_spec` (`0 sorry`, `<= {propext}`)

MQTT OCSP peer setup projected top-level sopts.tlsConfigOpts instead of sopts.MQTT.tlsConfigOpts.
