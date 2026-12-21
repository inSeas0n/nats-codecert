# NatsCodeCert

<!-- fleet:constellation:start -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg" />
  <img alt="NatsCodeCert: Pure-Init Lean 4.37.0 Formal Verification of nats-io/nats-server v2.15.4" src="assets/hero-light.svg" width="900" />
</picture>

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25470167.svg)](https://doi.org/10.5281/zenodo.25470167)
[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0%20Pure--Init-7627BB.svg)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5%20Kernels-137333.svg)](formalization.yaml)
[![Go Parity](https://img.shields.io/badge/Go%20Parity-144%2F144%20(r%3D1.0)-1A56DB.svg)](artifacts/go_parity_reintro_receipt.json)
[![CVE Reintro](https://img.shields.io/badge/CVE--Reintro-12%2F12%20Caught-C5221F.svg)](artifacts/rc_cve_reintro_receipt.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-475467.svg)](LICENSE)
<!-- fleet:constellation:end -->

`NatsCodeCert` is a Pure-`Init` Lean `4.37.0` real-code formal verification campaign targeting **`nats-io/nats-server` tag `v2.15.4`** (`0045630c9d65e23d6173642b071d4c5d78d0de87`, Apache-2.0). It certifies **12 verified 2026 security advisories (`N01–N12`: all `3/3` CVSS `9.1` CRITICAL + `9` HIGH)** across OCSP/TLS listener isolation, multi-tenant authorization callout, JetStream/Leafnode isolation, and non-pooled cluster routing.

Every machine-checked theorem depends strictly on `<= {propext}` (`64` zero-axiom `[]`, `23` `[propext]`-only, `0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`, `0` `native_decide`), replays across **5/5 independent Palomar kernels**, and binds directly to live `nats-server v2.15.4` Go execution (`CGO_ENABLED=0`) over **144 Lean-emitted golden vectors** (`72` accept + `72` reject, `0` mismatches, Pearson `r = 1.0`) and **12/12 isolated `TemporaryDirectory()` CVE-reintroduction diffs**.

## Verified 12-Advisory Four-Pillar Registry (`v2.15.4`)

| ID | Pillar | Advisory | Severity | Ancestor Commit | Target (`package server`) | Witness Token |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `N01` | OCSP/TLS | `GHSA-8xmc-886f-g496` | CRITICAL 9.1 | `74a69e666fca` | `ocsp.go` (`configureOCSP`) | `WITNESS_N01_MQTT_OCSP_SCOPE` |
| `N02` | OCSP/TLS | `GHSA-q57r-qh7g-9wgm` | CRITICAL 9.1 | `ccd898ea86ac` | `auth.go` (`canTLSMap`) | `WITNESS_N02_CERT_MAPPED_EMPTY_PWD` |
| `N03` | OCSP/TLS | `GHSA-65q4-982r-rm5c` | HIGH 7.4 | `a9ea2481f5be` | `ocsp.go`, `ocsp_peer.go` | `WITNESS_N03_OCSP_SERIAL_REPLAY` |
| `N04` | Auth Callout | `GHSA-g9p6-654w-mr9v` | CRITICAL 9.1 | `544a1ec0d7d5` | `parser.go` (`client.parse`) | `WITNESS_N04_PING_FIRST_CALLOUT_BYPASS` |
| `N05` | Auth Callout | `GHSA-vqv6-8g5v-c9c4` | HIGH 8.1 | `cdc14e2f6f3f` | `accounts.go`, `auth.go` | `WITNESS_N05_AUTH_USERS_RAW_SPOOF` |
| `N06` | Auth Callout | `GHSA-2wxw-wgx7-4ffx` | HIGH 8.1 | `32765d2b74d5` | `auth.go`, `auth_callout.go` | `WITNESS_N06_SCOPED_PROXY_REQUIRED` |
| `N07` | Auth Callout | `GHSA-724w-jvcm-4c58` | HIGH 8.1 | `32f1ab3de11a` | `auth_callout.go`, `client.go` | `WITNESS_N07_CALLOUT_CONN_TYPE` |
| `N08` | Auth Callout | `GHSA-p29q-ccgc-hcg7` | HIGH 8.1 | `086353029126` | `auth_callout.go`, `jwt.go` | `WITNESS_N08_CALLOUT_SRC_CIDR` |
| `N09` | Auth Callout | `GHSA-7mrx-vpq7-fhmp` | HIGH 8.1 | `e1b5b7e92b74` | `auth.go`, `auth_callout.go`, `opts.go`, `client.go` | `WITNESS_N09_CALLOUT_SUBJECT_DENY` |
| `N10` | Leafnode | `GHSA-p849-62j6-rhc5` | HIGH 8.1 | `e9f28a518e25` | `client.go` (`setPermissions`) | `WITNESS_N10_LEAF_PERMS_ALIASING` |
| `N11` | Leafnode | `GHSA-fwrx-9r9q-h7p4` | HIGH 8.1 | `6c270ba0b987` | `leafnode.go` (`leafMsgAllowed`) | `WITNESS_N11_LEAF_JS_ACK_EXEMPT` |
| `N12` | Route Pool | `GHSA-4fpp-8grw-j976` | HIGH 7.5 | `58d39a548c6e` | `route.go` (`addRoute`) | `WITNESS_N12_ROUTE_NONPOOLED_IDX` |

## Anti-Goodhart Dual TCB & Proof Receipts

The Tier-1 human-audited security specification ([SecuritySpec.lean](lean/NatsCodeCert/Spec/SecuritySpec.lean)) is evaluated strictly against the **4-strata project-owned denominator**, excluding the verbatim vendored proof canon ([ConstellationCoreSingle.lean](lean/Vendor/ConstellationCoreSingle.lean), `1,638` code LOC, `0` edits, SHA-256 `b17074225f7f1801c95fa673a6e5383490ef1e4df7ee68d5443efc2cff6737d0`):

| Stratum | Scope | Code LOC | 4-Strata % | 5-Strata % |
| :--- | :--- | :---: | :---: | :---: |
| 1. Tier-1 Security Spec | `lean/NatsCodeCert/Spec/SecuritySpec.lean` | `54` | **`0.9411%`** | `0.7321%` |
| 2. Tier-2 Executable Models | `OcspListener`, `AuthCallout`, `LeafnodeIsolation`, `RoutePool` | `510` | `8.8881%` | `6.9143%` |
| 3. Disjoint Lean Proofs | `Proofs/*`, `BugInjection/*`, `Challenge`, `VerifyAxioms`, `EmitGoldenVectors` | `1,793` | `31.2478%` | `24.3086%` |
| 4. Safe Host (`0` Go `unsafe`) | `harness/*.go`, `patches/*_test.go`, `scripts/*.py`, `tests/*.py` | `3,381` | `58.9230%` | `45.8379%` |
| **Project-Owned Total (4-Strata)** | **59 files (`<= 5.0%` Tier-1 gate PASS)** | **`5,738`** | **`100.00%`** | `77.7928%` |
| 5. Vendored Shared Canon | `lean/Vendor/ConstellationCoreSingle.lean` (`08a1612`) | `1,638` | *(excluded)* | `22.2072%` |
| **Full-Repo Total (5-Strata)** | **60 files (`0` Lean holes, `0` Go `unsafe`)** | **`7,376`** | — | **`100.00%`** |

- **Palomar 5/5 Kernels:** `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, and `con-ron` verified `25` headline theorems in `3.7 s` (`KERNEL_PARANOID`, `palomar_ready: true`).
- **Offline Defensive Audit:** `CLEAR_PUBLIC_PATCHED_UPSTREAM` (`0` unpatched defects across `12` audited surfaces, `auto_embargo_latched: false`). See [TRUSTED_BASE.md](docs/TRUSTED_BASE.md), [REPORT.md](docs/REPORT.md), and [SECURITY.md](SECURITY.md).

## Reproducing From Source

```bash
# Run from the repository root (nats-codecert/)
git clone --depth 1 --branch v2.15.4 https://github.com/nats-io/nats-server.git third_party/nats-server
(cd third_party/nats-server && CGO_ENABLED=0 go mod download)

# 1. Pure-Init Lean 4.37.0 build, 87-theorem axiom lock, 144 golden vectors, and 12/12 neg controls
(cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean)
(cd lean && lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean)

# 2. Dual-Layer Pure-Go parity (Layer 1A + Layer 1B 144/144) & 12/12 isolated TempDir CVE-reintro
CGO_ENABLED=0 GOTOOLCHAIN=local go test -C harness -v ./...
python -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty

# 3. Anti-Goodhart Dual-TCB self-test, offline audit, and Python suite
python -m scripts.trust_audit self-test --pretty
python -m scripts.trust_audit boundary . --pretty
python -m scripts.audit_live_nats . --pretty
python -m pytest tests/ -v
```

## Attribution, AI Disclosure & Affiliation Disclaimer

- **Author:** Jordan D. Endres, Independent Researcher, Madison, WI (`jdendres93@gmail.com`, `@inSeas0n`, ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X), [jordanendres.com](https://jordanendres.com)).
- **License & AI Disclosure:** Released under the [MIT License](LICENSE). Formalization, harness engineering, and verification workflows were authored with assistance from **Gemini 4 Neon (XHigh)**; every proof is independently checked by the Lean 4.37.0 kernel and four external Palomar verifiers, and every runtime claim is executed against live `nats-server v2.15.4` Go code.
- **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio. Preprints are self-published independent technical reports; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.
