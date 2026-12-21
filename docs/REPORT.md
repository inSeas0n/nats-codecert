# NatsCodeCert: Pure-Init Lean 4.37.0 Real-Code Formal Verification of `nats-io/nats-server v2.15.4`

**Author:** Jordan D. Endres (Independent Researcher, Madison, WI; ORCID `0009-0007-1081-324X`)  
**Date:** 2026-12-20 · **License:** MIT · **Upstream Target:** `nats-io/nats-server v2.15.4` (`0045630c9d65e23d6173642b071d4c5d78d0de87`, Apache-2.0)

---

## Abstract

We present `NatsCodeCert`, a real-code formal verification campaign targeting the production Go distributed messaging broker `nats-io/nats-server v2.15.4` [7]. Using Pure-`Init` Lean `4.37.0` [1] with zero Mathlib dependencies, we formalize and prove security invariants covering **12 verified 2026 security advisories (`N01–N12`: all `3/3` CVSS `9.1` CRITICAL and `9` CVSS `7.4–8.1` HIGH)** spanning four security pillars: (I) OCSP revocation and TLS client-certificate listener isolation [2, 3, 5], (II) multi-tenant authorization callout and scoped JWT enforcement [4], (III) JetStream/Leafnode permission isolation, and (IV) non-pooled cluster route pool bounds safety. All `87` project-owned theorems compile under `-DwarningAsError=true -Dwarn.sorry=true` with axiom ceiling strictly `<= {propext}` (`64` zero-axiom `[]`, `23` `[propext]`-only, `0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`), compose `ConstellationCore.Protocol` transition reachability [6], and pass independent multi-kernel replay across `5/5` Palomar verifiers (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`) over `25` headline theorems in `3.7 s`. To eliminate spec-to-code drift, we bind the Lean models to live `nats-server v2.15.4` Go code (`CGO_ENABLED=0`) via a zero-inline Dual-Layer harness achieving **144/144 golden-vector parity** (`72` accept, `72` reject, `0` mismatches, Pearson `r = 1.000000`) and **12/12 isolated `TemporaryDirectory()` CVE-reintroduction catches** (`live_repo_unchanged = true`, `r = 1.000000`), under an Anti-Goodhart Dual-TCB ratio of **`0.9411%`** (`54 / 5,738` project-owned LOC excluding the `1,638`-LOC verbatim vendored proof canon).

---

## 1. Threat Model & Four-Pillar Advisory Scope (`N01–N12`)

Modern cloud messaging brokers multiplex heterogeneous listeners (native TCP, WebSocket, MQTT, Leafnode hubs/spokes, and inter-node Cluster routes) over shared user tables, X.509/OCSP revocation monitors [2, 5], TLS 1.3 peer handshakes [3], and external JWT authorization callout delegates [4]. Each of the `12` verified 2026 advisories pinned in `nats-server v2.15.4` [7] represents a concrete boundary failure where listener scoping, revocation binding, callout ordering, permission cloning, or route-pool indexing broke multi-tenant isolation:

| ID | Pillar | GHSA | Severity / CVSS | Ancestor Fix Commit | Production Go Target (`package server`) | Core Verified Safety Invariant |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `N01` | I: OCSP/TLS | `GHSA-8xmc-886f-g496` | CRITICAL 9.1 | `74a69e666fca` | `ocsp.go` (`configureOCSP`) | MQTT OCSP setup projects `sopts.MQTT.tlsConfigOpts`, never top-level `sopts.tlsConfigOpts`. |
| `N02` | I: OCSP/TLS | `GHSA-q57r-qh7g-9wgm` | CRITICAL 9.1 | `ccd898ea86ac` | `auth.go` (`canTLSMap`, `wsCanMapCerts`) | Empty-password cert-mapped identity is rejected on every listener lacking client-cert mapping. |
| `N03` | I: OCSP/TLS | `GHSA-65q4-982r-rm5c` | HIGH 7.4 | `a9ea2481f5be` | `ocsp.go`, `ocsp_peer.go` | `ocsp.ParseResponseForCert` binds OCSP `Good` status strictly to the leaf certificate serial [2, 5]. |
| `N04` | II: Auth Callout | `GHSA-g9p6-654w-mr9v` | CRITICAL 9.1 | `544a1ec0d7d5` | `parser.go` (`client.parse`) | Pre-CONNECT `PING`-first `no_auth_user` runs `s.checkAuthentication(c)` before registration. |
| `N05` | II: Auth Callout | `GHSA-vqv6-8g5v-c9c4` | HIGH 8.1 | `cdc14e2f6f3f` | `accounts.go`, `auth.go` | Auth-callout `auth_users` exemption matches cryptographically authenticated identity, never `getRawAuthUser()`. |
| `N06` | II: Auth Callout | `GHSA-2wxw-wgx7-4ffx` | HIGH 8.1 | `32765d2b74d5` | `auth.go`, `auth_callout.go` | Scoped signing-key template `ProxyRequired` enforces `trustedProxy` post-merge in JWT & callout paths [4]. |
| `N07` | II: Auth Callout | `GHSA-724w-jvcm-4c58` | HIGH 8.1 | `32f1ab3de11a` | `auth_callout.go`, `client.go` | Callout credential enforces `connectionTypeAllowed` after scoped template evaluation. |
| `N08` | II: Auth Callout | `GHSA-p29q-ccgc-hcg7` | HIGH 8.1 | `086353029126` | `auth_callout.go`, `jwt.go` | Callout user JWT `Src` CIDR allowlist rejects out-of-range client IPs via `validateSrc` [4]. |
| `N09` | II: Auth Callout | `GHSA-7mrx-vpq7-fhmp` | HIGH 8.1 | `e1b5b7e92b74` (+ `48bce1a09d17`, `9e7caa3889fe`) | `auth.go`, `auth_callout.go`, `opts.go`, `client.go` | Non-service callout users (incl. programmatic `$G` default) stay denied on `$SYS.REQ.USER.AUTH` & `$SYS._INBOX.>` across all `updateDefaultPermissions` refreshes. |
| `N10` | III: Leafnode | `GHSA-p849-62j6-rhc5` | HIGH 8.1 | `e9f28a518e25` | `client.go` (`setPermissions`) | Hub leafnode `setPermissions` deep-clones `Subscribe` & `Publish`, preventing shared-user heap aliasing. |
| `N11` | III: Leafnode | `GHSA-fwrx-9r9q-h7p4` | HIGH 8.1 | `6c270ba0b987` | `leafnode.go` (`leafMsgAllowed`) | Inbound leafnode publish ACL removes `isJSAckSubject` exemption for `$JS.ACK.` subjects. |
| `N12` | IV: Route Pool | `GHSA-4fpp-8grw-j976` | HIGH 7.5 | `58d39a548c6e` | `route.go` (`addRoute`) | Non-pooled cluster route rejects `info.RoutePoolIdx != 0`, preventing out-of-range slice index panic. |

---

## 2. Pure-`Init` Lean `4.37.0` Proof Architecture & Palomar 5-Kernel Verification

The formalization lives strictly inside `lean/` (`"lake_dir": "lean"`) under `leanprover/lean4:v4.37.0` [1] with `moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]`:

1. **Tier-1 Security Specification (`lean/NatsCodeCert/Spec/SecuritySpec.lean`, `54` LOC):** Defines `12` concise, non-tautological behavioral predicates (`SpecN01_OcspMqttScope` .. `SpecN12_RoutePoolSafe`) bound directly to the Tier-2 executable functions and transition systems.
2. **Tier-2 Executable Models (`510` LOC across 4 modules):** `OcspListener.lean` (`166` LOC), `AuthCallout.lean` (`186` LOC), `LeafnodeIsolation.lean` (`87` LOC), and `RoutePool.lean` (`71` LOC). To eliminate `Classical.choice` and `Quot.sound` leakage in Lean `4.37.0` pattern-matcher compilation and integer arithmetic, every Tier-2 definition avoids wildcard `_` fallthroughs on finite inductives and uses structural `Int` predicates (`intIsZero`, `intIsNeg`, `intLeZero`, `intGeNat`).
3. **Compositional Reachability via Vendored Canon [6]:** Both `N09` (`authCalloutTransSys` over repeated `updateDefaultPermissions` refreshes) and `N10` (`hubLeafTransSys` over repeated hub leafnode deny mutations) instantiate `ConstellationCore.Protocol.TransSys` and prove invariant induction via `ConstellationCore.Protocol.inv_holds_all_reachable` from verbatim `lean/Vendor/ConstellationCoreSingle.lean` (`SHA-256: b17074225f7f1801c95fa673a6e5383490ef1e4df7ee68d5443efc2cff6737d0`).
4. **Disjoint Proofs & `12/12` Machine-Checked Non-Vacuity Disproofs:** `Proofs/{OcspListenerProofs,AuthCalloutProofs,LeafnodeIsolationProofs,RoutePoolProofs,MasterSoundness}.lean` prove all `12` specifications plus the unified certificate `nats_server_v2_15_4_master_soundness`. For each advisory `N01–N12`, `BugInjection/Historical/N<k>/{Witness,NonVacuity,Disproof}.lean` exhibits concrete witness inputs, proves the fixed model satisfies preconditions and safety (non-vacuity), and proves the pre-fix buggy model violates the specification. All `12` disproofs are re-exported by root `lean/NatsCodeCert.lean` prior to `comparator.json` generation.
5. **Axiom Audit, Negative Controls & Palomar 5-Kernel Replay:**
   - `lean/VerifyAxioms.lean` locks `#guard_msgs (whitespace := lax) in #print axioms` across all **`87` project-owned theorems**: **`64` zero-axiom (`[]`)**, **`23` `[propext]`-only**, **`0` `Classical.choice`**, **`0` `Quot.sound`**, **`0` `sorryAx`**.
   - `lean/neg/` contains **`12/12` lowercase `neg_*.lean` controls** (one per advisory `N01–N12`) that fail Lean kernel elaboration (`rc = 1`, `decide` falsification) when attempting to prove safety on buggy models.
   - `lean/Challenge.lean` pins `25` headline theorems and passes **`5/5` Palomar kernels** (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`) in `3.7 s` (`KERNEL_PARANOID`, `palomar_ready: true`, `comparator_hash: 8917c75cc5545388fde0606646c677a1d77e5dc90a5d79989968217400f6f942`).

---

## 3. Dual-Layer Native Windows Pure-Go Execution & `12/12` Isolated CVE-Reintroduction

Because all `12` upstream fixes reside inside unexported `package server` functions while `server.NewServer(opts)` and option structs are exported in `nats-server`'s `19`-line zero-CGO `go.mod`, we execute two complementary Pure-Go (`CGO_ENABLED=0`, `GOTOOLCHAIN=local`) verification layers without ever mutating read-only `third_party/nats-server`:

1. **Layer 1A — External Black-Box Harness (`harness/parity_test.go`, `package harness`):** Links `replace github.com/nats-io/nats-server/v2 => ../third_party/nats-server` and drives live in-process `server.NewServer(opts)` instances over ephemeral loopback TCP ports (`Port: -1`) across `19` end-to-end accept and reject scenarios (pre-CONNECT `PING`, cross-listener WebSocket `TLSMap` vs. standard TCP login, live AuthCallout `AllowedConnectionTypes`, `Src` CIDR, programmatic `$G` default, and `$SYS.REQ.USER.AUTH` subscribe denial): **`19/19` PASS (`pearson_r = 1.000000`, `0.48 s`)**.
2. **Layer 1B — Disposable `TempDir` White-Box `package server` Parity (`patches/server_codecert_whitebox_test.go`):** Copied strictly into a fresh `TemporaryDirectory()` clone of `third_party/nats-server/server/` (`GOPROXY=off`) and executed across **all `144` golden vectors** (`72` accept + `72` reject, `12` per advisory `N01–N12`) emitted directly by `lean/EmitGoldenVectors.lean` into `artifacts/golden_vectors.json`. Every vector invokes live `nats-server v2.15.4` Go functions (including ephemeral stdlib ECDSA CA/leaf certs + `golang.org/x/crypto/ocsp.CreateResponse` DER staples for `N03` [2, 5], live TCP `PING` for `N04`, live operator JWT/callout services for `N05–N09` [4], live `setPermissions`/`leafMsgAllowed` for `N10–N11`, and live `addRoute` for `N12`): **`144/144` exact agreement (`0` mismatches, `pearson_r = 1.000000 >= 0.85`, `u_curve_divergence = false`, `1.37 s`)**.
3. **Layer 2 — `12/12` Isolated `TemporaryDirectory()` CVE-Reintroduction:** Twelve surgical LF-normalized reverse-patch `.diff` files under `patches/` revert ONLY the verified commit hunks of `N01–N12` (each verified clean with `git apply --check`). Both `rc trust-audit cve-reintro . --spec artifacts/cve_reintro_spec.json` and `scripts/run_cve_reintro.py` verify:
   - Clean `v2.15.4` baseline: `12/12` witness tests PASS (`rc == 0`).
   - Reverse-patched `TemporaryDirectory()` clones: **`12/12` `PASS_BUG_CAUGHT`** emitting exact canonical tokens `WITNESS_N01_MQTT_OCSP_SCOPE` .. `WITNESS_N12_ROUTE_NONPOOLED_IDX`, zero compile-error mirages, `live_repo_unchanged = true`, and surrogate-to-anchor correlation **`r = 1.000000`**.

---

## 4. Anti-Goodhart Dual TCB, Defensive Offline Audit & Canonical Exports

- **Anti-Goodhart Dual TCB (`docs/TRUSTED_BASE.md`):** Strict 4-strata project-owned Tier-1 ratio is **`54 / 5,738 = 0.9411% <= 5.0%`** (excluding `1,638`-LOC verbatim vendored `ConstellationCoreSingle.lean`; full-repo 5-strata total is `7,376` LOC). `scripts/trust_audit.py self-test` passes `7/7` hard-negative checks including `anti_goodhart_vendor_excluded`, `FAIL_SILENT_PASS_MIRAGE`, `reject_compile_error_mirage`, `reject_compact_go_unsafe_and_cgo_import`, and `reject_unsafe_after_slash_star_string_literal`. `rc trust-audit boundary` independently returns `PASS_BOUNDARY_WITHIN_BUDGET` (`beta_audit = 0.0`, `sorry_count = 0`).
- **Defensive Offline `v2.15.4` Audit (`artifacts/live_audit_report.json`):** Comment-stripped static checks over all `12` pinned upstream files and sister call sites (`server/*.go`) found **`0` unpatched defects** (`12/12` surface checks passed, `0` remaining bare `ocsp.ParseResponse(` calls, `0` live network probing, `auto_embargo_latched = false`, `status = "CLEAR_PUBLIC_PATCHED_UPSTREAM"`).
- **Canonical Benchmark Exports:** Emitted `artifacts/hf_bug_injection_export.json` (`12` MIT-licensed Go rows, `domain = "go_distributed_messaging"`, `bug_class = "historical_cve"`) and `4` strictly disjoint Go Harbor `1.3` seeds in `artifacts/codecert_bench_seeds.json` (`0` overlap on advisory IDs or target Go files).

---

## 5. Disclosure & Non-Affiliation

Formalization, test harness engineering, and verification scripts were authored by Jordan D. Endres with assistance from **Gemini 4 Neon (XHigh)**; all mathematical claims are mechanically verified by the Lean `4.37.0` kernel and four independent Palomar verifiers, and all behavioral claims are executed against live `nats-server v2.15.4` Go code.

> **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio. Preprints are self-published independent technical reports; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.

---

## References

1. Leonardo de Moura and Sebastian Ullrich. 2021. The Lean 4 Theorem Prover and Programming Language. In *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, pp. 625–635. Springer. DOI: `10.1007/978-3-030-79876-5_37`.
2. Stefan Santesson, Michael Myers, Rich Ankney, Ambarish Malpani, Slava Galperin, and Carlisle Adams. 2013. X.509 Internet Public Key Infrastructure Online Certificate Status Protocol – OCSP. IETF RFC 6960. DOI: `10.17487/RFC6960`.
3. Eric Rescorla. 2018. The Transport Layer Security (TLS) Protocol Version 1.3. IETF RFC 8446. DOI: `10.17487/RFC8446`.
4. Michael Jones, John Bradley, and Nat Sakimura. 2015. JSON Web Token (JWT). IETF RFC 7519. DOI: `10.17487/RFC7519`.
5. David Cooper, Stefan Santesson, Stephen Farrell, Sharon Boeyen, Russell Housley, and Tim Polk. 2008. Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile. IETF RFC 5280. DOI: `10.17487/RFC5280`.
6. Jordan D. Endres. 2026. Constellation Core: Shared Pure-Init Lean 4.37.0 Proof Canon (`v1.0.0`, commit `08a1612`). Zenodo. DOI: `10.5281/zenodo.25448873`.
7. NATS Authors. 2026. `nats-io/nats-server` Release `v2.15.4` (commit `0045630c9d65e23d6173642b071d4c5d78d0de87`, Apache-2.0). GitHub: <https://github.com/nats-io/nats-server/releases/tag/v2.15.4>.
