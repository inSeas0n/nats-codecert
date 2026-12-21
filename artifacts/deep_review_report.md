# NatsCodeCert Independent Blind Deep Review

## Verdict

**PASS** — Zero blockers identified across all six audit axes. All Lean 4.37.0 proofs, axiom locks, negative controls, Dual-Layer Pure-Go parity and CVE-reintroduction receipts, Anti-Goodhart Dual-TCB metrics, canonical exports, CI gates, and sanitization invariants were independently verified directly against files on disk and the pinned read-only upstream `nats-io/nats-server` `v2.15.4` tree.

## Scope & Methodology

- **Target Repository:** `nats-codecert` (Wave 14) targeting `nats-io/nats-server` tag `v2.15.4` (commit `0045630c9d65e23d6173642b071d4c5d78d0de87`, Apache-2.0, clean working tree under gitignored `third_party/nats-server/`).
- **Method:** Independent, adversarial, strictly read-only inspection of source files, patches, Lean modules, Go harnesses, Python auditors, JSON/YAML/TOML artifacts, CI workflows, and documentation directly on disk.
- **Read-Only Live Checks Executed In-Memory (zero workspace mutations):**
  - `git apply --check` across all `12` reverse patches (`patches/N01..N12*.diff`) against `third_party/nats-server`.
  - Direct upstream Go source comparison (`server/{ocsp,ocsp_peer,auth,auth_callout,parser,jwt,opts,client,leafnode,route}.go`) against Tier-1/Tier-2 Lean models and white-box Go harnesses.
  - Live in-memory execution of `scripts.trust_audit.compute_boundary`, `scripts.trust_audit.run_self_test`, `scripts.audit_live_nats.run_audit`, `scripts.emit_exports.build_exports`, and all `11/11` test functions in `tests/test_nats.py`, diffed against frozen `artifacts/*.json` receipts.
  - Full-tree lexical sanitization, LF-hygiene, SHA-256 pin, theorem bijection, and cross-document numeric consistency sweeps.

## Blockers

None.

## Axis-by-Axis Audit

### Axis 1: Spec vs. Upstream Fidelity & Zero-Inline Live Go Verification

- **Upstream Pin & Clean Tree:** `third_party/nats-server` resolves to exact HEAD `0045630c9d65e23d6173642b071d4c5d78d0de87` (`dirty=False`), and all `12/12` LF-normalized SHA-256 digests in `artifacts/upstream_pin.json` match files on disk.
- **Surgical Reverse Patches (`patches/N01..N12*.diff`):** All `12/12` unified diffs pass `git apply --check` (`rc=0`) cleanly against `third_party/nats-server` and revert solely the verified advisory commit hunks across `server/{ocsp,ocsp_peer,auth,auth_callout,parser,opts,client,leafnode,route}.go`.
- **Tier-1 & Tier-2 Model Fidelity:** `lean/NatsCodeCert/Spec/SecuritySpec.lean` (`54` LOC, `SpecN01_OcspMqttScope` .. `SpecN12_RoutePoolSafe`) binds non-tautologically to the four behavioral Tier-2 models (`Spec/OcspListener.lean`, `Spec/AuthCallout.lean`, `Spec/LeafnodeIsolation.lean`, `Spec/RoutePool.lean`). Line-by-line inspection confirms faithful modeling of:
  - `configureOCSP` MQTT `tlsConfigOpts` projection (`server/ocsp.go:616`, `N01`),
  - `Options.wsCanMapCerts` / `Options.canTLSMap` and `!tlsMap && user.Password == _EMPTY_ && user.Username != noAuthUser && opts.canTLSMap(user)` (`server/auth.go:213-248,1310`, `N02`),
  - `ocsp.ParseResponseForCert` serial/issuer binding (`server/ocsp.go:158`, `server/ocsp_peer.go:307,357`, `N03`),
  - `PING`-first `no_auth_user` delegation through `s.checkAuthentication(c)` (`server/parser.go:188-204`, `N04`),
  - authenticated-identity `auth_users` exemption (`server/auth.go:766-780`, `N05`),
  - post-template `ProxyRequired` checks in both JWT and callout paths (`server/auth.go:1117`, `server/auth_callout.go:451`, `N06`),
  - two-stage `assignAccountAndPermissions` -> `getExpirationAndAllowedConnections` -> `c.connectionTypeAllowed` ordering (`server/auth_callout.go:346,435-448`, `N07`),
  - fail-closed `validateSrc` CIDR checking (`server/auth_callout.go:329`, `server/jwt.go:424-444`, `N08`),
  - `denyAuthCalloutSubjects`, programmatic `$G` defaulting in `setBaselineOptions`, and `updateDefaultPermissions` restoration (`server/auth.go:798`, `server/auth_callout.go:630`, `server/opts.go:6382`, `server/client.go:1127`, `N09`),
  - hub leafnode `Subscribe.clone()` / `Publish.clone()` isolation (`server/client.go:1259-1260`, `N10`),
  - removal of `isJSAckSubject` exemption from `leafMsgAllowed` (`server/leafnode.go:3618`, `N11`),
  - non-pooled cluster `addRoute` rejection of `info.RoutePoolIdx != 0` and slice-bounds check against `effectivePoolSize` (`server/route.go:2196-2235`, `N12`).
- **Zero-Inline Live Go Verification (`patches/server_codecert_whitebox_test.go`):** Verified zero inline boolean re-implementations across `TestCodeCert_N01..N12` and `TestCodeCert_GoldenParityAll144` (`evalGoldenVectorLive`):
  - **`N02` (lines 958–1099, 1468–1517):** Performs a real in-memory stdlib TLS 1.2/1.3 mutual-auth handshake over `net.Pipe()` (`makeMutualTLSServerConn`) producing a genuine `*tls.Conn` with `VerifiedChains` and `handshakeComplete` when `conn_tls_map=true`; sets `cl.ws = &websocket{}` to override listener `tlsMap` when testing cross-listener non-mapping paths; signs `cl.nonce` cryptographically into `cl.opts.ProxySig` via `nkeys` when `trusted_proxy=true`; and calls live `s.processClientOrLeafAuthentication(cl, opts, false)` directly (invoking `checkClientTLSCertSubject` at `server/auth.go:951` and `opts.canTLSMap(user)` at `server/auth.go:1310`).
  - **`N05` (lines 1521–1799):** `evalN05Live` drives real TCP `CONNECT` exchanges against live `newTestServer` instances across both operator/JWT (`jwt_sub`) and server-config (`nkey`, `user`, `single_user` with/without `auth_token`, `unauthenticated`) modes, directly exercising `server/auth.go:766-780` and tracking actual callout execution via `calloutCalled atomic.Bool`.
  - **`N06` (lines 1803–1868):** `evalN06Live` drives live TCP `CONNECT` with cryptographic user `sig` and `nkeys`-signed `proxy_sig` across both direct JWT (`server/auth.go:1117`) and AuthCallout (`server/auth_callout.go:451`) paths with scoped signing-key templates (`UserScope.Template.ProxyRequired`).
  - **`N07` (lines 1872–1912):** `evalN07Live` starts a real AuthCallout responder issuing scoped or base user JWTs and invokes live `fix.srv.processClientOrLeafCallout(cl, fix.srv.getOpts(), false, false, fix.regularJWT)` across all 6 NATS connection types (`STANDARD`, `WEBSOCKET`, `MQTT`, `MQTT_WS`, `LEAFNODE`, `LEAFNODE_WS`).
  - **`N01`, `N03`, `N04`, `N08`–`N12`:** All invoke live `package server` functions (`configureOCSP`, `OCSPMonitor.parseStatus`/`certOCSPGood` with ephemeral ECDSA PKI and `ocsp.CreateResponse`, live TCP `PING`, `validateSrc`, `setBaselineOptions`/`denyAuthCalloutSubjects`/`updateDefaultPermissions`, `setPermissions`, `leafMsgAllowed`, `addRoute`).
- **External Black-Box Parity (`harness/parity_test.go`):** `TestBlackBoxParityLiveServer` links `replace github.com/nats-io/nats-server/v2 => ../third_party/nats-server` in `harness/go.mod` (`go 1.27.0`) and drives exported `server.NewServer(opts)` over loopback TCP across `19` accept/reject scenarios (`12` `N04` vectors + `2` `N02` + `5` `N07`/`N08`/`N09` including live `$SYS.REQ.USER.AUTH` `Permissions Violation` enforcement).

### Axis 2: Pure-Init Lean 4.37.0 Proof Soundness & Axiom Discipline

- **Toolchain & Pure-Init Isolation:** `lean/lean-toolchain` pins `leanprover/lean4:v4.37.0`; `lean/lake-manifest.json` declares `"packages": []` (zero Mathlib or external Lake packages); `lean/lakefile.toml` enforces `moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]` across `defaultTargets = ["NatsCodeCert", "Challenge", "VerifyAxioms", "EmitGoldenVectors"]`.
- **Vendored Canon Integrity:** `lean/Vendor/ConstellationCoreSingle.lean` is LF-only (`103,435` bytes, `1,984` raw lines / `1,638` non-comment code LOC) with raw and LF-normalized SHA-256 `b17074225f7f1801c95fa673a6e5383490ef1e4df7ee68d5443efc2cff6737d0`, matching `artifacts/constellation_core_pin.json` (`08a1612`, DOI `10.5281/zenodo.25448873`, `verbatim_unmodified: true`, `excluded_from_tier1_denominator: true`). Compositional reachability (`ConstellationCore.Protocol.TransSys`, `Reachable`, `InvPreserved`, `inv_holds_all_reachable`) is instantiated genuinely in `AuthCalloutProofs.lean` (`N09`) and `LeafnodeIsolationProofs.lean` (`N10`).
- **Complete Theorem & Axiom Census:** Scanning all non-vendored positive `.lean` files finds exactly **`87` public theorems** (plus `8` private helper lemmas), `0` non-comment `sorry`/`admit`, `0` custom `axiom` declarations, `0` `native_decide`, and `0` `grind`.
- **`lean/VerifyAxioms.lean` Bijection:** Exact 1-to-1 coverage of all `87/87` public theorems (`0` uncovered public theorems, `0` stray guards): **`64`** zero-axiom (`[]`) + **`23`** `[propext]`-only = **`87`**, with zero `Classical.choice`, zero `Quot.sound`, and zero `sorryAx`.
- **`lean/Challenge.lean` & Root Re-Exports:** `lean/NatsCodeCert.lean` imports all Tier-1/Tier-2 specs, all 5 proof modules (`Proofs/{OcspListenerProofs,AuthCalloutProofs,LeafnodeIsolationProofs,RoutePoolProofs,MasterSoundness}.lean`), and `NatsCodeCert.BugInjection.All` (36 `Witness`/`NonVacuity`/`Disproof` modules across `N01..N12`). `lean/Challenge.lean` restates all `25` headline results (`12` advisory soundness theorems + `nats_server_v2_15_4_master_soundness` + `12` historical disproofs) as anonymous `example`s and locks all `25` `#print axioms` guards strictly `<= {propext}`.
- **Negative Controls (`lean/neg/`):** Contains `12/12` strictly lowercase NTFS-safe `neg_01..neg_12_*.lean` files (one per advisory `N01–N12`), each importing the corresponding `BugInjection.Historical.N<k>.Witness` and attempting to prove the safety property on the buggy model via `by decide` (non-vacuous kernel falsification).
- **End-to-End Theorem Name Alignment:** Verified `0` mismatches across `BugInjection/Historical/N01..N12/Disproof.lean`, `BugInjection/Historical/bugs.toml`, `BugInjection/Historical/N*/witness.json`, `lean/Challenge.lean`, `lean/VerifyAxioms.lean`, `comparator.json`, `comparator/nats.json`, `artifacts/cve_reintro_spec.json`, `artifacts/hf_bug_injection_export.json`, and `tests/test_nats.py`. Confirmed specifically that `N12` resolves identically to `NatsCodeCert.BugInjection.Historical.N12.n12_disproof_buggy_violates_bounds` in every artifact and test.

### Axis 3: Anti-Mirage CVE-Reintro, Static Scanner & Parity Receipts

- **CVE-Reintro Spec & Receipts:**
  - `artifacts/cve_reintro_spec.json` defines all `12` cases (`N01_GHSA-8xmc-886f-g496` .. `N12_GHSA-4fpp-8grw-j976`) with verified disk `patch_sha256` digests and canonical `WITNESS_N01..N12_*` tokens.
  - `artifacts/rc_cve_reintro_receipt.json` reports `verdict: "PASS_ALL_BUGS_CAUGHT"`, `passed_cases: 12`, `total_cases: 12`, `failed_cases: 0`, `live_repo_unchanged: true`, `repo_root: "."`, `read_only: true`, with `exit_code: 1` and exact witness token matches for all `12/12` cases.
  - `artifacts/go_parity_reintro_receipt.json` reports `verdict: "PASS_DUAL_LAYER_PARITY_AND_REINTRO"`, `live_repo_unchanged: true`, Layer 1A `19/19` (`pearson_r: 1.0`), Layer 1B `144/144` (`mismatches: 0`, `pearson_r: 1.0`, `u_curve_divergence: false`), and Layer 2 `12/12` `PASS_BUG_CAUGHT` (`patch_sha256_verified: true`, `surrogate_anchor_pearson_r: 1.0`).
- **Golden Vectors (`artifacts/golden_vectors.json`):** LF-only, single trailing newline, `144` vectors (`72` accept + `72` reject), balanced exactly `6` accept / `6` reject per advisory across all `12` advisories (`N01–N12`), emitted deterministically by `lean/EmitGoldenVectors.lean`.
- **Anti-Mirage Isolation & Compile-Error Guards:**
  - `scripts/run_go_witness.py` runs strictly offline (`CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `GOPROXY=off`) and traps `[build failed]` / `[setup failed]`, emitting `COMPILE_ERROR_NOT_WITNESS` while stripping any `WITNESS_` substrings so compilation breaks can never masquerade as caught vulnerabilities.
  - `scripts/run_cve_reintro.py` copies `third_party/nats-server` into disposable `TemporaryDirectory()` sandboxes, verifies before/after tree snapshots (`live_repo_unchanged`), enforces `checked >= 120`, `l1b_corr >= 0.85`, and `reintro_corr >= 0.85`, and classifies every case via `scripts.trust_audit.classify_reintro_verdict`.
- **Hard-Negative Scanner Self-Tests:** Live in-memory execution of `scripts.trust_audit.run_self_test()` returned `PASS_SELF_TEST` (`7/7` passed):
  1. `reject_unsafe_after_slash_star_string_literal`
  2. `reject_go_linkname_and_cgo`
  3. `reject_compact_go_unsafe_and_cgo_import`
  4. `reject_lean_sorry_after_string_literal`
  5. `FAIL_SILENT_PASS_MIRAGE`
  6. `reject_compile_error_mirage`
  7. `anti_goodhart_vendor_excluded` (`project_ratio=0.166667`, `full_ratio=0.009434`, `passed=False`).

### Axis 4: Dual-TCB Accounting & Cross-Doc Metric Consistency

- **Live vs. Frozen Dual-TCB Exact Equality:** Live in-memory `scripts.trust_audit.compute_boundary` matched frozen `artifacts/trust_boundary_report.json` with exact deep equality:
  - **4-Strata Project-Owned (`59` files):** Stratum 1 Tier-1 Spec `54` LOC (`0.9411% <= 5.0%`), Stratum 2 Tier-2 Models `510` LOC (`166 + 186 + 87 + 71`), Stratum 3 Disjoint Proofs `1,793` LOC (`46` files), Stratum 4 Safe Host `3,381` LOC (`8` files: `2` Go `2,136` LOC + `6` Python `1,245` LOC); total = **`5,738`** LOC (`strata_sum_matches_total: true`).
  - **5-Strata Full-Repo (`60` files):** `+ 1,638` LOC Stratum 5 (`lean/Vendor/ConstellationCoreSingle.lean`) = **`7,376`** LOC (`0.7321%` full-repo Tier-1).
  - Zero violations (`lean_violations: []`, `go_violations: []`), `vendor_sha256_verified: true`, `anti_goodhart_vendor_excluded: true`.
- **Exact `rc` Reconciliation (`docs/TRUSTED_BASE.md` §2):** `artifacts/rc_trust_boundary_receipt.json` reports `PASS_BOUNDARY_WITHIN_BUDGET`, `files_scanned: 58`, `lean_files_scanned: 52` (`3,995` LOC), `safe_host_loc: 1,210` (`6` Python files), `total_loc: 5,205`, `beta_audit: 0.0`, `sorry_count: 0`. Reconciles with zero residual: `5,205 + 35` (`1,245 - 1,210` triple-quoted Python docstrings) `+ 2,136` (`2` Go files) `= 7,376`, with `0` LOC delta across all `52` Lean files (`54 + 510 + 1,793 + 1,638 = 3,995`).
- **Modeling Boundaries (`docs/TRUSTED_BASE.md` §5):** Explicitly documents all five TCB boundaries (specification-to-code empirical anchoring, Go compiler/stdlib TCB, loopback/concurrency scope, IPv4 `Cidr4` vs. Go stdlib IPv6 delegation, and offline defensive audit scope).
- **Cross-Document & Manifest Parity:** Verified identical metrics (`54 / 5,738 = 0.9411%`, `7,376` full-repo, `87` theorems = `64 []` + `23 [propext]`, `144` golden vectors, `12` neg controls, `5/5` Palomar kernels over `25` headline theorems) across `docs/TRUSTED_BASE.md`, `docs/REPORT.md`, `README.md`, `llms.txt`, `AGENTS.md`, `CITATION.cff`, `.zenodo.json`, `codemeta.json`, `formalization.yaml`, `comparator.json`, `comparator/nats.json`, `assets/hero-light.svg`, and `assets/hero-dark.svg`.
- **Palomar Comparator Integrity:** `comparator.json` and `comparator/nats.json` are byte-identical, contain `25` theorems, omit `"files"`, declare `permitted_axioms: ["propext"]`, record `5/5` passed kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`) with `lean4lean` explicitly noted as skipped on v4.37.0 `.olean` headers, and match recomputed `comparator_hash = 8917c75cc5545388fde0606646c677a1d77e5dc90a5d79989968217400f6f942` across `lean/lean-toolchain`, `lean/lakefile.toml`, and `lean/lake-manifest.json`.

### Axis 5: Canonical Exports, Attribution, Security & CI

- **Canonical Exports Exact Equality & Isolation:** Live in-memory `scripts.emit_exports.build_exports` matched both frozen exports with exact deep equality:
  - `artifacts/hf_bug_injection_export.json`: `12` MIT-licensed Go rows (`domain: "go_distributed_messaging"`, `bug_class: "historical_cve"`, `auto_embargo_latched: false`, `cve_reintro_status: "PASS_BUG_CAUGHT"`, all patch SHA-256s and Lean disproof paths verified).
  - `artifacts/codecert_bench_seeds.json`: `schema_version: "1.3"`, `4` strictly isolated Go Harbor 1.3 seeds targeting `server/sublist.go`, `server/raft.go`, `server/stream.go`, and `server/subject_transform.go` (all `4/4` confirmed present in `third_party/nats-server`), `overlap_with_hf_export_count: 0`, zero overlap with `N01–N12` advisory IDs or target files.
- **Offline Defensive Audit (`artifacts/live_audit_report.json`):** Matches live in-memory `scripts.audit_live_nats.run_audit` exactly (`12/12` pinned upstream files verified, `12/12` comment-stripped surface checks passed, `0` bare `ocsp.ParseResponse(` calls remaining in `server/*.go`, `0` unpatched defects, `live_network_probing: false`, `auto_embargo_latched: false`, `status: "CLEAR_PUBLIC_PATCHED_UPSTREAM"`).
- **Citation Audit (`artifacts/citation_audit_summary.json`):** `verdict: "PASS_ALL_CITATIONS_VERIFIED"`, `7/7` references in `docs/REPORT.md` verified (`5` OpenAlex DOIs + `2` web-verified records), `0` fabricated, `0` unresolved.
- **License, Security & CI:**
  - `LICENSE` contains the standard MIT License (`Copyright (c) 2026 Jordan D. Endres`).
  - `SECURITY.md` documents the defensive-only offline posture, fail-closed `auto_embargo_latched` gate, and official NATS private GHSA disclosure links (`nats-io/nats-general/blob/main/SECURITY.md` and `nats-io/nats-server/security/advisories/new`).
  - `.github/workflows/ci.yml` verifies LF hygiene, `sha256sum -c SHA256SUMS.txt`, Lean 4.37.0 `lake build`, `VerifyAxioms.lean`, `EmitGoldenVectors.lean` clean-diff check, `12/12` `neg/*.lean` failure enforcement, pinned `v2.15.4` clone + commit SHA check, Layer 1A `harness` `go test`, **Layer 1B + Layer 2 execution** via `python -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty`, `trust_audit self-test`, `trust_audit boundary`, `audit_live_nats`, `pytest tests/ -v`, and `ruff check .`.
- **Python Test Suite:** All `11/11` test functions in `tests/test_nats.py` passed cleanly when executed in-memory.

### Axis 6: Sanitization & Isolation Hygiene

- **Zero Path Leaks:** Full-tree scan across all non-ignored text files (`.md`, `.txt`, `.json`, `.yaml`, `.yml`, `.toml`, `.cff`, `.lean`, `.go`, `.py`, `.diff`, `.svg`, `LICENSE`, dotfiles) found **0** absolute Windows or Unix workstation paths and **0** temp-directory leaks.
- **Zero Cross-Repo Leaks:** Full-tree scan found **0** references to unrelated `*-codecert` repositories (strictly `nats-codecert` only).
- **Line-Ending & Layout Hygiene:** **0** CRLF (`\r\n`) files across the entire repository; `.gitattributes` enforces `eol=lf`; Lean workspace is isolated under `lean/` with zero repo-root `lean-toolchain`.
- **Size Budgets & Attribution:**
  - `README.md`: `7,892 B` (`<= 8,192 B` budget), includes `<!-- fleet:constellation:start/end -->` markers, author attribution (`Jordan D. Endres`, ORCID `0009-0007-1081-324X`, `@inSeas0n`), MIT license, Gemini 4 Neon (XHigh) AI disclosure, and full non-affiliation disclaimer.
  - `llms.txt`: `2,475 B` (`<= 2,560 B` budget).
  - `AGENTS.md`: `1,930 B` (`<= 2,048 B` budget).

## Verification of Prior Review Remediations

1. **Zero-Inline Live Go Parity (`N02`, `N05`, `N06`, `N07`):** Verified directly in `patches/server_codecert_whitebox_test.go` — all four advisories invoke live `package server` code (`processClientOrLeafAuthentication` over real `net.Pipe()` mTLS and `checkClientTLSCertSubject`, live TCP `CONNECT` for `N05`/`N06` with cryptographic `proxy_sig`, and live `processClientOrLeafCallout` across all 6 connection types for `N07`) with zero inline boolean approximations.
2. **Canonical `N12` Disproof Symbol Alignment:** Verified `NatsCodeCert.BugInjection.Historical.N12.n12_disproof_buggy_violates_bounds` matches identically across Lean source, `Challenge.lean`, `VerifyAxioms.lean`, `comparator.json`, `comparator/nats.json`, `bugs.toml`, `witness.json`, `cve_reintro_spec.json`, `hf_bug_injection_export.json`, and `tests/test_nats.py`.
3. **Dual-TCB Exact Reconciliation & Modeling Boundaries:** Verified `5,205 + 35 + 2,136 = 7,376` and all five modeling boundaries in `docs/TRUSTED_BASE.md` (§2, §5), matching live `scripts/trust_audit.py` and frozen `artifacts/trust_boundary_report.json` exactly.
4. **Compact Go Import Hard-Negative Self-Test:** Verified `reject_compact_go_unsafe_and_cgo_import` is present and passing (`7/7`) in `scripts/trust_audit.py self-test` and asserted in `tests/test_nats.py`.
5. **CI Layer 1B & Layer 2 Execution:** Verified `.github/workflows/ci.yml` executes `python -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty` alongside Layer 1A, `trust_audit`, `audit_live_nats`, `pytest`, and `ruff`.

## Non-Blocking Notes

1. **Pre-Seal Pending Artifacts:** `SHA256SUMS.txt` (referenced by `.github/workflows/ci.yml:22`) and `artifacts/paranoid_audit_receipt.json` are not yet present pre-seal and are expected to be generated by the immediately following 2-pass `agy-verify` sealing step.
2. **Minor Docstring Count Drift (`scripts/trust_audit.py`):** Line 6 of `scripts/trust_audit.py` still states `"Run 6 hard-negative falsification tests"` even though `run_self_test()` now enforces `7` checks (after adding `reject_compact_go_unsafe_and_cgo_import`); `docs/TRUSTED_BASE.md` and `tests/test_nats.py` accurately reflect `7/7`.
3. **Minor Test-Harness Observation (`patches/server_codecert_whitebox_test.go`):**
   - In `evalN05Live` (lines 1713–1752), `subClient := srv.createInternalSystemClient()` is initialized on `gAcc` prior to calling `srv.sysSubscribeInternal(...)` (which falls back to `nats.Connect` in config mode); for vector `N05-10` (`single_user` with `has_token=true`), the fallback responder dials with `UserInfo` rather than `Token`, so the negative verdict relies on `!skip` routing into callout (failing closed without a responder) rather than an active callout deny reply — still cleanly distinguishing patched `v2.15.4` from the `N05` bug (where `skip=true` would return `PONG`).
   - In `evalGoldenVectorLive` for `N03` (lines 1102–1132), all `12` golden vectors exercise direct CA-signed OCSP responses (`delegation_valid: true`), testing serial/issuer/signature/revoked/unknown/expiry parity against live `ocsp.CreateResponse` + `OCSPMonitor.parseStatus`, while invalid delegated OCSP responder rejection is machine-checked in Lean (`n03_invalid_delegation_rejected`).
