# Trusted Computing Base & Anti-Goodhart Dual-TCB Audit

**Target:** `nats-io/nats-server` tag `v2.15.4` (`0045630c9d65e23d6173642b071d4c5d78d0de87`, Apache-2.0)  
**Frozen Receipt:** `artifacts/trust_boundary_report.json` & `artifacts/rc_trust_boundary_receipt.json`

---

## 1. Anti-Goodhart Dual-TCB Partition (Frozen Source)

To prevent TCB denominator dilution by vendored libraries, `scripts/trust_audit.py` enforces the `<= 5.0%` Tier-1 specification ceiling strictly against the **4-strata project-owned denominator**, excluding the verbatim vendored proof canon `lean/Vendor/ConstellationCoreSingle.lean` (`08a1612`, `1,984` raw lines / `1,638` non-comment code LOC, SHA-256 `b17074225f7f1801c95fa673a6e5383490ef1e4df7ee68d5443efc2cff6737d0`) from both numerator and denominator. Both partitions are reported verbatim below:

### 1.1 Strict 4-Strata Project-Owned Partition (`59` Files)

| Stratum | Classification | Files | Code LOC | Share of Project LOC |
| :--- | :--- | :---: | :---: | :---: |
| **Stratum 1** | Tier-1 Security Spec (`lean/NatsCodeCert/Spec/SecuritySpec.lean`) | `1` | **`54`** | **`0.9411%`** (`<= 5.0%` PASS) |
| **Stratum 2** | Tier-2 Executable Models (`lean/NatsCodeCert/Spec/{OcspListener,AuthCallout,LeafnodeIsolation,RoutePool}.lean`) | `4` | `510` | `8.8881%` |
| **Stratum 3** | Disjoint Lean Proofs (`Proofs/*`, `BugInjection/*`, `NatsCodeCert.lean`, `Challenge.lean`, `VerifyAxioms.lean`, `EmitGoldenVectors.lean`) | `46` | `1,793` | `31.2478%` |
| **Stratum 4** | Safe Host (`harness/parity_test.go`, `patches/server_codecert_whitebox_test.go`, `scripts/*.py`, `tests/test_nats.py`) | `8` | `3,381` | `58.9230%` |
| **Total** | **Project-Owned 4-Strata Sum (`strata_sum_matches_total = true`)** | **`59`** | **`5,738`** | **`100.0000%`** |

### 1.2 Full 5-Strata Repository Sum (`60` Files)

| Stratum | Scope | Files | Code LOC | Share of Full Repo |
| :--- | :--- | :---: | :---: | :---: |
| Strata 1–4 | Project-owned Lean, Go, and Python sources | `59` | `5,738` | `77.7928%` |
| **Stratum 5** | Verbatim vendored canon (`lean/Vendor/ConstellationCoreSingle.lean`) | `1` | `1,638` | `22.2072%` |
| **Total** | **Full-Repo 5-Strata Sum** | **`60`** | **`7,376`** | **`100.0000%`** |

*(Full-repo Tier-1 ratio is `54 / 7,376 = 0.7321%`, reported solely for transparency and never substituted for the stricter `0.9411%` project-owned ratio.)*

### 1.3 Per-Module Tier-1, Tier-2 & Vendored LOC Breakdown

Populated directly from `artifacts/trust_boundary_report.json["per_file"]`:

| Module Path | Stratum | Code LOC | Role |
| :--- | :--- | :---: | :--- |
| `lean/NatsCodeCert/Spec/SecuritySpec.lean` | Stratum 1 (Tier-1 Spec) | `54` | Behavioral security invariants `SpecN01`–`SpecN12` |
| `lean/NatsCodeCert/Spec/OcspListener.lean` | Stratum 2 (Tier-2 Model) | `166` | Pillar I: MQTT OCSP scope, `canTLSMap`, OCSP serial binding |
| `lean/NatsCodeCert/Spec/AuthCallout.lean` | Stratum 2 (Tier-2 Model) | `186` | Pillar II: `PING`-first, `auth_users`, scoped `ProxyRequired`, two-stage `AllowedConnectionTypes`, fail-closed `Src` CIDR, callout deny `TransSys` |
| `lean/NatsCodeCert/Spec/LeafnodeIsolation.lean` | Stratum 2 (Tier-2 Model) | `87` | Pillar III: Hub leafnode clone heap `TransSys`, `$JS.ACK.` exemption removal |
| `lean/NatsCodeCert/Spec/RoutePool.lean` | Stratum 2 (Tier-2 Model) | `71` | Pillar IV: Non-pooled cluster `addRoute` `RoutePoolIdx` bounds check |
| `lean/Vendor/ConstellationCoreSingle.lean` | Stratum 5 (Vendored Canon) | `1,638` | Verbatim `ConstellationCore.Protocol` (`TransSys`, `Reachable`, `inv_holds_all_reachable`) |

---

## 2. Exact Reconciliation: `scripts/trust_audit.py` vs. `rc trust-audit boundary`

| Metric | `scripts/trust_audit.py boundary` | `rc trust-audit boundary` | Exact Delta & Cause |
| :--- | :---: | :---: | :--- |
| Lean files scanned (excl. `neg/`) | `52` (`3,995` LOC) | `52` (`3,995` LOC) | **`0` LOC delta** (`54 + 510 + 1,793 + 1,638 = 3,995`) |
| Python files scanned | `6` (`1,245` LOC) | `6` (`1,210` LOC) | **`+35` LOC** (triple-quoted Python docstring lines counted by `trust_audit.py` and stripped by `rc`) |
| Go files scanned (`harness/` + `patches/`) | `2` (`2,136` LOC) | `0` (`0` LOC) | **`+2` files / `+2,136` LOC** (`rc` default scanner covers Lean/Python/Rust/C; `scripts/trust_audit.py` adds a string-literal-aware Go lexer) |
| Total LOC scanned | `7,376` (5-strata) / `5,738` (4-strata) | `5,205` | **`5,205 + 35 + 2,136 = 7,376`** (exact reconciliation) |
| Lean `sorry` / `axiom` / `native_decide` | `0` | `0` | Exact match |
| Go `"unsafe"` / `//go:linkname` / `import "C"` | `0` | N/A | Enforced by string-literal-aware Go scanner in `scripts/trust_audit.py` |
| Verdict | `PASS_TRUST_BOUNDARY` (`0.9411% <= 5.0%`) | `PASS_BOUNDARY_WITHIN_BUDGET` (`beta_audit = 0.0`) | Both PASS |

---

## 3. Hard-Negative Scanner Self-Tests (`7/7` PASS)

`python -m scripts.trust_audit self-test --pretty` enforces seven adversarial negative tests:

1. `reject_unsafe_after_slash_star_string_literal`: confirms `const s = "/*"\nimport "unsafe"` is never masked by a naive block-comment regex.
2. `reject_go_linkname_and_cgo`: catches `//go:linkname` directives and `import "C"` statements.
3. `reject_compact_go_unsafe_and_cgo_import`: catches compact `import("unsafe")` and tab-separated `import\t"C"` forms.
4. `reject_lean_sorry_after_string_literal`: confirms `"https://nats.io/--"` never masks a trailing `private axiom` or `sorry`.
5. `FAIL_SILENT_PASS_MIRAGE`: confirms a verifier returning `exit_code == 0` on an injected bug fails closed.
6. `reject_compile_error_mirage`: confirms Go `[build failed]` compiler errors never pass as caught vulnerabilities (`FAIL_COMPILE_ERROR_NOT_WITNESS`).
7. `anti_goodhart_vendor_excluded`: constructs a synthetic repo with `20/120` (`16.67% > 5.0%`) project-owned Tier-1 LOC plus a `2,000`-LOC vendored file (diluting full-repo ratio to `0.94%`), confirming `compute_boundary` still **fails closed** (`passed = false`).

---

## 4. Axiom Ceiling, Palomar Replay & Epistemic Controls

- **Lean 4.37.0 Axiom Lock (`lean/VerifyAxioms.lean`):** `87/87` project-owned theorems verified strictly `<= {propext}` (`64` zero-axiom `[]`, `23` `[propext]`-only; `0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`, `0` `Lean.ofReduceBool`, `0` `grind`).
- **Palomar Multi-Kernel Replay (`lean/Challenge.lean`):** `25` headline theorems (`12` advisory soundness theorems, unified master soundness, and `12` historical disproofs) replayed across `5/5` independent kernels (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`; `lean4lean` skipped due to v4.37.0 `.olean` header incompatibility).
- **Negative Controls (`lean/neg/`):** `12/12` lowercase `neg_*.lean` files (covering every advisory `N01–N12`) genuinely fail kernel elaboration (`rc = 1`, `decide` falsification) on the pre-fix buggy models.
- **Anti-Goodhart Surrogate-to-Anchor Floor & Epistemic Null:** Every Lean Tier-2 prediction is empirically bound to live `nats-server v2.15.4` Go execution across `n = 144 >= 120` golden vectors (`pearson_r = 1.000000 >= 0.85`, `0` mismatches, zero U-curve divergence) and `n = 12` CVE-reintroduction cases (`pearson_r = 1.000000 >= 0.85`). No statistical promotion claim is asserted on any sample with `n < 5`.

---

## 5. Modeling Boundaries & Explicit Assumptions

1. **Specification-to-Code Correspondence:** Formal proofs establish invariants over Pure-`Init` Lean `4.37.0` Tier-2 models of the `12` targeted `package server` subsystems. Semantic alignment to live Go `nats-server v2.15.4` is empirically anchored—not compiler-extracted—via (a) `144/144` live Dual-Layer Go golden-vector parity (`CGO_ENABLED=0`), and (b) `12/12` surgical reverse-patch `TemporaryDirectory()` CVE-reintroduction tests proving every advisory hunk is actively exercised and caught.
2. **Go Runtime & Standard Library TCB:** Execution parity assumes soundness of the Go `1.27.4` compiler (`CGO_ENABLED=0`), Go standard library cryptography (`crypto/tls`, `crypto/ecdsa`, `crypto/x509`), `golang.org/x/crypto/ocsp`, and `github.com/nats-io/jwt/v2`.
3. **Network & Concurrency Scope:** Layer 1A and Layer 1B tests execute against live in-process `nats-server` instances over loopback TCP (`127.0.0.1`) and direct `package server` unit invocations. Interleaving races outside the modeled state transitions (e.g., OS kernel TCP stack bugs, hardware faults, or unaudited JetStream storage layers) are outside the verified claim boundary.
4. **IPv4 CIDR Model (`N08`):** The Lean Tier-2 `Cidr4` model formalizes exact 32-bit IPv4 prefix arithmetic (`0..32`, assuming canonical 32-bit `Nat` addresses `< 2^32`) and fails closed on any CIDR entry with `prefixLen > 32` to match Go `server/jwt.go:validateSrc` (`net.ParseCIDR`). Live Go parity drives `validateSrc` directly across IPv4 CIDR vectors; IPv6 CIDR parsing delegates to Go stdlib `net.ParseCIDR`.
5. **Defensive Offline Audit Boundary:** `artifacts/live_audit_report.json` covers the `12` pinned upstream files and sister call sites for the `N01–N12` vulnerability classes (`0` unpatched defects found in scope); absence of findings within the audited scope does not certify the entire `nats-server` codebase bug-free.
