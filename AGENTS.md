# NatsCodeCert Agent Guidelines

## Scope & Invariants
- Target: `nats-io/nats-server` tag `v2.15.4` (`0045630c9d65e23d6173642b071d4c5d78d0de87`, Apache-2.0), cloned read-only under gitignored `third_party/nats-server/`.
- Never modify `third_party/nats-server/` in place; run all Go white-box parity and CVE-reintroduction checks in disposable `TemporaryDirectory()` copies (`CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `GOPROXY=off`).
- Keep the Lean 4.37.0 workspace strictly inside `lean/` (`lake_dir = "lean"`, zero repo-root `lean-toolchain`).
- Enforce Pure-`Init` axioms strictly `<= {propext}` (`0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`, `0` `native_decide`, `0` `grind`).
- Keep `lean/Vendor/ConstellationCoreSingle.lean` verbatim unmodified (SHA-256 `b17074225f7f1801c95fa673a6e5383490ef1e4df7ee68d5443efc2cff6737d0`) and excluded from the project-owned 4-strata Tier-1 TCB denominator (`<= 5.0%`).

## Verification Commands
```bash
# 1. Pure-Init Lean 4.37.0 build, axioms, and 144 golden vectors
cd lean && lake build
lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean
lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean

# 2. Dual-Layer Pure-Go parity & 12/12 isolated TempDir CVE-reintro
cd .. && CGO_ENABLED=0 GOTOOLCHAIN=local go test -C harness -v ./...
python -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty

# 3. Dual-TCB audit, offline upstream audit, and Python suite
python -m scripts.trust_audit self-test --pretty
python -m scripts.trust_audit boundary . --pretty
python -m scripts.audit_live_nats . --pretty
python -m pytest tests/ -v && ruff check . && ty check .
```

## Hygiene
- Keep all tracked text files LF-only (`\n`), mark `#!` Python scripts executable (`+x`), and keep `README.md <= 8,192 B` and `llms.txt <= 2,560 B`.
- Never commit workstation paths, temp paths, or unpatched live exploit payloads.
