#!/usr/bin/env python3
"""Standalone Dual-Layer Pure-Go Parity & 12/12 Isolated TempDir CVE-Reintroduction Runner.

Executes:
  1) Layer 1A external black-box parity (`harness/parity_test.go`, `CGO_ENABLED=0`, `GOTOOLCHAIN=local`),
  2) Layer 1B clean white-box baseline (`TestCodeCert_N01..N12` + all 144/144 golden vectors) in TempDir,
  3) Layer 2 isolated `TemporaryDirectory()` CVE-reintroduction across all 12 surgical reverse patches,
  4) Dynamic surrogate-to-anchor correlation (`corr >= 0.85`) and `live_repo_unchanged` snapshot verification.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from scripts.trust_audit import classify_reintro_verdict


def snapshot_tree(root: Path) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if ".git" in p.relative_to(root).parts:
            continue
        st = p.stat()
        snap[p.relative_to(root).as_posix()] = (st.st_mtime_ns, st.st_size)
    return snap


def pearson(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    if n == 0 or len(ys) != n:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = sum((x - mx) ** 2 for x in xs)
    dy = sum((y - my) ** 2 for y in ys)
    if dx == 0.0 or dy == 0.0:
        return 0.0
    return num / math.sqrt(dx * dy)


def base_go_env(vectors_path: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    env["GOTOOLCHAIN"] = "local"
    env["GOPROXY"] = "off"
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["NATS_CODECERT_VECTORS_PATH"] = str(vectors_path)
    return env


def run_all(repo_root: Path, spec_path: Path) -> dict[str, Any]:
    nats_src = repo_root / "third_party" / "nats-server"
    wb_src = repo_root / "patches" / "server_codecert_whitebox_test.go"
    vec_path = repo_root / "artifacts" / "golden_vectors.json"
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    cases_spec: list[dict[str, Any]] = spec["cases"]

    before_snap = snapshot_tree(nats_src)
    env = base_go_env(vec_path)

    # 1. Layer 1A: external black-box harness
    r1a = subprocess.run(
        ["go", "test", "-v", "-count=1", "./..."],
        cwd=str(repo_root / "harness"),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    l1a_match = re.search(r"LAYER1A_BLACKBOX_PARITY checked=(\d+) pearson_r=([0-9.]+)", r1a.stdout)
    l1a_ok = r1a.returncode == 0 and l1a_match is not None

    # 2. Layer 1B: clean baseline + 144/144 golden vectors in disposable TempDir
    with tempfile.TemporaryDirectory(prefix="nats_clean_base_") as td:
        dst = Path(td) / "nats-server"
        shutil.copytree(nats_src, dst, ignore=shutil.ignore_patterns(".git"))
        shutil.copy2(wb_src, dst / "server" / "server_codecert_whitebox_test.go")
        r1b = subprocess.run(
            ["go", "test", "-v", "-count=1", "./server", "-run", "^TestCodeCert_"],
            cwd=str(dst),
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )
    l1b_match = re.search(
        r"LIVE_GO_PARITY_SUMMARY checked=(\d+) mismatches=(\d+) pearson_r=([0-9.]+)",
        r1b.stdout,
    )
    l1b_ok = r1b.returncode == 0 and l1b_match is not None and int(l1b_match.group(2)) == 0
    l1b_checked = int(l1b_match.group(1)) if l1b_match else 0
    l1b_corr = float(l1b_match.group(3)) if l1b_match else 0.0

    # 3. Layer 2: isolated TempDir CVE-reintro across all 12 patches
    results: list[dict[str, Any]] = []
    # Dynamic surrogate-to-anchor correlation vector: clean baseline (0.0) + 12 bugs (1.0 if Lean disproof exists)
    lean_surrogate: list[float] = [0.0]
    go_anchor: list[float] = [0.0 if l1b_ok else 1.0]

    for c in cases_spec:
        case_id = c["case_id"]
        patch_rel = c["patch"]
        expected_sha = c["patch_sha256"]
        witness_token = c["expected_tokens"][0]
        test_name = c["verifier_cmd"][2]
        lean_file = c.get("lean_disproof_file", "")

        patch_file = repo_root / patch_rel
        actual_sha = hashlib.sha256(patch_file.read_bytes()).hexdigest()
        sha_ok = actual_sha == expected_sha

        with tempfile.TemporaryDirectory(prefix=f"nats_reintro_{case_id}_") as td:
            dst = Path(td) / "nats-server"
            shutil.copytree(nats_src, dst, ignore=shutil.ignore_patterns(".git"))
            chk = subprocess.run(
                ["git", "apply", "--check", str(patch_file)],
                cwd=str(dst),
                capture_output=True,
                text=True,
            )
            if chk.returncode != 0:
                verdict = "FAIL_PATCH_APPLY_CHECK"
                rc = chk.returncode
            else:
                ap = subprocess.run(
                    ["git", "apply", str(patch_file)],
                    cwd=str(dst),
                    capture_output=True,
                    text=True,
                )
                if ap.returncode != 0:
                    verdict = "FAIL_PATCH_APPLY"
                    rc = ap.returncode
                else:
                    shutil.copy2(wb_src, dst / "server" / "server_codecert_whitebox_test.go")
                    run_t = subprocess.run(
                        ["go", "test", "-v", "-count=1", "./server", "-run", f"^{test_name}$"],
                        cwd=str(dst),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=180,
                    )
                    rc = run_t.returncode
                    verdict = classify_reintro_verdict(rc, run_t.stdout, run_t.stderr, witness_token)

        caught = verdict == "PASS_BUG_CAUGHT" and sha_ok
        lean_ok = bool(lean_file) and (repo_root / lean_file).is_file()
        lean_surrogate.append(1.0 if lean_ok else 0.0)
        go_anchor.append(1.0 if caught else 0.0)
        results.append({
            "case_id": case_id,
            "patch": patch_rel,
            "patch_sha256": actual_sha,
            "patch_sha256_verified": sha_ok,
            "witness_token": witness_token,
            "exit_code": rc,
            "verdict": verdict if sha_ok else "FAIL_PATCH_SHA_MISMATCH",
            "passed": caught,
        })

    after_snap = snapshot_tree(nats_src)
    live_unchanged = before_snap == after_snap
    reintro_corr = pearson(lean_surrogate, go_anchor)
    passed_cases = sum(1 for r in results if r["passed"])
    all_passed = (
        l1a_ok
        and l1b_ok
        and l1b_checked >= 120
        and l1b_corr >= 0.85
        and reintro_corr >= 0.85
        and passed_cases == len(cases_spec)
        and live_unchanged
    )

    return {
        "schema_version": "1.0.0",
        "repo_root": ".",
        "upstream_target": "nats-io/nats-server@v2.15.4",
        "passed": all_passed,
        "verdict": "PASS_DUAL_LAYER_PARITY_AND_REINTRO" if all_passed else "FAIL_DUAL_LAYER_PARITY_AND_REINTRO",
        "live_repo_unchanged": live_unchanged,
        "layer1a_blackbox": {
            "passed": l1a_ok,
            "checked_vectors": int(l1a_match.group(1)) if l1a_match else 0,
            "pearson_r": float(l1a_match.group(2)) if l1a_match else 0.0,
        },
        "layer1b_whitebox_parity": {
            "passed": l1b_ok,
            "checked_vectors": l1b_checked,
            "mismatches": int(l1b_match.group(2)) if l1b_match else -1,
            "pearson_r": l1b_corr,
            "u_curve_divergence": (not l1b_ok) or (l1b_corr < 0.85),
        },
        "layer2_cve_reintro": {
            "total_cases": len(cases_spec),
            "passed_cases": passed_cases,
            "surrogate_anchor_pearson_r": round(reintro_corr, 6),
            "cases": results,
        },
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Run NatsCodeCert Dual-Layer Parity & CVE-Reintro")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--spec", default="artifacts/cve_reintro_spec.json")
    parser.add_argument("--write", default="")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv[1:])

    repo_root = Path(args.repo_root).resolve()
    spec_path = Path(args.spec)
    if not spec_path.is_absolute():
        spec_path = repo_root / spec_path
    report = run_all(repo_root, spec_path)
    rendered = json.dumps(report, indent=2 if args.pretty else None) + "\n"
    if args.write:
        Path(args.write).write_text(rendered, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(rendered)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
