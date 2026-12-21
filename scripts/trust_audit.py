#!/usr/bin/env python3
"""Dual-TCB & Anti-Goodhart Trust-Boundary Auditor for NatsCodeCert (Pure-Go + Pure-Init Lean 4.37.0).

Subcommands:
  boundary   Compute strict 4-strata project-owned TCB (excluding lean/Vendor/) and 5-strata full-repo sum.
  self-test  Run 6 hard-negative falsification tests (incl. FAIL_SILENT_PASS_MIRAGE & anti_goodhart_vendor_excluded).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

VENDOR_REL = "lean/Vendor/ConstellationCoreSingle.lean"
TIER1_REL = "lean/NatsCodeCert/Spec/SecuritySpec.lean"
TIER2_RELS = {
    "lean/NatsCodeCert/Spec/OcspListener.lean",
    "lean/NatsCodeCert/Spec/AuthCallout.lean",
    "lean/NatsCodeCert/Spec/LeafnodeIsolation.lean",
    "lean/NatsCodeCert/Spec/RoutePool.lean",
}

GO_IMPORT_BLOCK_RE = re.compile(r"\bimport\s*\(([^)]*)\)", re.DOTALL)
GO_IMPORT_SINGLE_RE = re.compile(r'\bimport(?:\s+(?:[A-Za-z_]\w*|\.|_))?\s*"([^"]+)"')
GO_QUOTED_PKG_RE = re.compile(r'"([^"]+)"')
GO_LINKNAME_RE = re.compile(r"//\s*go:linkname\b")
LEAN_FORBIDDEN_RE = re.compile(
    r"\b(?:sorry|admit|native_decide|Lean\.ofReduceBool|Lean\.trustCompiler|grind)\b|^\s*(?:(?:private|protected|noncomputable)\s+)*axiom\s+",
    re.MULTILINE,
)


def strip_go_comments_preserve_directives(src: str) -> tuple[str, list[str]]:
    """Lex Go strings ("...", `...`, '...') and comments (//, /* */) without false-masking.

    Returns (comment_stripped_code, go_directives) where `//go:...` directives are captured separately.
    """
    out: list[str] = []
    directives: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        # Double-quoted string literal
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        # Raw backtick string literal (no backslash escapes)
        if ch == "`":
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                i += 1
                if c == "`":
                    break
            continue
        # Rune literal
        if ch == "'":
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == "'":
                    break
            continue
        # Line comment (capture //go:... compiler directives before stripping)
        if ch == "/" and nxt == "/":
            j = src.find("\n", i)
            if j == -1:
                j = n
            comment = src[i:j]
            if comment.startswith("//go:"):
                directives.append(comment)
            i = j
            continue
        # Block comment (non-nested in Go)
        if ch == "/" and nxt == "*":
            end = src.find("*/", i + 2)
            if end == -1:
                break
            # Preserve line breaks for accurate LOC accounting
            newlines = src[i : end + 2].count("\n")
            out.append("\n" * newlines)
            i = end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out), directives


def strip_lean_comments(src: str) -> str:
    """String-literal-aware Lean comment stripper (tracks \"...\" with escapes, nested /- -/, --)."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        # Double-quoted string literal (do NOT track single quotes to preserve primed identifiers k')
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        # Line comment
        if ch == "-" and nxt == "-":
            j = src.find("\n", i)
            if j == -1:
                j = n
            i = j
            continue
        # Nested block comment /- ... -/
        if ch == "/" and nxt == "-":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "-":
                    depth += 1
                    i += 2
                elif src[i] == "-" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def count_python_code_loc(src: str) -> int:
    loc = 0
    for line in src.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        loc += 1
    return loc


def count_nonempty_lines(stripped: str) -> int:
    return sum(1 for line in stripped.splitlines() if line.strip())


def scan_go_source(src: str) -> dict[str, Any]:
    stripped, directives = strip_go_comments_preserve_directives(src)
    loc = count_nonempty_lines(stripped)
    # Blank non-import string literals only? No: keep `"unsafe"` and `"C"` visible for import detection!
    # Check import blocks and single-line imports explicitly on comment-stripped Go code.
    violations: list[str] = []
    for d in directives:
        if GO_LINKNAME_RE.search(d):
            violations.append(f"go_linkname:{d.strip()}")
    # Inspect all grouped `import ( ... )` blocks and single-line `import ["alias"] "pkg"` forms
    imported_pkgs: list[str] = []
    for m in GO_IMPORT_BLOCK_RE.finditer(stripped):
        imported_pkgs.extend(GO_QUOTED_PKG_RE.findall(m.group(1)))
    for m in GO_IMPORT_SINGLE_RE.finditer(stripped):
        imported_pkgs.append(m.group(1))
    for pkg in imported_pkgs:
        if pkg == "unsafe":
            violations.append("go_unsafe_import")
        elif pkg == "C":
            violations.append("go_cgo_import")
    return {"loc": loc, "violations": violations}


def scan_lean_source(src: str) -> dict[str, Any]:
    stripped = strip_lean_comments(src)
    # Blank double-quoted string literal contents before searching for sorry/axiom/native_decide
    blanked = re.sub(r'"(?:\\.|[^"\\])*"', '""', stripped)
    loc = count_nonempty_lines(stripped)
    violations = [m.group(0).strip() for m in LEAN_FORBIDDEN_RE.finditer(blanked)]
    return {"loc": loc, "violations": violations}


def classify_reintro_verdict(exit_code: int, stdout: str, stderr: str, expected_token: str) -> str:
    combined = (stdout or "") + "\n" + (stderr or "")
    if "[build failed]" in combined or "COMPILE_ERROR_NOT_WITNESS" in combined:
        return "FAIL_COMPILE_ERROR_NOT_WITNESS"
    if exit_code == 0:
        return "FAIL_SILENT_PASS_MIRAGE"
    if not expected_token or expected_token not in combined:
        return "FAIL_MISSING_WITNESS_TOKEN"
    return "PASS_BUG_CAUGHT"


def compute_boundary(repo_root: Path, max_tier1_ratio: float = 0.05) -> dict[str, Any]:
    per_file: list[dict[str, Any]] = []
    tier1_loc = 0
    tier2_loc = 0
    disjoint_proof_loc = 0
    safe_host_loc = 0
    vendored_canon_loc = 0
    lean_violations: list[str] = []
    go_violations: list[str] = []

    excluded_dirs = {".git", "third_party", ".lake", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"}

    def is_excluded(rel_parts: tuple[str, ...]) -> bool:
        if any(p in excluded_dirs for p in rel_parts):
            return True
        # Exclude kernel-failing negative control files under lean/neg/
        if len(rel_parts) >= 2 and rel_parts[0] == "lean" and rel_parts[1] == "neg":
            return True
        return False

    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        rel_path = path.relative_to(repo_root)
        if is_excluded(rel_path.parts):
            continue
        rel = rel_path.as_posix()
        ext = path.suffix.lower()

        if ext == ".lean":
            raw = path.read_text(encoding="utf-8")
            res = scan_lean_source(raw)
            loc = res["loc"]
            if rel == VENDOR_REL:
                stratum = "stratum5_vendored_canon"
                vendored_canon_loc += loc
            elif rel == TIER1_REL:
                stratum = "stratum1_tier1_spec"
                tier1_loc += loc
            elif rel in TIER2_RELS:
                stratum = "stratum2_tier2_model"
                tier2_loc += loc
            else:
                stratum = "stratum3_disjoint_proof"
                disjoint_proof_loc += loc
            if res["violations"]:
                lean_violations.extend(f"{rel}:{v}" for v in res["violations"])
            per_file.append({"path": rel, "language": "lean", "stratum": stratum, "loc": loc, "violations": res["violations"]})
        elif ext == ".go":
            raw = path.read_text(encoding="utf-8")
            res = scan_go_source(raw)
            loc = res["loc"]
            safe_host_loc += loc
            if res["violations"]:
                go_violations.extend(f"{rel}:{v}" for v in res["violations"])
            per_file.append({"path": rel, "language": "go", "stratum": "stratum4_safe_host", "loc": loc, "violations": res["violations"]})
        elif ext == ".py":
            raw = path.read_text(encoding="utf-8")
            loc = count_python_code_loc(raw)
            safe_host_loc += loc
            per_file.append({"path": rel, "language": "python", "stratum": "stratum4_safe_host", "loc": loc, "violations": []})

    # Verify vendored ConstellationCoreSingle.lean SHA-256 against pin if present
    vendor_sha_ok = True
    vendor_pin_path = repo_root / "artifacts" / "constellation_core_pin.json"
    vendor_file = repo_root / VENDOR_REL
    if vendor_pin_path.is_file() and vendor_file.is_file():
        pin = json.loads(vendor_pin_path.read_text(encoding="utf-8"))
        actual_sha = hashlib.sha256(vendor_file.read_bytes()).hexdigest()
        vendor_sha_ok = actual_sha == pin.get("sha256")

    # Strict Anti-Goodhart 4-strata project-owned denominator (EXCLUDES vendored canon!)
    project_owned_total_loc = tier1_loc + tier2_loc + disjoint_proof_loc + safe_host_loc
    full_repo_total_loc = project_owned_total_loc + vendored_canon_loc
    verified_lean_project_loc = tier2_loc + disjoint_proof_loc

    tier1_ratio = (tier1_loc / project_owned_total_loc) if project_owned_total_loc > 0 else 1.0
    full_repo_tier1_ratio = (tier1_loc / full_repo_total_loc) if full_repo_total_loc > 0 else 1.0

    passed = (
        tier1_loc > 0
        and project_owned_total_loc > 0
        and tier1_ratio <= max_tier1_ratio
        and len(lean_violations) == 0
        and len(go_violations) == 0
        and vendor_sha_ok
    )

    return {
        "schema_version": "1.0.0",
        "repo_root": ".",
        "passed": passed,
        "verdict": "PASS_TRUST_BOUNDARY" if passed else "FAIL_TRUST_BOUNDARY",
        "max_tier1_ratio": max_tier1_ratio,
        "anti_goodhart_vendor_excluded": True,
        "vendor_sha256_verified": vendor_sha_ok,
        "files_scanned_project_owned": sum(1 for f in per_file if f["stratum"] != "stratum5_vendored_canon"),
        "files_scanned_full_repo": len(per_file),
        "four_strata_project_owned": {
            "stratum1_tier1_spec_loc": tier1_loc,
            "stratum2_tier2_model_loc": tier2_loc,
            "stratum3_disjoint_proof_loc": disjoint_proof_loc,
            "stratum4_safe_host_loc": safe_host_loc,
            "verified_lean_project_loc": verified_lean_project_loc,
            "disjoint_proof_lean_loc": verified_lean_project_loc - tier2_loc,
            "total_project_owned_loc": project_owned_total_loc,
            "tier1_ratio": round(tier1_ratio, 6),
            "tier1_pct": round(tier1_ratio * 100.0, 4),
            "strata_sum_matches_total": (tier1_loc + tier2_loc + disjoint_proof_loc + safe_host_loc) == project_owned_total_loc,
        },
        "five_strata_full_repo": {
            "stratum1_tier1_spec_loc": tier1_loc,
            "stratum2_tier2_model_loc": tier2_loc,
            "stratum3_disjoint_proof_loc": disjoint_proof_loc,
            "stratum4_safe_host_loc": safe_host_loc,
            "stratum5_vendored_canon_loc": vendored_canon_loc,
            "total_full_repo_loc": full_repo_total_loc,
            "tier1_full_repo_ratio": round(full_repo_tier1_ratio, 6),
            "tier1_full_repo_pct": round(full_repo_tier1_ratio * 100.0, 4),
        },
        "lean_violations": lean_violations,
        "go_violations": go_violations,
        "per_file": per_file,
    }


def run_self_test() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    # 1. Hard-negative: Go "/*" string literal must NOT hide downstream import "unsafe"
    go_trick = 'package p\nconst s = "/*"\nimport "unsafe"\nvar _ = unsafe.Sizeof(0)\n'
    res_go = scan_go_source(go_trick)
    checks.append({
        "name": "reject_unsafe_after_slash_star_string_literal",
        "passed": "go_unsafe_import" in res_go["violations"],
        "detail": f"violations={res_go['violations']}",
    })

    # 2. Hard-negative: Go //go:linkname and import "C" must be caught
    go_link = 'package p\nimport "C"\n//go:linkname foo runtime.foo\nfunc foo()\n'
    res_link = scan_go_source(go_link)
    checks.append({
        "name": "reject_go_linkname_and_cgo",
        "passed": "go_cgo_import" in res_link["violations"] and any(v.startswith("go_linkname:") for v in res_link["violations"]),
        "detail": f"violations={res_link['violations']}",
    })

    # 2b. Hard-negative: compact Go import("unsafe") and tab-separated import\t"unsafe"
    go_compact = 'package p\nimport("unsafe")\nimport\t"C"\n'
    res_compact = scan_go_source(go_compact)
    checks.append({
        "name": "reject_compact_go_unsafe_and_cgo_import",
        "passed": "go_unsafe_import" in res_compact["violations"] and "go_cgo_import" in res_compact["violations"],
        "detail": f"violations={res_compact['violations']}",
    })

    # 3. Hard-negative: Lean URL string literal must NOT mask trailing sorry or private axiom
    lean_trick = 'def url := "https://nats.io/--"\nprivate axiom bad : False\ntheorem badt : True := by sorry\n'
    res_lean = scan_lean_source(lean_trick)
    checks.append({
        "name": "reject_lean_sorry_after_string_literal",
        "passed": "sorry" in res_lean["violations"] and any("axiom" in v for v in res_lean["violations"]),
        "detail": f"violations={res_lean['violations']}",
    })

    # 4. Hard-negative: FAIL_SILENT_PASS_MIRAGE on rc == 0
    v_mirage = classify_reintro_verdict(0, "PASS", "", "WITNESS_N01_MQTT_OCSP_SCOPE")
    checks.append({
        "name": "FAIL_SILENT_PASS_MIRAGE",
        "passed": v_mirage == "FAIL_SILENT_PASS_MIRAGE",
        "detail": f"verdict={v_mirage}",
    })

    # 5. Hard-negative: compile error must NOT count as caught vulnerability
    v_compile = classify_reintro_verdict(
        1,
        "FAIL\tgithub.com/nats-io/nats-server/v2/server [build failed]\nWITNESS_N01_MQTT_OCSP_SCOPE",
        "",
        "WITNESS_N01_MQTT_OCSP_SCOPE",
    )
    checks.append({
        "name": "reject_compile_error_mirage",
        "passed": v_compile == "FAIL_COMPILE_ERROR_NOT_WITNESS",
        "detail": f"verdict={v_compile}",
    })

    # 6. Hard-negative: anti_goodhart_vendor_excluded — huge vendored canon cannot rescue Tier-1 > 5.0%
    with tempfile.TemporaryDirectory(prefix="nats_tcb_selftest_") as td:
        tmp = Path(td)
        (tmp / "lean" / "NatsCodeCert" / "Spec").mkdir(parents=True)
        (tmp / "lean" / "NatsCodeCert" / "Proofs").mkdir(parents=True)
        (tmp / "lean" / "Vendor").mkdir(parents=True)
        # 20 LOC Tier-1 vs 100 LOC proofs -> 16.67% > 5.0% project-owned
        (tmp / TIER1_REL).write_text("\n".join(f"def s{i} : Prop := True" for i in range(20)) + "\n", encoding="utf-8", newline="\n")
        (tmp / "lean/NatsCodeCert/Proofs/P.lean").write_text("\n".join(f"theorem t{i} : True := trivial" for i in range(100)) + "\n", encoding="utf-8", newline="\n")
        # Add 2,000 LOC vendored canon (which would dilute naive full-repo ratio to 0.94% <= 5.0%!)
        (tmp / VENDOR_REL).write_text("\n".join(f"def v{i} : Nat := {i}" for i in range(2000)) + "\n", encoding="utf-8", newline="\n")
        rep = compute_boundary(tmp, max_tier1_ratio=0.05)
        anti_ok = (
            rep["passed"] is False
            and rep["four_strata_project_owned"]["tier1_ratio"] > 0.05
            and rep["five_strata_full_repo"]["tier1_full_repo_ratio"] < 0.05
        )
        checks.append({
            "name": "anti_goodhart_vendor_excluded",
            "passed": anti_ok,
            "detail": f"project_ratio={rep['four_strata_project_owned']['tier1_ratio']} full_ratio={rep['five_strata_full_repo']['tier1_full_repo_ratio']} passed={rep['passed']}",
        })

    all_passed = all(c["passed"] for c in checks)
    return {
        "schema_version": "1.0.0",
        "passed": all_passed,
        "verdict": "PASS_SELF_TEST" if all_passed else "FAIL_SELF_TEST",
        "total_checks": len(checks),
        "passed_checks": sum(1 for c in checks if c["passed"]),
        "checks": checks,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="NatsCodeCert Dual-TCB & Anti-Goodhart Auditor")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser("boundary", help="Compute 4-strata project-owned and 5-strata full-repo TCB")
    p_b.add_argument("repo_root", nargs="?", default=".")
    p_b.add_argument("--max-tier1-ratio", type=float, default=0.05)
    p_b.add_argument("--write", type=str, default="")
    p_b.add_argument("--pretty", action="store_true")

    p_st = sub.add_parser("self-test", help="Execute hard-negative scanner & Anti-Goodhart self-tests")
    p_st.add_argument("--pretty", action="store_true")

    args = parser.parse_args(argv[1:])
    if args.cmd == "boundary":
        report = compute_boundary(Path(args.repo_root).resolve(), max_tier1_ratio=args.max_tier1_ratio)
        rendered = json.dumps(report, indent=2 if args.pretty else None) + "\n"
        if args.write:
            Path(args.write).write_text(rendered, encoding="utf-8", newline="\n")
        else:
            sys.stdout.write(rendered)
        return 0 if report["passed"] else 1
    if args.cmd == "self-test":
        report = run_self_test()
        sys.stdout.write(json.dumps(report, indent=2 if args.pretty else None) + "\n")
        return 0 if report["passed"] else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
