#!/usr/bin/env python3
"""End-to-end verification test suite for NatsCodeCert (nats-io/nats-server v2.15.4)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from scripts.trust_audit import compute_boundary, run_self_test

REPO_ROOT = Path(__file__).resolve().parent.parent


def _lf_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def test_upstream_pin_lf_sha256_complete() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert pin["upstream_repo"] == "https://github.com/nats-io/nats-server"
    assert pin["tag"] == "v2.15.4"
    assert pin["commit_sha"] == "0045630c9d65e23d6173642b071d4c5d78d0de87"
    assert pin["license"] == "Apache-2.0"
    assert pin["pinned_files_count"] == 12
    assert len(pin["file_sha256"]) == 12
    assert len(pin["files"]) == 12

    nats_dir = REPO_ROOT / "third_party" / "nats-server"
    if nats_dir.is_dir():
        for rel, expected in pin["file_sha256"].items():
            target = nats_dir / rel
            assert target.is_file(), f"Missing pinned upstream file: {rel}"
            assert _lf_sha256(target) == expected, f"LF SHA-256 mismatch on {rel}"


def test_constellation_core_verbatim_pin() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    vendor = REPO_ROOT / "lean" / "Vendor" / "ConstellationCoreSingle.lean"
    assert vendor.is_file()
    raw = vendor.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    expected = "b17074225f7f1801c95fa673a6e5383490ef1e4df7ee68d5443efc2cff6737d0"
    assert pin["sha256"] == expected
    assert actual == expected
    assert pin["excluded_from_tier1_denominator"] is True


def test_lean_axioms_strictly_propext_only() -> None:
    verify_text = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    info_lines = [line.strip() for line in verify_text.splitlines() if line.strip().startswith("/-- info:")]
    assert len(info_lines) == 87
    zero_ax = [line for line in info_lines if "does not depend on any axioms" in line]
    propext_only = [line for line in info_lines if "depends on axioms: [propext]" in line]
    assert len(zero_ax) == 64
    assert len(propext_only) == 23
    for line in info_lines:
        assert "Classical.choice" not in line
        assert "Quot.sound" not in line
        assert "sorryAx" not in line
        assert "Lean.ofReduceBool" not in line

    challenge_text = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")
    ch_infos = [line.strip() for line in challenge_text.splitlines() if line.strip().startswith("/-- info:")]
    assert len(ch_infos) == 25
    for line in ch_infos:
        assert "Classical.choice" not in line
        assert "Quot.sound" not in line
        assert "sorryAx" not in line


def test_neg_controls_lowercase_ntfs_safe() -> None:
    neg_dir = REPO_ROOT / "lean" / "neg"
    neg_files = sorted(neg_dir.glob("*.lean"))
    assert len(neg_files) == 12
    # Case-sensitive NTFS check: zero uppercase Neg*.lean files
    assert [p.name for p in neg_files if p.name.startswith("Neg")] == []
    assert all(p.name.startswith("neg_") for p in neg_files)

    fy = (REPO_ROOT / "formalization.yaml").read_text(encoding="utf-8")
    assert "lean_pos_files: 52" in fy
    assert "lean_neg_files: 12" in fy


def test_golden_vectors_completeness_and_cross_doc_lock() -> None:
    gv_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    raw = gv_path.read_bytes()
    assert b"\r\n" not in raw
    assert raw.endswith(b"\n") and not raw.endswith(b"\n\n")
    gv = json.loads(raw.decode("utf-8"))
    assert gv["total_vectors"] == 144
    assert len(gv["vectors"]) == 144
    accepts = [v for v in gv["vectors"] if v["expected"] is True]
    rejects = [v for v in gv["vectors"] if v["expected"] is False]
    assert len(accepts) == 72
    assert len(rejects) == 72
    by_adv: dict[str, int] = {}
    for v in gv["vectors"]:
        by_adv[v["advisory"]] = by_adv.get(v["advisory"], 0) + 1
    assert len(by_adv) == 12
    assert all(cnt == 12 for cnt in by_adv.values())

    # Cross-doc count lock across formalization.yaml, README.md, llms.txt, docs/REPORT.md
    for rel in ["formalization.yaml", "README.md", "llms.txt", "docs/REPORT.md"]:
        p = REPO_ROOT / rel
        if p.is_file():
            assert "144" in p.read_text(encoding="utf-8"), f"Missing vector count 144 in {rel}"


def test_trust_audit_dual_tcb_and_self_test() -> None:
    rep = compute_boundary(REPO_ROOT, max_tier1_ratio=0.05)
    assert rep["passed"] is True
    assert rep["anti_goodhart_vendor_excluded"] is True
    assert rep["vendor_sha256_verified"] is True
    assert rep["lean_violations"] == []
    assert rep["go_violations"] == []
    s4 = rep["four_strata_project_owned"]
    assert s4["stratum1_tier1_spec_loc"] > 0
    assert s4["tier1_ratio"] <= 0.05
    assert s4["strata_sum_matches_total"] is True
    assert rep["five_strata_full_repo"]["stratum5_vendored_canon_loc"] > 1000

    st = run_self_test()
    assert st["passed"] is True
    assert st["passed_checks"] == st["total_checks"] >= 7
    names = {c["name"] for c in st["checks"]}
    assert "FAIL_SILENT_PASS_MIRAGE" in names
    assert "anti_goodhart_vendor_excluded" in names
    assert "reject_unsafe_after_slash_star_string_literal" in names
    assert "reject_compact_go_unsafe_and_cgo_import" in names


def test_cve_reintro_spec_and_receipts_12_of_12() -> None:
    spec = json.loads((REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    rc_rec = json.loads((REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))
    go_rec = json.loads((REPO_ROOT / "artifacts" / "go_parity_reintro_receipt.json").read_text(encoding="utf-8"))

    assert len(spec["cases"]) == 12
    assert rc_rec["verdict"] == "PASS_ALL_BUGS_CAUGHT"
    assert rc_rec["passed_cases"] == 12
    assert rc_rec["total_cases"] == 12
    assert rc_rec["live_repo_unchanged"] is True
    assert rc_rec["repo_root"] == "."

    assert go_rec["verdict"] == "PASS_DUAL_LAYER_PARITY_AND_REINTRO"
    assert go_rec["live_repo_unchanged"] is True
    assert go_rec["layer1a_blackbox"]["passed"] is True
    assert go_rec["layer1b_whitebox_parity"]["checked_vectors"] == 144
    assert go_rec["layer1b_whitebox_parity"]["mismatches"] == 0
    assert go_rec["layer1b_whitebox_parity"]["pearson_r"] >= 0.85
    assert go_rec["layer2_cve_reintro"]["passed_cases"] == 12
    assert go_rec["layer2_cve_reintro"]["surrogate_anchor_pearson_r"] >= 0.85

    # Single-source equality across spec, patches, witness.json, VerifyAxioms.lean, and rc receipt
    verify_text = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    rc_by_id = {c["case_id"]: c for c in rc_rec["cases"]}
    for case in spec["cases"]:
        cid = case["case_id"]
        patch_path = REPO_ROOT / case["patch"]
        assert patch_path.is_file()
        assert hashlib.sha256(patch_path.read_bytes()).hexdigest() == case["patch_sha256"]
        assert f"#print axioms {case['lean_disproof_theorem']}" in verify_text, (
            f"Missing Lean disproof theorem in VerifyAxioms.lean: {case['lean_disproof_theorem']}"
        )
        wjson = json.loads(
            (REPO_ROOT / "lean" / "NatsCodeCert" / "BugInjection" / "Historical" / case["bug_id"] / "witness.json").read_text(encoding="utf-8")
        )
        assert wjson["case_id"] == cid
        assert wjson["patch_sha256"] == case["patch_sha256"]
        assert wjson["witness_token"] == case["expected_tokens"][0]
        assert wjson["lean_disproof_theorem"] == case["lean_disproof_theorem"]
        assert rc_by_id[cid]["verdict"] == "PASS_BUG_CAUGHT"
        assert case["expected_tokens"][0] in rc_by_id[cid]["matched_tokens"]


def test_live_audit_and_exports_isolation() -> None:
    audit = json.loads((REPO_ROOT / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))
    hf = json.loads((REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    seeds = json.loads((REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))

    assert audit["passed"] is True
    assert audit["live_network_probing"] is False
    assert audit["ghsa_patched_verified"] is True
    assert audit["auto_embargo_latched"] is False
    assert audit["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    assert audit["unpatched_defects_found"] == 0

    assert hf["language"] == "go"
    assert hf["domain"] == "go_distributed_messaging"
    assert hf["bug_class"] == "historical_cve"
    assert hf["row_count"] == 12
    assert len(hf["rows"]) == 12
    hf_advisories = {r["advisory_id"] for r in hf["rows"]}
    hf_files = {f for r in hf["rows"] for f in r["target_files"]}
    for row in hf["rows"]:
        assert row["language"] == "go"
        assert row["domain"] == "go_distributed_messaging"
        assert row["category"] == "historical_cve"
        assert row["cve_reintro_status"] == "PASS_BUG_CAUGHT"
        assert row["license"] == "MIT"
        assert (REPO_ROOT / row["lean_file"]).is_file()
        assert (REPO_ROOT / row["patch"]).is_file()

    assert seeds["schema_version"] == "1.3"
    assert seeds["seed_count"] == 4
    assert len(seeds["seeds"]) == 4
    assert seeds["overlap_with_hf_export_count"] == 0
    for s in seeds["seeds"]:
        assert s["seed_id"] not in hf_advisories
        assert set(s["target_files"]).isdisjoint(hf_files)


def test_palomar_comparator_integrity() -> None:
    comp = json.loads((REPO_ROOT / "comparator.json").read_text(encoding="utf-8"))
    comp_dom = json.loads((REPO_ROOT / "comparator" / "nats.json").read_text(encoding="utf-8"))
    assert comp == comp_dom
    assert "files" not in comp
    assert comp["solution_module"] == "NatsCodeCert"
    assert comp["challenge_module"] == "Challenge"
    assert comp["lake_dir"] == "lean"
    assert comp["permitted_axioms"] == ["propext"]
    assert len(comp["theorems"]) == 25

    # Recompute exact comparator_hash
    h = hashlib.sha256()
    h.update(b"comparator-hash-v1\x00")
    for rel in sorted(["lean/lean-toolchain", "lean/lakefile.toml", "lean/lake-manifest.json"]):
        raw = (REPO_ROOT / rel).read_bytes()
        assert comp["file_sha256"][rel] == hashlib.sha256(raw).hexdigest()
        h.update(rel.encode("utf-8") + b"\x00" + raw + b"\x00")
    assert comp["comparator_hash"] == h.hexdigest()

    rec = comp["paranoid_kernel_receipt"]
    assert rec["lean_check_level"] == "KERNEL_PARANOID"
    assert len(rec["kernels_passed"]) == 5
    assert rec["paranoid_theorems_checked"] == 25


def test_zero_workstation_path_or_codecert_leaks() -> None:
    # Split string literals so this test file itself never triggers git grep leak scans
    win_path_re = re.compile(r"(?:[A-Za-z]:[/\\](?:Us" + r"ers|Anti" + r"gravity)|App" + r"Data[/\\]Local[/\\]Temp)", re.IGNORECASE)
    codecert_re = re.compile(r"\b[a-z0-9_-]+-codecert\b")
    allowed_codecerts = {"nats-codecert"}
    skip_dirs = {".git", "third_party", ".lake", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"}
    text_exts = {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".cff", ".lean", ".go", ".py", ".diff", ".svg"}

    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(REPO_ROOT).parts
        if any(p in skip_dirs for p in rel_parts):
            continue
        if path.suffix.lower() not in text_exts and path.name not in {"LICENSE", ".gitignore", ".gitattributes"}:
            continue
        raw = path.read_bytes()
        assert b"\r\n" not in raw, f"CRLF detected in {path.relative_to(REPO_ROOT).as_posix()}"
        text = raw.decode("utf-8")
        assert not win_path_re.search(text), f"Workstation path leak in {path.relative_to(REPO_ROOT).as_posix()}"
        found_cc = set(codecert_re.findall(text)) - allowed_codecerts
        assert not found_cc, f"Unexpected *-codecert reference {found_cc} in {path.relative_to(REPO_ROOT).as_posix()}"


def test_readme_llms_and_attribution_budgets() -> None:
    readme = REPO_ROOT / "README.md"
    llms = REPO_ROOT / "llms.txt"
    agents = REPO_ROOT / "AGENTS.md"
    if readme.is_file():
        rb = readme.read_bytes()
        assert len(rb) <= 8192, f"README.md exceeds 8,192 B: {len(rb)}"
        rt = rb.decode("utf-8")
        assert "Jordan D. Endres" in rt
        assert "0009-0007-1081-324X" in rt
        assert "not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC" in rt
        assert "<!-- fleet:constellation:start -->" in rt
        assert "<!-- fleet:constellation:end -->" in rt
    if llms.is_file():
        assert len(llms.read_bytes()) <= 2560
    if agents.is_file():
        assert len(agents.read_bytes()) <= 2048
