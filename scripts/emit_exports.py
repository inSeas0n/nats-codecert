#!/usr/bin/env python3
"""Emit canonical Go-aware HF bug-injection export and isolated Go Harbor 1.3 seeds for NatsCodeCert.

Fail-closed embargo gate: emits 0 rows in artifacts/hf_bug_injection_export.json whenever
auto_embargo_latched == True in artifacts/live_audit_report.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


def build_exports(repo_root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    audit = json.loads((repo_root / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))
    spec = json.loads((repo_root / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    reintro = json.loads((repo_root / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))

    embargoed = bool(audit.get("auto_embargo_latched", True))
    verdicts_by_id = {c["case_id"]: c["verdict"] for c in reintro.get("cases", [])}

    rows: list[dict[str, Any]] = []
    if not embargoed:
        for case in spec["cases"]:
            patch_rel = case["patch"]
            patch_path = repo_root / patch_rel
            patch_bytes = patch_path.read_bytes().replace(b"\r\n", b"\n")
            patch_sha = hashlib.sha256(patch_bytes).hexdigest()
            assert patch_sha == case["patch_sha256"], f"Patch SHA mismatch for {case['case_id']}"
            status = verdicts_by_id.get(case["case_id"], "UNKNOWN")
            assert status == "PASS_BUG_CAUGHT", f"Case {case['case_id']} not PASS_BUG_CAUGHT: {status}"
            rows.append({
                "id": f"nats_codecert_{case['bug_id'].lower()}",
                "case_id": case["case_id"],
                "bug_id": case["bug_id"],
                "advisory_id": case["advisory_id"],
                "severity": case["severity"],
                "cvss": case["cvss"],
                "cwe": case["cwe"],
                "category": "historical_cve",
                "bug_class": "historical_cve",
                "language": "go",
                "domain": "go_distributed_messaging",
                "pillar": case["pillar"],
                "upstream_repo": "https://github.com/nats-io/nats-server",
                "upstream_tag": "v2.15.4",
                "upstream_commit": "0045630c9d65e23d6173642b071d4c5d78d0de87",
                "upstream_fix_commit": case["upstream_fix_commit"],
                "first_fixed_tag": case["first_fixed_tag"],
                "target_files": case["target_files"],
                "patch": patch_rel,
                "patch_sha256": patch_sha,
                "patch_diff": patch_bytes.decode("utf-8"),
                "lean_file": case["lean_disproof_file"],
                "lean_disproof_theorem": case["lean_disproof_theorem"],
                "witness_token": case["expected_tokens"][0],
                "cve_reintro_status": status,
                "license": "MIT",
                "embargo_status": "clear_public_patched_upstream",
                "summary": case["summary"],
            })

    hf_export = {
        "schema_version": "1.0.0",
        "repo": "nats-codecert",
        "language": "go",
        "domain": "go_distributed_messaging",
        "bug_class": "historical_cve",
        "upstream_repo": "https://github.com/nats-io/nats-server",
        "upstream_tag": "v2.15.4",
        "upstream_commit": "0045630c9d65e23d6173642b071d4c5d78d0de87",
        "auto_embargo_latched": embargoed,
        "embargo_status": "auto_embargoed_coordinated_disclosure" if embargoed else "clear_public_patched_upstream",
        "license": "MIT",
        "row_count": len(rows),
        "rows": rows,
    }

    # 4 strictly isolated, non-overlapping Go Harbor 1.3 benchmark seeds (0 overlap with N01-N12!)
    public_advisories = {c["advisory_id"] for c in spec["cases"]}
    public_files = {f for c in spec["cases"] for f in c["target_files"]}

    seeds: list[dict[str, Any]] = [
        {
            "seed_id": "harbor_go_nats_seed_01_sublist_wildcard",
            "harbor_schema_version": "1.3",
            "language": "go",
            "domain": "go_distributed_messaging",
            "subsystem": "subject_sublist_wildcard_matching",
            "upstream_repo": "https://github.com/nats-io/nats-server",
            "upstream_tag": "v2.15.4",
            "target_files": ["server/sublist.go"],
            "disjoint_from_public_hf_export": True,
            "objective": "Prove subject wildcard (* and >) matching determinism and cache equivalence between sublist tree traversal and linear match in Pure-Init Lean 4.37.0 with live Go parity.",
            "verification_contract": {
                "lean_axioms_max": ["propext"],
                "go_cgo_enabled": 0,
                "min_golden_vectors": 40,
            },
        },
        {
            "seed_id": "harbor_go_nats_seed_02_raft_quorum_election",
            "harbor_schema_version": "1.3",
            "language": "go",
            "domain": "go_distributed_messaging",
            "subsystem": "jetstream_raft_election_safety",
            "upstream_repo": "https://github.com/nats-io/nats-server",
            "upstream_tag": "v2.15.4",
            "target_files": ["server/raft.go"],
            "disjoint_from_public_hf_export": True,
            "objective": "Prove single-leader-per-term election safety and log-term anti-rollback monotonicity for JetStream Raft groups by instantiating ConstellationCore.Protocol.quorum_intersection.",
            "verification_contract": {
                "lean_axioms_max": ["propext"],
                "go_cgo_enabled": 0,
                "min_golden_vectors": 40,
            },
        },
        {
            "seed_id": "harbor_go_nats_seed_03_stream_retention_limits",
            "harbor_schema_version": "1.3",
            "language": "go",
            "domain": "go_distributed_messaging",
            "subsystem": "jetstream_stream_retention_bounds",
            "upstream_repo": "https://github.com/nats-io/nats-server",
            "upstream_tag": "v2.15.4",
            "target_files": ["server/stream.go"],
            "disjoint_from_public_hf_export": True,
            "objective": "Prove JetStream LimitsPolicy eviction monotonicity (MaxMsgs, MaxBytes, MaxMsgsPerSubject) and non-negative sequence floor preservation under concurrent discards.",
            "verification_contract": {
                "lean_axioms_max": ["propext"],
                "go_cgo_enabled": 0,
                "min_golden_vectors": 40,
            },
        },
        {
            "seed_id": "harbor_go_nats_seed_04_subject_transform_bijection",
            "harbor_schema_version": "1.3",
            "language": "go",
            "domain": "go_distributed_messaging",
            "subsystem": "subject_mapping_token_transforms",
            "upstream_repo": "https://github.com/nats-io/nats-server",
            "upstream_tag": "v2.15.4",
            "target_files": ["server/subject_transform.go"],
            "disjoint_from_public_hf_export": True,
            "objective": "Prove token-capture index bounds safety and subject-validity preservation across subject transform rules (partition, split, wildcard substitution) without out-of-range panics.",
            "verification_contract": {
                "lean_axioms_max": ["propext"],
                "go_cgo_enabled": 0,
                "min_golden_vectors": 40,
            },
        },
    ]

    # Assert strict zero overlap on both IDs and target files!
    for s in seeds:
        assert s["seed_id"] not in public_advisories
        assert set(s["target_files"]).isdisjoint(public_files), f"Seed {s['seed_id']} overlaps public target_files!"

    bench_seeds = {
        "schema_version": "1.3",
        "format": "kaggle_harbor_v1_3_seed_pack",
        "repo": "nats-codecert",
        "language": "go",
        "domain": "go_distributed_messaging",
        "isolated_from_public_hf_export": True,
        "overlap_with_hf_export_count": 0,
        "seed_count": len(seeds),
        "seeds": seeds,
    }
    return hf_export, bench_seeds


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Emit HF bug-injection export and isolated Go Harbor 1.3 seeds")
    parser.add_argument("repo_root", nargs="?", default=".")
    args = parser.parse_args(argv[1:])

    repo_root = Path(args.repo_root).resolve()
    hf_export, bench_seeds = build_exports(repo_root)
    (repo_root / "artifacts" / "hf_bug_injection_export.json").write_text(
        json.dumps(hf_export, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    (repo_root / "artifacts" / "codecert_bench_seeds.json").write_text(
        json.dumps(bench_seeds, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"Wrote artifacts/hf_bug_injection_export.json ({hf_export['row_count']} rows, embargoed={hf_export['auto_embargo_latched']})")
    print(f"Wrote artifacts/codecert_bench_seeds.json ({bench_seeds['seed_count']} isolated Harbor 1.3 seeds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
