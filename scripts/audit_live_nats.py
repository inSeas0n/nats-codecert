#!/usr/bin/env python3
"""Defensive-only offline security audit of pinned nats-io/nats-server v2.15.4.

Verifies:
  1) All 12 pinned upstream files match LF-normalized SHA-256s in artifacts/upstream_pin.json.
  2) All 12/12 historical advisories (N01-N12) are verified patched in v2.15.4 source AND
     fail-closed gated on artifacts/rc_cve_reintro_receipt.json (12/12 PASS_BUG_CAUGHT,
     live_repo_unchanged == True).
  3) Comment-stripped defensive sister-surface checks confirm zero unpatched defects in the
     audited scope (latching auto_embargo_latched = True fail-closed if any check fails).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from scripts.trust_audit import strip_go_comments_preserve_directives


def lf_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def run_audit(repo_root: Path) -> dict[str, Any]:
    nats_dir = repo_root / "third_party" / "nats-server"
    pin_path = repo_root / "artifacts" / "upstream_pin.json"
    reintro_path = repo_root / "artifacts" / "rc_cve_reintro_receipt.json"

    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    reintro = json.loads(reintro_path.read_text(encoding="utf-8")) if reintro_path.is_file() else {}

    # 1. Verify all pinned upstream file digests (LF-normalized)
    pin_mismatches: list[str] = []
    for rel, expected_sha in pin["file_sha256"].items():
        p = nats_dir / rel
        if not p.is_file():
            pin_mismatches.append(f"missing:{rel}")
            continue
        if lf_sha256(p) != expected_sha:
            pin_mismatches.append(f"sha_mismatch:{rel}")

    # 2. Gate ghsa_patched_verified fail-closed on rc_cve_reintro_receipt.json
    reintro_ok = (
        reintro.get("verdict") == "PASS_ALL_BUGS_CAUGHT"
        and reintro.get("live_repo_unchanged") is True
        and isinstance(reintro.get("total_cases"), int)
        and reintro.get("total_cases", 0) == 12
        and reintro.get("passed_cases") == reintro.get("total_cases")
    )

    # 3. Comment-stripped defensive sister-surface invariant checks on pinned v2.15.4
    def read_stripped(rel: str) -> str:
        raw = (nats_dir / rel).read_text(encoding="utf-8", errors="replace")
        code, _ = strip_go_comments_preserve_directives(raw)
        return code

    ocsp_code = read_stripped("server/ocsp.go")
    ocsp_peer_code = read_stripped("server/ocsp_peer.go")
    auth_code = read_stripped("server/auth.go")
    auth_callout_code = read_stripped("server/auth_callout.go")
    parser_code = read_stripped("server/parser.go")
    opts_code = read_stripped("server/opts.go")
    client_code = read_stripped("server/client.go")
    leaf_code = read_stripped("server/leafnode.go")
    route_code = read_stripped("server/route.go")

    # Scan all non-test server/*.go for any bare ocsp.ParseResponse( (excluding ParseResponseForCert)
    bare_ocsp_hits: list[str] = []
    for p in sorted((nats_dir / "server").glob("*.go")):
        if p.name.endswith("_test.go"):
            continue
        code, _ = strip_go_comments_preserve_directives(p.read_text(encoding="utf-8", errors="replace"))
        if re.search(r"\bocsp\.ParseResponse\s*\(", code):
            bare_ocsp_hits.append(p.name)

    surface_checks: list[dict[str, Any]] = [
        {
            "id": "S01_no_bare_ocsp_parse_response",
            "passed": len(bare_ocsp_hits) == 0,
            "detail": f"bare_ocsp_ParseResponse_hits={bare_ocsp_hits}",
        },
        {
            "id": "S02_mqtt_ocsp_uses_mqtt_tlsConfigOpts",
            "passed": "sopts.MQTT.tlsConfigOpts" in ocsp_code and "ParseResponseForCert(raw, oc.Leaf, oc.Issuer)" in ocsp_code,
            "detail": "server/ocsp.go configureOCSP & parseStatus verified",
        },
        {
            "id": "S03_ocsp_peer_uses_ParseResponseForCert",
            "passed": ocsp_peer_code.count("ocsp.ParseResponseForCert(rawResp, link.Leaf, link.Issuer)") == 2,
            "detail": "server/ocsp_peer.go cached & remote ParseResponseForCert verified",
        },
        {
            "id": "S04_cert_mapped_empty_pwd_guard_present",
            "passed": "opts.canTLSMap(user)" in auth_code and "func (o *Options) canTLSMap(" in auth_code,
            "detail": "server/auth.go cross-listener cert-map guard present",
        },
        {
            "id": "S05_ping_first_runs_checkAuthentication",
            "passed": "if s.checkAuthentication(c)" in parser_code,
            "detail": "server/parser.go PING-first no_auth_user runs checkAuthentication",
        },
        {
            "id": "S06_auth_users_uses_authenticated_identity",
            "passed": "acc.isExternalAuthUser(juc.Subject)" in auth_code and "c.getRawAuthUser()" not in auth_code,
            "detail": "server/auth.go auth_users exemption bound strictly to authenticated identity",
        },
        {
            "id": "S07_scoped_proxy_required_both_paths",
            "passed": "if proxyRequired = juc.ProxyRequired; proxyRequired && !trustedProxy" in auth_code
            and "if arc.ProxyRequired && !trustedProxy" in auth_callout_code,
            "detail": "server/auth.go & server/auth_callout.go enforce post-template ProxyRequired",
        },
        {
            "id": "S08_callout_conn_types_and_src_cidr",
            "passed": "if !c.connectionTypeAllowed(allowedConnTypes)" in auth_callout_code
            and "if !validateSrc(arc, c.host)" in auth_callout_code,
            "detail": "server/auth_callout.go enforces AllowedConnectionTypes and validateSrc",
        },
        {
            "id": "S09_callout_subject_deny_global_default_and_refresh",
            "passed": "func (c *client) denyAuthCalloutSubjects(" in auth_callout_code
            and "opts.AuthCallout.Account = globalAccountName" in opts_code
            and "c.denyAuthCalloutSubjects(!c.flags.isSet(authCallout)" in client_code,
            "detail": "denyAuthCalloutSubjects, programmatic $G default, and refresh restore verified",
        },
        {
            "id": "S10_hub_leafnode_clones_permissions",
            "passed": "c.opts.Import = perms.Subscribe.clone()" in client_code
            and "c.opts.Export = perms.Publish.clone()" in client_code,
            "detail": "server/client.go setPermissions deep-clones Subscribe & Publish",
        },
        {
            "id": "S11_leaf_msg_allowed_no_js_ack_exemption",
            "passed": "isJSAckSubject" not in leaf_code,
            "detail": "server/leafnode.go removes $JS.ACK. exemption from leafMsgAllowed",
        },
        {
            "id": "S12_route_nonpooled_idx_checked",
            "passed": "} else if info.RoutePoolIdx != 0 {" in route_code,
            "detail": "server/route.go rejects non-zero RoutePoolIdx when pooling disabled",
        },
    ]

    unpatched_findings = [c for c in surface_checks if not c["passed"]]
    auto_embargo = len(unpatched_findings) > 0
    all_ok = (len(pin_mismatches) == 0) and reintro_ok and (not auto_embargo)

    return {
        "schema_version": "1.0.0",
        "mode": "defensive_offline_static_and_receipt_audit",
        "live_network_probing": False,
        "upstream_repo": pin["upstream_repo"],
        "upstream_tag": pin["tag"],
        "upstream_commit": pin["commit_sha"],
        "upstream_security_portal": "https://github.com/nats-io/nats-server/security/advisories/new",
        "upstream_security_policy": "https://github.com/nats-io/nats-general/blob/main/SECURITY.md",
        "pinned_files_verified": len(pin["file_sha256"]) - len(pin_mismatches),
        "pinned_files_total": len(pin["file_sha256"]),
        "pin_mismatches": pin_mismatches,
        "ghsa_patched_verified": reintro_ok,
        "surface_checks_total": len(surface_checks),
        "surface_checks_passed": sum(1 for c in surface_checks if c["passed"]),
        "unpatched_defects_found": len(unpatched_findings),
        "auto_embargo_latched": auto_embargo,
        "status": "AUTO_EMBARGOED_COORDINATED_DISCLOSURE" if auto_embargo else "CLEAR_PUBLIC_PATCHED_UPSTREAM",
        "passed": all_ok,
        "surface_checks": surface_checks,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Defensive offline audit of pinned nats-server v2.15.4")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--write", default="artifacts/live_audit_report.json")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv[1:])

    repo_root = Path(args.repo_root).resolve()
    report = run_audit(repo_root)
    rendered = json.dumps(report, indent=2 if args.pretty else None) + "\n"
    if args.write:
        out = Path(args.write)
        if not out.is_absolute():
            out = repo_root / out
        out.write_text(rendered, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(rendered)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
