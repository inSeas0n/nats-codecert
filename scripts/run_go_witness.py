#!/usr/bin/env python3
"""Run a single NatsCodeCert white-box Go witness test inside an isolated TempDir copy.

Invoked by `rc trust-audit cve-reintro` and `scripts/run_cve_reintro.py`.
Never mutates the live workspace when executed inside a TemporaryDirectory() clone.
Fails closed on Go compile errors so a broken build can never masquerade as a caught bug.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: run_go_witness.py <TestName> [expected_witness_token]", file=sys.stderr)
        return 2
    test_name = argv[1]
    expected_token = argv[2] if len(argv) >= 3 else ""

    repo_root = Path.cwd().resolve()
    wb_src = repo_root / "patches" / "server_codecert_whitebox_test.go"
    nats_dir = repo_root / "third_party" / "nats-server"
    wb_dst = nats_dir / "server" / "server_codecert_whitebox_test.go"

    if not wb_src.is_file() or not (nats_dir / "go.mod").is_file():
        print(f"MISSING_HARNESS_OR_UPSTREAM: wb={wb_src.exists()} nats={nats_dir.exists()}", file=sys.stderr)
        return 2

    shutil.copy2(wb_src, wb_dst)

    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    env["GOTOOLCHAIN"] = "local"
    env["GOPROXY"] = "off"
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["NATS_CODECERT_VECTORS_PATH"] = str(repo_root / "artifacts" / "golden_vectors.json")

    cmd = ["go", "test", "-v", "-count=1", "./server", "-run", f"^{test_name}$"]
    proc = subprocess.run(cmd, cwd=str(nats_dir), env=env, capture_output=True, text=True)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")

    # Guard against compile-error mirage: a build failure must NEVER emit a WITNESS_* token.
    if "[build failed]" in combined or "[setup failed]" in combined:
        print("COMPILE_ERROR_NOT_WITNESS", file=sys.stderr)
        for line in combined.splitlines():
            if "WITNESS_" not in line:
                print(line, file=sys.stderr)
        return 1

    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)

    # Extra check: if test passed cleanly, return 0 (cve-reintro catches silent pass mirage).
    if proc.returncode == 0:
        return 0

    # If a specific witness token was requested and is absent despite non-zero rc, make it obvious.
    if expected_token and expected_token not in combined:
        print(f"MISSING_EXPECTED_TOKEN: {expected_token}", file=sys.stderr)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
