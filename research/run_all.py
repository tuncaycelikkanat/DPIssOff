#!/usr/bin/env python3
"""Master automated runner for DPIssOff Phase 1 PoC suites.

Runs each PoC suite independently so a failure or block in one suite
never halts unrelated experiments.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

SUITES = [
    "launcher_lifecycle.py",
    "proxy_isolation.py",
    "security_access.py",
    "ipv4_ipv6_dns.py",
    "tcp_protocol.py",
    "performance_limits.py",
]


def main() -> int:
    poc_dir = Path(__file__).resolve().parent / "poc"
    results_dir = Path(
        os.environ.get("DPISSOFF_RESULTS_DIR")
        or str(Path(__file__).resolve().parent / "results")
    )
    results_dir.mkdir(parents=True, exist_ok=True)

    summary: dict[str, dict] = {}
    for suite in SUITES:
        script = poc_dir / suite
        if not script.exists():
            summary[suite] = {"status": "NOT RUN", "reason": "script not yet created"}
            continue
        print(f"=== Running {suite} ===")
        proc = subprocess.run(
            [sys.executable, str(script)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        print(proc.stdout.strip())
        if proc.stderr.strip():
            print("STDERR:", proc.stderr.strip())
        out_json = results_dir / f"{script.stem}.json"
        if out_json.exists():
            summary[suite] = json.loads(out_json.read_text(encoding="utf-8"))
        else:
            summary[suite] = {"status": "FAIL", "rc": proc.returncode}

    print("\n=== PoC Suite Overview ===")
    for suite, data in summary.items():
        pocs = data.get("pocs", {})
        if pocs:
            for pid, pinfo in pocs.items():
                print(f"  {pid}: {pinfo.get('status')} — {pinfo.get('summary', '')}")
        else:
            print(f"  {suite}: {data.get('status')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
