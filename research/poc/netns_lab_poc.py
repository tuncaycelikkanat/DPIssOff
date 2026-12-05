#!/usr/bin/env python3
"""Phase 1B PoC: Isolated unprivileged userns+netns lab validation (POC-05, POC-17)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import detect_environment, results_dir


def run_netns_lab_poc() -> dict:
    probe = subprocess.run(
        ["unshare", "--user", "--map-root-user", "--net", "true"],
        capture_output=True,
        text=True,
    )
    if probe.returncode != 0:
        return {
            "suite": "netns_lab_poc",
            "status": "BLOCKED",
            "reason": "unshare --user --map-root-user --net blocked in current environment",
            "probe_rc": probe.returncode,
            "probe_stderr": probe.stderr.strip(),
            "pocs": {
                "POC-05": {"status": "PARTIAL", "netns_selectivity": "BLOCKED"},
                "POC-17": {"status": "BLOCKED", "netns_tcp_observation": "BLOCKED"},
            },
        }

    inner_script = Path(__file__).resolve().parent / "netns_inner.py"
    run_res = subprocess.run(
        ["unshare", "--user", "--map-root-user", "--net", "--", sys.executable, str(inner_script)],
        capture_output=True,
        text=True,
        timeout=30,
    )

    inner_data: dict = {}
    parse_error = ""
    json_lines = [line.strip() for line in run_res.stdout.splitlines() if line.strip().startswith("{")]
    if json_lines:
        try:
            inner_data = json.loads(json_lines[-1])
        except json.JSONDecodeError as exc:
            parse_error = str(exc)
    elif run_res.returncode == 0:
        parse_error = "netns_inner.py produced no JSON output"

    p05_checks = inner_data.get("poc05_checks", {}) if isinstance(inner_data, dict) else {}
    lo_up = bool(inner_data.get("lo_up"))
    poc05_passed = (
        run_res.returncode == 0
        and lo_up
        and p05_checks.get("app_a_via_proxy_a") is True
        and p05_checks.get("app_b_unselected_direct_and_unaffected") is True
        and p05_checks.get("app_c_via_proxy_c") is True
        and p05_checks.get("no_global_proxy_env_set") is True
        and inner_data.get("poc10") == "PASS"
        and inner_data.get("poc11") == "PASS"
    )

    td_status = inner_data.get("tcpdump_status")
    td_packets = inner_data.get("tcpdump_packets_captured", 0)
    td_rc = inner_data.get("tcpdump_rc")
    wire_captured = td_status == "captured" and isinstance(td_packets, int) and td_packets > 0

    if poc05_passed and wire_captured:
        poc17_status = "PASS"
    elif poc05_passed and td_status in ("unavailable", "timeout", "error", "empty"):
        poc17_status = "PARTIAL"
    else:
        poc17_status = "FAIL"

    return {
        "suite": "netns_lab_poc",
        "status": "PASS" if poc05_passed else "FAIL",
        "checks": {
            "unshare_user_net_ok": True,
            "inner_rc": run_res.returncode,
            "lo_up_and_isolated": lo_up,
            "inner_selectivity_and_tcp": inner_data,
            "tcpdump_available": bool(inner_data.get("tcpdump_available")),
            "tcpdump_status": td_status,
            "tcpdump_in_userns_rc": td_rc,
            "tcpdump_packets_captured": td_packets,
        },
        "stderr": "\n".join(x for x in (run_res.stderr.strip(), parse_error) if x),
        "pocs": {
            "POC-05": {"status": "PASS" if poc05_passed else "FAIL"},
            "POC-17": {"status": poc17_status},
        },
    }


def main() -> int:
    out = run_netns_lab_poc()
    out["environment"] = detect_environment()
    res_path = results_dir() / "netns_lab_poc.json"
    res_path.parent.mkdir(parents=True, exist_ok=True)
    res_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    status = out.get("status")
    if status == "PASS":
        return 0
    if status == "BLOCKED":
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
