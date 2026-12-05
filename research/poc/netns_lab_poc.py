#!/usr/bin/env python3
"""Phase 1B PoC: Isolated unprivileged userns+netns lab validation (POC-05, POC-17)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path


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

    # Inside isolated netns: bring up lo, run 3-app selectivity & TCP semantics, and probe tcpdump on lo
    poc_dir = Path(__file__).resolve().parent
    inner_py = f"""
import asyncio, json, subprocess, sys
sys.path.insert(0, {str(poc_dir)!r})
from proxy_isolation import run_poc_05
from tcp_protocol import run_poc_10, run_poc_11

async def main():
    p5 = await run_poc_05()
    p10 = await run_poc_10()
    p11 = await run_poc_11()
    print(json.dumps({{"poc05_checks": p5["checks"], "poc10": p10["status"], "poc11": p11["status"]}}))

asyncio.run(main())
"""
    has_tcpdump = shutil.which("tcpdump") is not None
    shell_cmd = (
        "ip link set lo up && "
        + (
            "timeout 6 tcpdump -i lo -c 4 -w /tmp/dpissoff_netns_test.pcap >/dev/null 2>&1 & "
            "TDPID=$!; sleep 0.2; "
            if has_tcpdump
            else ""
        )
        + f"{sys.executable} -c {json.dumps(inner_py)}; "
        "RC=$?; "
        + ("wait $TDPID 2>/dev/null; TDCAP=$?; rm -f /tmp/dpissoff_netns_test.pcap; " if has_tcpdump else "TDCAP=127; ")
        + "echo \"TDCAP=$TDCAP\"; exit $RC"
    )
    run_res = subprocess.run(
        ["unshare", "--user", "--map-root-user", "--net", "bash", "-c", shell_cmd],
        capture_output=True,
        text=True,
        timeout=30,
    )
    lines = [l for l in run_res.stdout.splitlines() if l.strip()]
    tdcap_rc = None
    inner_data = {}
    for l in lines:
        if l.startswith("TDCAP="):
            tdcap_rc = int(l.split("=", 1)[1])
        elif l.startswith("{"):
            inner_data = json.loads(l)

    passed = (
        run_res.returncode == 0
        and inner_data.get("poc10") == "PASS"
        and inner_data.get("poc11") == "PASS"
        and inner_data.get("poc05_checks", {}).get("app_b_unselected_direct_and_unaffected") is True
    )
    return {
        "suite": "netns_lab_poc",
        "status": "PASS" if passed else "FAIL",
        "checks": {
            "unshare_user_net_ok": True,
            "lo_up_and_isolated": run_res.returncode == 0,
            "inner_selectivity_and_tcp": inner_data,
            "tcpdump_available": has_tcpdump,
            "tcpdump_in_userns_rc": tdcap_rc,
        },
        "stderr": run_res.stderr.strip(),
        "pocs": {
            "POC-05": {"status": "PASS" if passed else "FAIL"},
            "POC-17": {"status": "PASS" if (passed and tdcap_rc == 0) else "PARTIAL"},
        },
    }


def main() -> int:
    out = run_netns_lab_poc()
    res_path = Path(__file__).resolve().parent.parent / "results" / "netns_lab_poc.json"
    res_path.parent.mkdir(parents=True, exist_ok=True)
    res_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
