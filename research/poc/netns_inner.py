#!/usr/bin/env python3
"""Standalone helper executed inside isolated `unshare --user --map-root-user --net`.

Brings up loopback inside the isolated network namespace, optionally captures
local loopback packets with tcpdump, runs POC-05/POC-10/POC-11, and prints a
single JSON summary to stdout.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

POC_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(POC_DIR))

from proxy_isolation import run_poc_05  # noqa: E402
from tcp_protocol import run_poc_10, run_poc_11  # noqa: E402


async def _run_inner_pocs() -> tuple[dict, dict, dict]:
    p5 = await run_poc_05()
    p10 = await run_poc_10()
    p11 = await run_poc_11()
    return p5, p10, p11


def _count_pcap_packets(pcap_path: Path, tcpdump_bin: str) -> int:
    if not pcap_path.exists() or pcap_path.stat().st_size <= 24:
        return 0
    proc = subprocess.run(
        [tcpdump_bin, "-r", str(pcap_path), "-nn"],
        capture_output=True,
        text=True,
        timeout=5,
    )
    if proc.returncode != 0:
        return 0
    return len([line for line in proc.stdout.splitlines() if line.strip()])


def main() -> int:
    lo_res = subprocess.run(["ip", "link", "set", "lo", "up"], capture_output=True, text=True)
    lo_up = lo_res.returncode == 0
    lo_err = lo_res.stderr.strip()

    tcpdump_bin = shutil.which("tcpdump")
    td_proc: subprocess.Popen[str] | None = None
    td_status = "unavailable" if tcpdump_bin is None else "not_started"
    td_rc = 127 if tcpdump_bin is None else None
    td_packets = 0
    td_stderr = ""

    with tempfile.TemporaryDirectory(prefix="dpissoff_netns_pcap_") as tmp_dir:
        pcap_path = Path(tmp_dir) / "lo_capture.pcap"

        if tcpdump_bin is not None and lo_up:
            td_proc = subprocess.Popen(
                [tcpdump_bin, "-i", "lo", "-c", "4", "-w", str(pcap_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            time.sleep(0.25)

        p5, p10, p11 = asyncio.run(_run_inner_pocs())

        if td_proc is not None:
            try:
                _, td_err = td_proc.communicate(timeout=4.0)
                td_rc = td_proc.returncode
                td_stderr = td_err.strip()
                if td_rc == 0:
                    td_packets = _count_pcap_packets(pcap_path, tcpdump_bin)
                    td_status = "captured" if td_packets > 0 else "empty"
                else:
                    td_status = "error"
            except subprocess.TimeoutExpired:
                td_proc.terminate()
                try:
                    _, td_err = td_proc.communicate(timeout=2.0)
                except subprocess.TimeoutExpired:
                    td_proc.kill()
                    _, td_err = td_proc.communicate()
                td_rc = 124
                td_status = "timeout"
                td_stderr = td_err.strip()

    payload = {
        "lo_up": lo_up,
        "lo_err": lo_err,
        "poc05_status": p5.get("status"),
        "poc05_checks": p5.get("checks", {}),
        "poc10": p10.get("status"),
        "poc11": p11.get("status"),
        "tcpdump_available": tcpdump_bin is not None,
        "tcpdump_status": td_status,
        "tcpdump_rc": td_rc,
        "tcpdump_packets_captured": td_packets,
        "tcpdump_stderr": td_stderr,
    }
    print(json.dumps(payload))
    return 0 if lo_up else 1


if __name__ == "__main__":
    raise SystemExit(main())
