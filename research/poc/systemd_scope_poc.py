#!/usr/bin/env python3
"""Phase 1B PoC: systemd --user --scope --slice=app.slice and cgroup.events (POC-01, POC-03)."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _read_cgroup_relpath(pid: int) -> str | None:
    try:
        for line in Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8").splitlines():
            if line.startswith("0::"):
                return line[3:].strip()
    except OSError:
        pass
    return None


def _read_cgroup_populated(relpath: str) -> str | None:
    p = Path("/sys/fs/cgroup") / relpath.lstrip("/") / "cgroup.events"
    try:
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.startswith("populated "):
                return line.split()[1]
    except OSError:
        return None
    return None


def run_systemd_scope_poc() -> dict:
    probe = subprocess.run(
        ["systemd-run", "--user", "--scope", "--slice=app.slice", "--", "true"],
        capture_output=True,
        text=True,
    )
    if probe.returncode != 0:
        return {
            "suite": "systemd_scope_poc",
            "status": "BLOCKED",
            "reason": "systemd-run --user unavailable in current environment",
            "probe_rc": probe.returncode,
            "probe_stderr": probe.stderr.strip(),
            "pocs": {
                "POC-01": {"status": "PARTIAL", "systemd_user_scope": "BLOCKED"},
                "POC-03": {"status": "PARTIAL", "cgroup_events": "BLOCKED"},
            },
        }

    with tempfile.TemporaryDirectory(prefix="dpissoff_sd_") as tmp:
        tmp_path = Path(tmp)
        info_a = tmp_path / "scope_a.json"
        unit_a = f"dpissoff-poc-a-{secrets.token_hex(4)}.scope"
        unit_b = f"dpissoff-poc-b-{secrets.token_hex(4)}.scope"

        # Script A: spawns a forked child that outlives parent briefly, writes both PIDs
        script_a = (
            "import json, os, pathlib, subprocess, sys, time\n"
            "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(2.5)'])\n"
            "pathlib.Path(sys.argv[1]).write_text(json.dumps({'parent': os.getpid(), 'child': c.pid}))\n"
            "time.sleep(0.4)\n"
        )
        proc_a = subprocess.Popen(
            [
                "systemd-run", "--user", "--scope", "--slice=app.slice",
                f"--unit={unit_a}", "--", sys.executable, "-c", script_a, str(info_a),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )

        # Independent Scope B
        proc_b = subprocess.Popen(
            [
                "systemd-run", "--user", "--scope", "--slice=app.slice",
                f"--unit={unit_b}", "--", sys.executable, "-c", "import time; time.sleep(3.5)",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )

        try:
            deadline = time.monotonic() + 5.0
            while not info_a.exists() and time.monotonic() < deadline:
                time.sleep(0.05)

            if not info_a.exists():
                return {
                    "suite": "systemd_scope_poc",
                    "status": "FAIL",
                    "reason": "scope A did not write PID metadata",
                    "stderr_a": proc_a.stderr.read() if proc_a.stderr else "",
                }

            pids = json.loads(info_a.read_text(encoding="utf-8"))
            p_pid, c_pid = pids["parent"], pids["child"]
            cg_p = _read_cgroup_relpath(p_pid)
            cg_c = _read_cgroup_relpath(c_pid)

            in_app_slice = bool(cg_p and f"/app.slice/{unit_a}" in cg_p)
            child_same_scope = cg_p == cg_c and cg_p is not None
            pop_while_alive = _read_cgroup_populated(cg_p) if cg_p else None

            # Wait for scope A parent+child to exit naturally
            proc_a.wait(timeout=6.0)
            time.sleep(0.2)
            pop_after_exit = _read_cgroup_populated(cg_p) if cg_p else None

            # Verify independent scope B is still active after A finished
            scope_b_still_running = proc_b.poll() is None

            # Stop scope B cleanly
            subprocess.run(["systemctl", "--user", "stop", unit_b], capture_output=True)
            proc_b.wait(timeout=5.0)

            passed = (
                in_app_slice
                and child_same_scope
                and pop_while_alive == "1"
                and (pop_after_exit == "0" or pop_after_exit is None)  # systemd may auto-collect empty scope
                and scope_b_still_running
            )
            return {
                "suite": "systemd_scope_poc",
                "status": "PASS" if passed else "FAIL",
                "checks": {
                    "in_app_slice": in_app_slice,
                    "child_inherited_same_scope": child_same_scope,
                    "populated_while_alive": pop_while_alive,
                    "populated_after_exit_or_collected": pop_after_exit if pop_after_exit is not None else "collected",
                    "independent_scope_b_unaffected": scope_b_still_running,
                    "cgroup_depth_levels": len([x for x in (cg_p or "").split("/") if x]),
                },
                "pocs": {
                    "POC-01": {"status": "PASS" if (in_app_slice and child_same_scope) else "FAIL"},
                    "POC-03": {"status": "PASS" if passed else "FAIL"},
                },
            }
        finally:
            for u, p in ((unit_a, proc_a), (unit_b, proc_b)):
                if p.poll() is None:
                    subprocess.run(["systemctl", "--user", "stop", u], capture_output=True)
                    try:
                        p.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()


def main() -> int:
    out = run_systemd_scope_poc()
    res_path = Path(__file__).resolve().parent.parent / "results" / "systemd_scope_poc.json"
    res_path.parent.mkdir(parents=True, exist_ok=True)
    res_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
