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

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import detect_environment, results_dir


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


def _read_cgroup_procs(relpath: str) -> list[int]:
    p = Path("/sys/fs/cgroup") / relpath.lstrip("/") / "cgroup.procs"
    try:
        return [int(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    except (OSError, ValueError):
        return []


def _pid_alive(pid: int) -> bool:
    return Path(f"/proc/{pid}").exists()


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

        # Script A spawns a forked child that outlives parent briefly, then parent exits.
        # systemd-run --scope returns when the parent exits, while the scope remains
        # populated until the surviving child also exits.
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

        # Independent Scope B kept alive longer than Scope A + bounded poll window
        proc_b = subprocess.Popen(
            [
                "systemd-run", "--user", "--scope", "--slice=app.slice",
                f"--unit={unit_b}", "--", sys.executable, "-c", "import time; time.sleep(10.0)",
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
                    "pocs": {
                        "POC-01": {"status": "FAIL"},
                        "POC-03": {"status": "FAIL"},
                    },
                }

            pids = json.loads(info_a.read_text(encoding="utf-8"))
            p_pid, c_pid = pids["parent"], pids["child"]
            cg_p = _read_cgroup_relpath(p_pid)
            cg_c = _read_cgroup_relpath(c_pid)

            in_app_slice = bool(cg_p and f"/app.slice/{unit_a}" in cg_p)
            child_same_scope = cg_p == cg_c and cg_p is not None
            pop_while_alive = _read_cgroup_populated(cg_p) if cg_p else None

            # Wait for scope A main process to exit
            proc_a.wait(timeout=6.0)
            child_alive_after_parent_exit = _pid_alive(c_pid)
            pop_right_after_parent_exit = _read_cgroup_populated(cg_p) if cg_p else None

            # Bounded polling for scope A cgroup.events to transition populated 1 -> 0 or collect
            poll_timeout_s = 6.0
            poll_start = time.monotonic()
            poll_deadline = poll_start + poll_timeout_s
            pop_after_exit = pop_right_after_parent_exit
            while pop_after_exit == "1" and time.monotonic() < poll_deadline:
                time.sleep(0.05)
                pop_after_exit = _read_cgroup_populated(cg_p) if cg_p else None
            cleanup_elapsed_ms = round((time.monotonic() - poll_start) * 1000.0, 2)
            remaining_pids = _read_cgroup_procs(cg_p) if (cg_p and pop_after_exit == "1") else []

            # Verify independent scope B remained active throughout A's lifecycle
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
                    "child_alive_after_parent_exit": child_alive_after_parent_exit,
                    "populated_right_after_parent_exit": pop_right_after_parent_exit if pop_right_after_parent_exit is not None else "collected",
                    "populated_after_exit_or_collected": pop_after_exit if pop_after_exit is not None else "collected",
                    "cleanup_elapsed_ms": cleanup_elapsed_ms,
                    "cleanup_poll_timeout_ms": int(poll_timeout_s * 1000),
                    "remaining_pids_on_timeout": remaining_pids,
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
    out["environment"] = detect_environment()
    res_path = results_dir() / "systemd_scope_poc.json"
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
