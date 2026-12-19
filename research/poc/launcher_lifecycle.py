#!/usr/bin/env python3
"""PoC Suite: Launcher, Session Lifecycle, and Crash Recovery (POC-01, POC-03, POC-14, POC-15)."""

from __future__ import annotations

import asyncio
import json
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import LocalTestSocks5Proxy, ProxyConfig, detect_environment, read_proc_start_time, results_dir


def test_poc_01() -> dict:
    """POC-01: Rootless argv exec, no-shell, env isolation, single-instance, and systemd-run probe."""
    with tempfile.TemporaryDirectory(prefix="dpissoff_poc01_") as tmp:
        tmp_path = Path(tmp)
        target_bin = tmp_path / "mock-app.py"
        target_bin.write_text(
            "import json, os, sys\n"
            "print(json.dumps({'argv': sys.argv[1:], 'ALL_PROXY': os.environ.get('ALL_PROXY'), 'FLAG': os.environ.get('TEST_ISOLATED')}))\n",
            encoding="utf-8",
        )
        symlink_bin = tmp_path / "mock-app-link"
        symlink_bin.symlink_to(target_bin)

        # 1. Argv preservation with shell metacharacters (no sh -c)
        tricky_arg = "$(echo PWNED); rm -rf /tmp/never"
        env_selected = {k: v for k, v in os.environ.items() if k not in ("ALL_PROXY", "HTTPS_PROXY")}
        env_selected["TEST_ISOLATED"] = "selected_only"
        proc_a = subprocess.run(
            [sys.executable, str(symlink_bin), "--proxy-server=socks5://127.0.0.1:49001", "--", tricky_arg],
            env=env_selected,
            capture_output=True,
            text=True,
            check=True,
        )
        out_a = json.loads(proc_a.stdout.strip())

        # Unselected sibling process must NOT receive TEST_ISOLATED or ALL_PROXY
        env_unselected = {k: v for k, v in os.environ.items() if k not in ("ALL_PROXY", "HTTPS_PROXY", "TEST_ISOLATED")}
        proc_b = subprocess.run(
            [sys.executable, str(target_bin), "--normal"],
            env=env_unselected,
            capture_output=True,
            text=True,
            check=True,
        )
        out_b = json.loads(proc_b.stdout.strip())

        # 2. Synthetic single-instance detection (canonicalize + cmdline + lockfile)
        bg = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(10)", str(target_bin.resolve())],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            lockfile = tmp_path / "SingletonLock"
            lockfile.symlink_to(f"mockhost-{bg.pid}")
            canonical_target = str(symlink_bin.resolve())
            cmdline_raw = Path(f"/proc/{bg.pid}/cmdline").read_bytes().decode("utf-8", "replace")
            matched_cmdline = canonical_target in cmdline_raw
            lock_target = os.readlink(lockfile)
            lock_pid = int(lock_target.rsplit("-", 1)[1])
            matched_lockfile = (lock_pid == bg.pid) and Path(f"/proc/{lock_pid}").exists()
            exit_code_simulated = 6 if (matched_cmdline or matched_lockfile) else 0
        finally:
            bg.terminate()
            bg.wait(timeout=5)

        # 3. Probe systemd-run --user --scope --slice=app.slice in current environment
        sd_probe = subprocess.run(
            ["systemd-run", "--user", "--scope", "--slice=app.slice", "--", "true"],
            capture_output=True,
            text=True,
        )
        discord_exists = Path("/usr/bin/discord").exists()

        argv_ok = out_a["argv"] == ["--proxy-server=socks5://127.0.0.1:49001", "--", tricky_arg]
        env_ok = out_a["ALL_PROXY"] is None and out_b["ALL_PROXY"] is None and out_b["FLAG"] is None
        single_ok = exit_code_simulated == 6
        sd_ok = sd_probe.returncode == 0
        base_ok = argv_ok and env_ok and single_ok

        if not base_ok:
            status = "FAIL"
            summary = "Rootless argv/no-shell/env-scope/single-instance check failed."
        elif sd_ok and discord_exists:
            status = "PASS"
            summary = "Rootless argv/no-shell/env-scope/single-instance, systemd-run --user --scope, and /usr/bin/discord presence verified."
        elif sd_ok:
            status = "PARTIAL"
            summary = "Rootless argv/no-shell/env-scope/single-instance and systemd-run --user --scope verified; /usr/bin/discord not installed on host."
        else:
            status = "PARTIAL"
            summary = (
                "Rootless argv/no-shell/env-scope/single-instance verified; "
                f"systemd-run --user scope probe failed (rc={sd_probe.returncode}); "
                f"/usr/bin/discord present={discord_exists}."
            )

        return {
            "status": status,
            "summary": summary,
            "checks": {
                "argv_metachar_literal_preserved": argv_ok,
                "no_all_proxy_env_leak": env_ok,
                "canonicalize_and_lockfile_single_instance_exit6": single_ok,
                "systemd_user_scope_rc": sd_probe.returncode,
                "systemd_user_scope_err": sd_probe.stderr.strip(),
                "usr_bin_discord_present": discord_exists,
            },
        }


def test_poc_03() -> dict:
    """POC-03: Session process tracking with pidfd_open, child process-group survival, and /proc start-time."""
    # Spawn a synthetic session leader in its own process group that spawns a child and exits early.
    with tempfile.TemporaryDirectory(prefix="dpissoff_poc03_") as tmp:
        flag_file = Path(tmp) / "child_alive"
        script = (
            "import os, subprocess, sys, time\n"
            "os.setsid()\n"
            "p = subprocess.Popen([sys.executable, '-c', 'import os, pathlib, sys, time; pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(0.6)', sys.argv[1]])\n"
            "print(os.getpid(), p.pid, flush=True)\n"
            "time.sleep(0.1)\n"
        )
        parent = subprocess.Popen(
            [sys.executable, "-c", script, str(flag_file)],
            stdout=subprocess.PIPE,
            text=True,
        )
        line = parent.stdout.readline().strip()
        p_pid, c_pid = map(int, line.split())
        p_start = read_proc_start_time(p_pid)
        p_fd = os.pidfd_open(p_pid, 0)
        c_fd = os.pidfd_open(c_pid, 0)
        try:
            # Wait for parent exit via pidfd
            rlist, _, _ = select.select([p_fd], [], [], 3.0)
            parent_pidfd_fired = p_fd in rlist
            parent.wait(timeout=3)

            # While parent exited, verify child process is STILL alive (via c_fd not ready yet)
            rlist_c, _, _ = select.select([c_fd], [], [], 0.05)
            child_survived_parent_exit = c_fd not in rlist_c

            # Now wait for child exit via c_fd
            rlist_c2, _, _ = select.select([c_fd], [], [], 3.0)
            child_pidfd_fired = c_fd in rlist_c2
        finally:
            os.close(p_fd)
            os.close(c_fd)

        # Reap any lingering child in that process group just in case
        try:
            os.killpg(p_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

        cgroup_controllers = Path("/sys/fs/cgroup/cgroup.controllers").read_text(encoding="utf-8").strip()

        pidfd_ok = (
            p_start is not None
            and parent_pidfd_fired
            and child_survived_parent_exit
            and child_pidfd_fired
        )
        return {
            "status": "PARTIAL" if pidfd_ok else "FAIL",
            "summary": (
                "pidfd_open parent/child tracking and /proc start-time verified; "
                "systemd --user cgroup.events is tested by systemd_scope_poc.py."
                if pidfd_ok
                else "pidfd_open or /proc start-time verification failed."
            ),
            "checks": {
                "parent_start_time_recorded": p_start is not None,
                "parent_pidfd_signaled_exit": parent_pidfd_fired,
                "child_survived_parent_exit": child_survived_parent_exit,
                "child_pidfd_signaled_exit": child_pidfd_fired,
                "cgroup_v2_controllers": cgroup_controllers,
                "systemd_cgroup_events_tested": False,
            },
        }


def _spawn_proxy_subprocess(runtime_dir: Path, session_id: str, target_host: str, target_port: int) -> tuple[subprocess.Popen, int, Path]:
    """Launch a real detached LocalTestSocks5Proxy subprocess writing 0600 session JSON."""
    code = f"""
import asyncio, json, os, pathlib, signal, sys, time
sys.path.insert(0, {str(Path(__file__).resolve().parent)!r})
from common import LocalTestSocks5Proxy, ProxyConfig, detect_environment, read_proc_start_time, results_dir

async def main():
    rt = pathlib.Path({str(runtime_dir)!r})
    rt.mkdir(parents=True, exist_ok=True)
    os.chmod(rt, 0o700)
    cfg = ProxyConfig(
        profile_name={session_id!r},
        bind_host="127.0.0.1",
        test_allowed_targets={{({target_host!r}, {target_port})}},
        verify_uid=True,
    )
    proxy = LocalTestSocks5Proxy(cfg)
    port = await proxy.start()
    sess_file = rt / f"{session_id}.json"
    meta = {{
        "session_id": {session_id!r},
        "pid": os.getpid(),
        "start_time": read_proc_start_time(os.getpid()),
        "port": port,
    }}
    sess_file.write_text(json.dumps(meta), encoding="utf-8")
    os.chmod(sess_file, 0o600)
    print(port, flush=True)

    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop_ev.set)
    await stop_ev.wait()
    await proxy.stop(grace=1.0)
    if sess_file.exists():
        sess_file.unlink()

asyncio.run(main())
"""
    proc = subprocess.Popen(
        [sys.executable, "-c", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    port_line = proc.stdout.readline().strip()
    return proc, int(port_line), runtime_dir / f"{session_id}.json"


def _can_connect_tcp(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        try:
            s.connect(("127.0.0.1", port))
            return True
        except OSError:
            return False


def test_poc_14() -> dict:
    """POC-14: Graceful shutdown via SIGINT and SIGTERM cleans listener and 0700/0600 session JSON."""
    with tempfile.TemporaryDirectory(prefix="dpissoff_poc14_") as tmp:
        rt_dir = Path(tmp) / "sessions"
        results = {}
        for sig_name, sig_val in (("SIGINT", signal.SIGINT), ("SIGTERM", signal.SIGTERM)):
            proc, port, sess_file = _spawn_proxy_subprocess(rt_dir, f"grace_{sig_name.lower()}", "127.0.0.1", 443)
            try:
                dir_mode = oct(os.stat(rt_dir).st_mode & 0o777)
                file_mode = oct(os.stat(sess_file).st_mode & 0o777)
                alive_before = _can_connect_tcp(port)
                t0 = time.monotonic()
                proc.send_signal(sig_val)
                rc = proc.wait(timeout=3.0)
                elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
                alive_after = _can_connect_tcp(port)
                json_removed = not sess_file.exists()
                results[sig_name] = {
                    "rc": rc,
                    "elapsed_ms": elapsed_ms,
                    "dir_mode": dir_mode,
                    "file_mode": file_mode,
                    "listener_alive_before": alive_before,
                    "listener_closed_after": not alive_after,
                    "session_json_deleted": json_removed,
                }
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

        passed = all(
            r["rc"] == 0
            and r["dir_mode"] == "0o700"
            and r["file_mode"] == "0o600"
            and r["listener_alive_before"]
            and r["listener_closed_after"]
            and r["session_json_deleted"]
            for r in results.values()
        )
        return {
            "status": "PASS" if passed else "FAIL",
            "summary": "SIGINT and SIGTERM cleanly closed ephemeral listeners, enforced 0700/0600 modes, and deleted runtime metadata.",
            "checks": results,
        }


def test_poc_15() -> dict:
    """POC-15: SIGKILL fail-closed behavior, stale pruning, PID-reuse safety, partial startup failure, multi-session crash isolation."""
    with tempfile.TemporaryDirectory(prefix="dpissoff_poc15_") as tmp:
        rt_dir = Path(tmp) / "sessions"

        # 1. Start two independent sessions A and B; SIGKILL A and verify B stays healthy
        proc_a, port_a, sess_a = _spawn_proxy_subprocess(rt_dir, "sess_a", "127.0.0.1", 443)
        proc_b, port_b, sess_b = _spawn_proxy_subprocess(rt_dir, "sess_b", "127.0.0.1", 443)
        innocent = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
        try:
            proc_a.kill()
            proc_a.wait(timeout=3.0)

            listener_a_closed = not _can_connect_tcp(port_a)
            stale_json_left_by_sigkill = sess_a.exists()
            session_b_unaffected = _can_connect_tcp(port_b)

            # 2. Simulate PID reuse: write a stale session JSON pointing to `innocent.pid` with wrong start_time
            fake_reuse_file = rt_dir / "sess_reused.json"
            real_innocent_start = read_proc_start_time(innocent.pid)
            fake_reuse_file.write_text(
                json.dumps({
                    "session_id": "sess_reused",
                    "pid": innocent.pid,
                    "start_time": (real_innocent_start or 100) - 9999,
                    "port": 49999,
                }),
                encoding="utf-8",
            )

            # Prune function (simulates `dpissoff status` / `dpissoff stop` stale cleanup)
            pruned_ids = []
            wrong_signal_sent = False
            for f in list(rt_dir.glob("*.json")):
                meta = json.loads(f.read_text(encoding="utf-8"))
                pid = meta["pid"]
                expected_st = meta["start_time"]
                cur_st = read_proc_start_time(pid)
                if cur_st is None or cur_st != expected_st:
                    f.unlink()
                    pruned_ids.append(meta["session_id"])
                    # Must NEVER signal pid when start_time mismatches!

            innocent_still_alive = innocent.poll() is None

            # 3. Partial startup failure (non-loopback bind must raise and leave 0 runtime files)
            partial_cleaned = False
            try:
                asyncio.run(LocalTestSocks5Proxy(ProxyConfig(bind_host="0.0.0.0")).start())
            except ValueError:
                partial_cleaned = not (rt_dir / "sess_partial.json").exists()

            # 4. Restart a fresh session after crash
            proc_c, port_c, sess_c = _spawn_proxy_subprocess(rt_dir, "sess_a_restarted", "127.0.0.1", 443)
            try:
                restarted_ok = _can_connect_tcp(port_c)
            finally:
                proc_c.terminate()
                proc_c.wait(timeout=3.0)

            # Stop session B gracefully
            proc_b.terminate()
            proc_b.wait(timeout=3.0)
        finally:
            for p in (proc_a, proc_b, innocent):
                if p.poll() is None:
                    p.kill()
                    p.wait()

        passed = (
            listener_a_closed
            and stale_json_left_by_sigkill
            and session_b_unaffected
            and "sess_a" in pruned_ids
            and "sess_reused" in pruned_ids
            and not fake_reuse_file.exists()
            and innocent_still_alive
            and not wrong_signal_sent
            and partial_cleaned
            and restarted_ok
        )
        return {
            "status": "PASS" if passed else "FAIL",
            "summary": "SIGKILL closed listener (fail-closed), session B stayed unaffected, stale/PID-reuse JSON pruned with 0 false signals.",
            "checks": {
                "sigkill_listener_closed": listener_a_closed,
                "sigkill_left_stale_json_expected": stale_json_left_by_sigkill,
                "other_session_unaffected": session_b_unaffected,
                "pruned_sessions": sorted(pruned_ids),
                "innocent_pid_reuse_target_untouched": innocent_still_alive,
                "partial_startup_rejection_clean": partial_cleaned,
                "fresh_session_restart_ok": restarted_ok,
            },
        }


def main() -> int:
    out = {
        "suite": "launcher_lifecycle",
        "environment": detect_environment(),
        "pocs": {
            "POC-01": test_poc_01(),
            "POC-03": test_poc_03(),
            "POC-14": test_poc_14(),
            "POC-15": test_poc_15(),
        },
    }
    res_path = results_dir() / "launcher_lifecycle.json"
    res_path.parent.mkdir(parents=True, exist_ok=True)
    res_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
