#!/usr/bin/env python3
"""PoC Suite: Local Resource Consumption and Performance Limits (POC-13)."""

from __future__ import annotations

import asyncio
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (
    count_fds,
    detect_environment,
    read_rss_kb,
    results_dir,
    socks5_connect,
)


def _read_proc_cpu_ticks(pid: int) -> int:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = raw.rfind(")")
        fields = raw[rparen + 2 :].split()
        # utime (14 -> idx 11), stime (15 -> idx 12)
        return int(fields[11]) + int(fields[12])
    except (OSError, IndexError, ValueError):
        return 0


def _read_proc_threads(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("Threads:"):
                return int(line.split()[1])
    except OSError:
        pass
    return -1


def _spawn_measured_proxy(target_port: int, max_conn: int = 300) -> tuple[subprocess.Popen, int]:
    code = f"""
import asyncio, os, signal, sys
sys.path.insert(0, {str(Path(__file__).resolve().parent)!r})
from common import LocalTestSocks5Proxy, ProxyConfig

async def main():
    cfg = ProxyConfig(
        profile_name="perf",
        bind_host="127.0.0.1",
        max_connections={max_conn},
        peek_timeout=0.05,
        idle_timeout=30.0,
        test_allowed_targets={{("127.0.0.1", {target_port})}},
    )
    proxy = LocalTestSocks5Proxy(cfg)
    port = await proxy.start()
    print(port, flush=True)
    ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, ev.set)
    await ev.wait()
    await proxy.stop(grace=1.0)

asyncio.run(main())
"""
    p = subprocess.Popen(
        [sys.executable, "-c", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    port = int(p.stdout.readline().strip())
    return p, port


async def _start_perf_server() -> tuple[asyncio.base_events.Server, int]:
    async def handle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await r.read(65536)
                if not data:
                    break
                w.write(data)
                await w.drain()
        except OSError:
            pass
        finally:
            w.close()
            try:
                await w.wait_closed()
            except OSError:
                pass

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


async def run_poc_13() -> dict:
    srv, target_port = await _start_perf_server()
    try:
        # 1. Startup & shutdown duration (5 runs)
        startup_ms: list[float] = []
        shutdown_ms: list[float] = []
        for _ in range(5):
            t0 = time.monotonic()
            p, _port = _spawn_measured_proxy(target_port)
            startup_ms.append(round((time.monotonic() - t0) * 1000.0, 2))
            t1 = time.monotonic()
            p.terminate()
            p.wait(timeout=5.0)
            shutdown_ms.append(round((time.monotonic() - t1) * 1000.0, 2))

        # 2. Long-lived proxy for idle, concurrency scaling, latency, throughput, and cleanup
        proxy_proc, proxy_port = _spawn_measured_proxy(target_port, max_conn=260)
        pid = proxy_proc.pid
        try:
            await asyncio.sleep(0.1)
            idle_rss_kb, idle_hwm_kb = read_rss_kb(pid)
            idle_fds = count_fds(pid)
            idle_threads = _read_proc_threads(pid)

            # Idle CPU over 0.3s
            cpu0 = _read_proc_cpu_ticks(pid)
            await asyncio.sleep(0.3)
            cpu1 = _read_proc_cpu_ticks(pid)
            idle_cpu_ticks = cpu1 - cpu0

            # 3. Controlled concurrency scaling: 10, 50, 100, 256 concurrent active connections
            scaling = []
            for n_conn in (10, 50, 100, 256):
                conns = []
                for _ in range(n_conn):
                    rc, r, w = await socks5_connect("127.0.0.1", proxy_port, "127.0.0.1", target_port, timeout=5.0)
                    if rc == 0 and w is not None:
                        w.write(b"PING")
                        await w.drain()
                        await asyncio.wait_for(r.readexactly(4), 3.0)
                        conns.append((r, w))
                await asyncio.sleep(0.05)
                rss_kb, hwm_kb = read_rss_kb(pid)
                fds_now = count_fds(pid)
                threads_now = _read_proc_threads(pid)
                for _r, w in conns:
                    w.close()
                await asyncio.gather(*(w.wait_closed() for _r, w in conns), return_exceptions=True)
                await asyncio.sleep(0.1)
                scaling.append({
                    "concurrent_connections": n_conn,
                    "opened_ok": len(conns),
                    "vm_rss_mib": round(rss_kb / 1024.0, 2),
                    "vm_hwm_mib": round(hwm_kb / 1024.0, 2),
                    "fds": fds_now,
                    "expected_fd_approx": idle_fds + 2 * len(conns),
                    "threads": threads_now,
                })

            fds_after_scaling = count_fds(pid)

            # 4. Connect latency: baseline direct vs proxy (30 runs)
            direct_lat_ms: list[float] = []
            proxy_lat_ms: list[float] = []
            for _ in range(30):
                t0 = time.monotonic()
                dr, dw = await asyncio.open_connection("127.0.0.1", target_port)
                direct_lat_ms.append((time.monotonic() - t0) * 1000.0)
                dw.close()
                await dw.wait_closed()

                t1 = time.monotonic()
                rc, pr, pw = await socks5_connect("127.0.0.1", proxy_port, "127.0.0.1", target_port)
                if rc == 0 and pw is not None:
                    proxy_lat_ms.append((time.monotonic() - t1) * 1000.0)
                    pw.close()
                    await pw.wait_closed()

            direct_lat_sorted = sorted(direct_lat_ms)
            proxy_lat_sorted = sorted(proxy_lat_ms)

            # 5. Local TCP throughput: baseline direct vs proxy (16 MiB x 3 runs)
            payload = b"A" * (16 * 1024 * 1024)
            direct_mbps: list[float] = []
            proxy_mbps: list[float] = []
            proxy_cpu_ticks_active = 0
            for _ in range(3):
                # Direct
                dr, dw = await asyncio.open_connection("127.0.0.1", target_port)
                t0 = time.monotonic()
                async def _send_d():
                    dw.write(payload)
                    await dw.drain()
                    dw.write_eof()
                async def _recv_d():
                    tot = 0
                    while tot < len(payload):
                        c = await dr.read(65536)
                        if not c:
                            break
                        tot += len(c)
                    return tot
                _, got_d = await asyncio.gather(_send_d(), _recv_d())
                dt_d = max(time.monotonic() - t0, 1e-6)
                dw.close()
                await dw.wait_closed()
                direct_mbps.append((got_d * 8.0 / 1e6) / dt_d)

                # Proxy
                c_ticks0 = _read_proc_cpu_ticks(pid)
                rc, pr, pw = await socks5_connect("127.0.0.1", proxy_port, "127.0.0.1", target_port)
                t1 = time.monotonic()
                async def _send_p():
                    pw.write(payload)
                    await pw.drain()
                    pw.write_eof()
                async def _recv_p():
                    tot = 0
                    while tot < len(payload):
                        c = await pr.read(65536)
                        if not c:
                            break
                        tot += len(c)
                    return tot
                _, got_p = await asyncio.gather(_send_p(), _recv_p())
                dt_p = max(time.monotonic() - t1, 1e-6)
                c_ticks1 = _read_proc_cpu_ticks(pid)
                proxy_cpu_ticks_active += max(0, c_ticks1 - c_ticks0)
                pw.close()
                await pw.wait_closed()
                proxy_mbps.append((got_p * 8.0 / 1e6) / dt_p)

            fds_final = count_fds(pid)
        finally:
            proxy_proc.terminate()
            proxy_proc.wait(timeout=5.0)

        ratio_pct = round((statistics.median(proxy_mbps) / statistics.median(direct_mbps)) * 100.0, 2)
        env_info = detect_environment()
        rust_installed = bool(env_info["rust_installed"])
        all_conns_ok = all(item["opened_ok"] == item["concurrent_connections"] for item in scaling)
        limitations = [
            f"Python {env_info['python_version']} asyncio RSS/CPU reflects PoC interpreter overhead, NOT production Rust/Tokio performance.",
        ]
        if rust_installed:
            summary = (
                "Python asyncio PoC concurrency, FD scaling (2*C), latency, throughput, and cleanup measured; "
                "Rust/Tokio OQ-11 RSS and blocking-thread pool limits are measured separately by rust_tokio_bench."
            )
            limitations.append("Rust/Tokio OQ-11 metrics are recorded in rust_tokio_bench.json.")
        else:
            summary = (
                "Python asyncio PoC concurrency, FD scaling (2*C), latency, throughput, and cleanup measured; "
                "rustc/cargo not detected in current environment."
            )
            limitations.append("OQ-11 (Rust Tokio current_thread vs mio RSS and max_blocking_threads(16)) could not run because rustc/cargo are not installed.")

        return {
            "status": "PARTIAL" if all_conns_ok else "FAIL",
            "summary": summary,
            "environment": env_info,
            "measurements": {
                "startup_ms": {
                    "runs": 5,
                    "median": statistics.median(startup_ms),
                    "min": min(startup_ms),
                    "max": max(startup_ms),
                },
                "shutdown_ms": {
                    "runs": 5,
                    "median": statistics.median(shutdown_ms),
                    "min": min(shutdown_ms),
                    "max": max(shutdown_ms),
                },
                "idle": {
                    "vm_rss_mib": round(idle_rss_kb / 1024.0, 2),
                    "vm_hwm_mib": round(idle_hwm_kb / 1024.0, 2),
                    "base_fds": idle_fds,
                    "threads": idle_threads,
                    "idle_cpu_ticks_300ms": idle_cpu_ticks,
                },
                "concurrency_scaling": scaling,
                "fds_after_scaling": fds_after_scaling,
                "fds_final_before_stop": fds_final,
                "connect_latency_ms": {
                    "runs": 30,
                    "baseline_direct_p50": round(statistics.median(direct_lat_sorted), 3),
                    "baseline_direct_p95": round(direct_lat_sorted[int(0.95 * len(direct_lat_sorted)) - 1], 3),
                    "proxy_p50": round(statistics.median(proxy_lat_sorted), 3),
                    "proxy_p95": round(proxy_lat_sorted[int(0.95 * len(proxy_lat_sorted)) - 1], 3),
                },
                "throughput_16mib_mbps": {
                    "runs": 3,
                    "baseline_direct_median": round(statistics.median(direct_mbps), 1),
                    "baseline_direct_min_max": [round(min(direct_mbps), 1), round(max(direct_mbps), 1)],
                    "proxy_median": round(statistics.median(proxy_mbps), 1),
                    "proxy_min_max": [round(min(proxy_mbps), 1), round(max(proxy_mbps), 1)],
                    "proxy_vs_baseline_pct": ratio_pct,
                    "proxy_active_cpu_ticks_total": proxy_cpu_ticks_active,
                },
            },
            "limitations": limitations,
        }
    finally:
        srv.close()
        await srv.wait_closed()


def main() -> int:
    out = {
        "suite": "performance_limits",
        "environment": detect_environment(),
        "pocs": {
            "POC-13": asyncio.run(run_poc_13()),
        },
    }
    res_path = results_dir() / "performance_limits.json"
    res_path.parent.mkdir(parents=True, exist_ok=True)
    res_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
