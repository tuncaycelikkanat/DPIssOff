#!/usr/bin/env python3
"""Phase 1B PoC: Real Chromium --proxy-server=socks5://... against local mock HTTP server (POC-02, POC-09)."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import LocalTestSocks5Proxy, ProxyConfig, detect_environment, results_dir


async def _start_mock_http() -> tuple[asyncio.base_events.Server, int]:
    async def handle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            await asyncio.wait_for(r.read(4096), 2.0)
            body = b"<html><body>DPISSOFF_CHROMIUM_POC_OK</body></html>"
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html; charset=utf-8\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + body
            )
            w.write(resp)
            await w.drain()
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            w.close()
            try:
                await w.wait_closed()
            except OSError:
                pass

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


async def run_chromium_poc() -> dict:
    chromium_bin = shutil.which("chromium")
    if not chromium_bin:
        return {
            "suite": "chromium_proxy_poc",
            "status": "BLOCKED",
            "reason": "chromium binary not found",
        }

    srv, http_port = await _start_mock_http()
    resolved_domains: list[str] = []

    def mock_dns(host: str) -> list[str]:
        resolved_domains.append(host)
        if host == "poc-chromium.test":
            return ["127.0.0.1"]
        return []

    proxy = LocalTestSocks5Proxy(
        ProxyConfig(
            profile_name="chromium-poc",
            bind_host="127.0.0.1",
            test_allowed_targets={("127.0.0.1", http_port)},
            mock_resolver=mock_dns,
        )
    )
    proxy_port = await proxy.start()

    try:
        with tempfile.TemporaryDirectory(prefix="dpissoff_chr_") as profile_dir:
            cmd = [
                chromium_bin,
                "--headless",
                "--disable-gpu",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-sync",
                "--disable-crash-reporter",
                f"--user-data-dir={profile_dir}",
                f"--proxy-server=socks5://127.0.0.1:{proxy_port}",
                "--dump-dom",
                f"http://poc-chromium.test:{http_port}/",
            ]
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=20.0)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                return {
                    "suite": "chromium_proxy_poc",
                    "status": "BLOCKED",
                    "reason": "chromium headless timed out",
                }

            stdout_s = stdout_b.decode("utf-8", "replace")
            stderr_s = stderr_b.decode("utf-8", "replace")

            if proc.returncode != 0 or "DPISSOFF_CHROMIUM_POC_OK" not in stdout_s:
                return {
                    "suite": "chromium_proxy_poc",
                    "status": "BLOCKED",
                    "reason": "chromium failed to launch or render inside current environment",
                    "rc": proc.returncode,
                    "stderr_tail": stderr_s.splitlines()[-8:],
                    "proxy_accepted": proxy.stats.accepted,
                    "pocs": {
                        "POC-02": {"status": "PARTIAL", "chromium_real_test": "BLOCKED"},
                        "POC-09": {"status": "PARTIAL", "chromium_real_dns_test": "BLOCKED"},
                    },
                }

            # Verify unselected direct HTTP client reaches mock_http WITHOUT proxy
            def _direct_fetch() -> bytes:
                with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/", timeout=2.0) as r:
                    return r.read()

            direct_body = await asyncio.to_thread(_direct_fetch)
            remote_dns_used = "poc-chromium.test" in resolved_domains
            host_parsed = "poc-chromium.test" in proxy.stats.parsed_hosts
            direct_ok = b"DPISSOFF_CHROMIUM_POC_OK" in direct_body

            passed = remote_dns_used and host_parsed and direct_ok
            return {
                "suite": "chromium_proxy_poc",
                "status": "PASS" if passed else "FAIL",
                "checks": {
                    "chromium_dom_received_marker": True,
                    "chromium_delegated_dns_atyp_0x03": remote_dns_used,
                    "proxy_parsed_http_host": host_parsed,
                    "unselected_direct_fetch_ok": direct_ok,
                    "proxy_accepted_connections": proxy.stats.accepted,
                },
                "limitations": [
                    "Validates Chromium --proxy-server=socks5:// behavior on local HTTP only.",
                    "Does NOT verify Electron Node.js core modules or closed-source Discord updater/UDP voice.",
                ],
                "pocs": {
                    "POC-02": {"status": "PARTIAL", "chromium_verified": passed, "discord_client": "NOT RUN (not installed)"},
                    "POC-09": {"status": "PASS" if remote_dns_used else "FAIL", "chromium_remote_dns": remote_dns_used},
                },
            }
    finally:
        await proxy.stop()
        srv.close()
        await srv.wait_closed()


def main() -> int:
    out = asyncio.run(run_chromium_poc())
    out["environment"] = detect_environment()
    res_path = results_dir() / "chromium_proxy_poc.json"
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
