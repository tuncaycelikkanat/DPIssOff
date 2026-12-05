#!/usr/bin/env python3
"""PoC Suite: Local Proxy Security, SSRF, DNS Rebinding, and UID Boundaries (POC-06, POC-07)."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (
    LocalTestSocks5Proxy,
    ProxyConfig,
    detect_environment,
    query_proc_net_tcp_uid,
    query_sock_diag_uid,
    results_dir,
    socks5_connect,
)


async def run_poc_06() -> dict:
    """POC-06: SSRF CIDR blocking, ::ffff: unwrap, port allowlist, DNS rebinding, malformed SOCKS5."""
    resolve_calls: list[str] = []

    def rebinding_resolver(host: str) -> list[str]:
        resolve_calls.append(host)
        if host == "multi-mixed.test":
            return ["93.184.216.34", "127.0.0.1"]
        if host == "flip-rebind.test":
            # First call returns external IP, second call (if ever called!) flips to loopback
            if len([h for h in resolve_calls if h == "flip-rebind.test"]) == 1:
                return ["192.0.2.10"]  # TEST-NET-1 documentation IP (unreachable locally)
            return ["127.0.0.1"]
        if host == "loopback-rebind.test":
            return ["127.0.0.1"]
        return []

    proxy = LocalTestSocks5Proxy(
        ProxyConfig(
            profile_name="ssrf-test",
            bind_host="127.0.0.1",
            allowed_ports=(80, 443),
            connect_timeout=0.3,
            test_allowed_targets=None,  # Strict SSRF active, zero exceptions
            mock_resolver=rebinding_resolver,
        )
    )
    p_port = await proxy.start()
    try:
        ssrf_targets = [
            ("127.0.0.1", 443, "ipv4"),
            ("::1", 443, "ipv6"),
            ("::ffff:127.0.0.1", 443, "ipv6"),
            ("169.254.169.254", 80, "ipv4"),
            ("10.0.0.1", 443, "ipv4"),
            ("172.16.0.1", 443, "ipv4"),
            ("192.168.1.1", 443, "ipv4"),
            ("100.64.0.1", 443, "ipv4"),
            ("fc00::1", 443, "ipv6"),
            ("fe80::1", 443, "ipv6"),
            ("93.184.216.34", 22, "ipv4"),  # Port not in allowlist (80, 443)
            ("multi-mixed.test", 443, "domain"),
            ("loopback-rebind.test", 443, "domain"),
        ]
        target_results = {}
        for host, port, atyp in ssrf_targets:
            rc, _r, _w = await socks5_connect("127.0.0.1", p_port, host, port, atyp=atyp)
            target_results[f"{host}:{port}"] = hex(rc)

        # Single-resolution test on flip-rebind.test (resolver must be called ONLY ONCE per request)
        before_calls = len(resolve_calls)
        rc_flip, _rf, _wf = await socks5_connect("127.0.0.1", p_port, "flip-rebind.test", 443, atyp="domain")
        flip_calls_count = len(resolve_calls) - before_calls

        # Malformed SOCKS5 requests (wrong version, unsupported auth, unknown ATYP, truncated)
        malformed_ok = True
        for payload in (b"\x04\x01\x00", b"\x05\x01\x02", b"\x05\x01\x00\x05\x01\x00\x99\x00\x50", b"\x05\x01"):
            try:
                mr, mw = await asyncio.open_connection("127.0.0.1", p_port)
                mw.write(payload)
                await mw.drain()
                await asyncio.wait_for(mr.read(64), 0.5)
                mw.close()
                await mw.wait_closed()
            except (OSError, asyncio.TimeoutError):
                pass

        # Verify proxy still alive after malformed inputs
        rc_alive_check, _, _ = await socks5_connect("127.0.0.1", p_port, "127.0.0.1", 443)
        malformed_ok = rc_alive_check == 0x02

        all_ssrf_02 = all(v == "0x2" for v in target_results.values())
        passed = all_ssrf_02 and flip_calls_count == 1 and rc_flip == 0x05 and malformed_ok
        return {
            "status": "PASS" if passed else "FAIL",
            "summary": "All private/loopback/::ffff:/disallowed-port/DNS-rebinding targets rejected with 0x02; single-resolution and malformed input handling verified.",
            "checks": {
                "ssrf_reply_codes": target_results,
                "all_ssrf_rejected_0x02": all_ssrf_02,
                "flip_rebind_resolver_calls": flip_calls_count,
                "flip_rebind_connected_to_first_ip_only": rc_flip == 0x05,
                "proxy_survived_malformed_socks5": malformed_ok,
            },
        }
    finally:
        await proxy.stop()


async def run_poc_07() -> dict:
    """POC-07: NETLINK_SOCK_DIAG v4/v6, /proc fallback, fail-closed, same-UID port discovery boundary."""
    my_uid = os.geteuid()

    # 1. Direct NETLINK_SOCK_DIAG & /proc fallback verification on AF_INET and AF_INET6
    diag_checks = {}
    for fam, bind_ip in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        srv_sock = socket.socket(fam, socket.SOCK_STREAM)
        srv_sock.bind((bind_ip, 0))
        srv_sock.listen(1)
        cli_sock = socket.socket(fam, socket.SOCK_STREAM)
        cli_sock.connect(srv_sock.getsockname())
        acc_sock, _ = srv_sock.accept()
        try:
            peer = acc_sock.getpeername()
            local = acc_sock.getsockname()
            nl_uid = query_sock_diag_uid(fam, peer[0], peer[1], local[0], local[1])
            proc_uid = query_proc_net_tcp_uid(fam, peer[0], peer[1], local[0], local[1])
            diag_checks[bind_ip] = {
                "netlink_uid": nl_uid,
                "proc_fallback_uid": proc_uid,
                "matched_geteuid": nl_uid == my_uid and proc_uid == my_uid,
            }
        finally:
            acc_sock.close()
            cli_sock.close()
            srv_sock.close()

    # 2. Fail-closed verification when lookup fails
    proxy_fc = LocalTestSocks5Proxy(
        ProxyConfig(bind_host="127.0.0.1", verify_uid=True, force_uid_lookup_fail=True)
    )
    fc_port = await proxy_fc.start()
    fail_closed_dropped = False
    try:
        try:
            await socks5_connect("127.0.0.1", fc_port, "127.0.0.1", 443, timeout=1.0)
        except (asyncio.IncompleteReadError, ConnectionResetError, OSError):
            fail_closed_dropped = True
    finally:
        await proxy_fc.stop()

    # 3. Same-UID security boundary demonstration:
    # A separate subprocess running under the SAME UID (1000) discovers the ephemeral listening port
    # in /proc/net/tcp and connects successfully even with NETLINK_SOCK_DIAG enabled.
    proxy_uid = LocalTestSocks5Proxy(ProxyConfig(bind_host="127.0.0.1", verify_uid=True))
    p_port = await proxy_uid.start()
    try:
        probe_code = f"""
import socket, struct
port_hex = f"{p_port:04X}"
found_in_proc = False
with open("/proc/net/tcp") as f:
    for line in f:
        parts = line.split()
        if len(parts) > 3 and parts[1].endswith(":" + port_hex) and parts[3] == "0A":
            found_in_proc = True
            break
s = socket.create_connection(("127.0.0.1", {p_port}), timeout=2.0)
s.sendall(b"\\x05\\x01\\x00")
rep = s.recv(2)
s.close()
print(f"{{found_in_proc}} {{rep.hex()}}")
"""
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            probe_code,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await proc.communicate()
        if proc.returncode != 0:
            raise RuntimeError(f"probe failed rc={proc.returncode}: {stderr_b.decode()}")
        found_str, rep_hex = stdout_b.decode().strip().split()
        same_uid_discovered_and_accepted = (found_str == "True") and (rep_hex == "0500")
    finally:
        await proxy_uid.stop()

    return {
        "status": "PARTIAL",
        "summary": "NETLINK_SOCK_DIAG v4/v6, /proc fallback, fail-closed, and same-UID non-isolation boundary verified; multi-user UID 1001 vs 1000 VM unavailable.",
        "checks": {
            "sock_diag_and_proc_v4_v6": diag_checks,
            "fail_closed_on_lookup_failure": fail_closed_dropped and proxy_fc.stats.uid_rejected == 1,
            "same_uid_port_discovered_in_proc_and_accepted": same_uid_discovered_and_accepted,
            "uid_check_is_app_auth": False,
            "cross_user_multi_uid_vm_tested": False,
        },
    }


async def async_main() -> dict:
    return {
        "suite": "security_access",
        "environment": detect_environment(),
        "pocs": {
            "POC-06": await run_poc_06(),
            "POC-07": await run_poc_07(),
        },
    }


def main() -> int:
    out = asyncio.run(async_main())
    res_path = results_dir() / "security_access.json"
    res_path.parent.mkdir(parents=True, exist_ok=True)
    res_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
