#!/usr/bin/env python3
"""PoC Suite: Local Proxy, Multi-Session, and Application Selectivity (POC-02, POC-04, POC-05)."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (
    LocalTestSocks5Proxy,
    ProxyConfig,
    build_synthetic_client_hello,
    detect_environment,
    results_dir,
    socks5_connect,
)


async def _start_mock_tcp_echo() -> tuple[asyncio.base_events.Server, int, list[tuple[str, int]]]:
    peers: list[tuple[str, int]] = []

    async def handle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        peer = w.get_extra_info("peername")
        if peer:
            peers.append((peer[0], peer[1]))
        try:
            while True:
                data = await r.read(16384)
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
    return srv, srv.sockets[0].getsockname()[1], peers


class _UdpEchoProto(asyncio.DatagramProtocol):
    def __init__(self, seen: list[bytes]) -> None:
        self.seen = seen
        self.transport = None

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        self.seen.append(data)
        if self.transport is not None:
            self.transport.sendto(data, addr)


async def run_poc_02() -> dict:
    """POC-02: Synthetic Chromium-like --proxy-server TCP routing vs proxy-ignoring Node/UDP components."""
    srv, mock_port, _peers = await _start_mock_tcp_echo()
    loop = asyncio.get_running_loop()
    udp_seen: list[bytes] = []
    udp_transport, _ = await loop.create_datagram_endpoint(
        lambda: _UdpEchoProto(udp_seen),
        local_addr=("127.0.0.1", 0),
    )
    udp_port = udp_transport.get_extra_info("sockname")[1]

    proxy = LocalTestSocks5Proxy(
        ProxyConfig(
            profile_name="synthetic-discord",
            bind_host="127.0.0.1",
            test_allowed_targets={("127.0.0.1", mock_port)},
            mock_resolver=lambda host: ["127.0.0.1"],
        )
    )
    p_port = await proxy.start()
    try:
        # 1. Synthetic Chromium stack honors --proxy-server=socks5://127.0.0.1:<p_port>
        rc, r, w = await socks5_connect("127.0.0.1", p_port, "gateway.discord.gg", mock_port, atyp="domain")
        hello = build_synthetic_client_hello("gateway.discord.gg")
        w.write(hello)
        await w.drain()
        echoed = await asyncio.wait_for(r.readexactly(len(hello)), 2.0)
        w.close()
        await w.wait_closed()

        # 2. Synthetic proxy-ignoring Node.js TCP + native UDP components bypass SOCKS5 directly
        dr, dw = await asyncio.open_connection("127.0.0.1", mock_port)
        dw.write(b"NODE_UPDATER_BYPASS")
        await dw.drain()
        direct_tcp_echo = await asyncio.wait_for(dr.readexactly(19), 2.0)
        dw.close()
        await dw.wait_closed()

        usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        usock.setblocking(False)
        try:
            await loop.sock_sendto(usock, b"STUN_MOCK_UDP", ("127.0.0.1", udp_port))
            udp_echo, _ = await asyncio.wait_for(loop.sock_recvfrom(usock, 1024), 1.0)
        finally:
            usock.close()

        checks = {
            "chromium_socks5_rc": rc,
            "chromium_sni_captured_by_proxy": proxy.stats.parsed_sni == ["gateway.discord.gg"],
            "chromium_payload_intact": echoed == hello,
            "proxy_ignoring_node_tcp_bypassed_proxy": direct_tcp_echo == b"NODE_UPDATER_BYPASS" and proxy.stats.accepted == 1,
            "native_udp_bypassed_proxy": udp_echo == b"STUN_MOCK_UDP" and len(udp_seen) == 1,
            "live_discord_tested": False,
        }
        synthetic_ok = (
            rc == 0
            and checks["chromium_sni_captured_by_proxy"]
            and checks["chromium_payload_intact"]
            and checks["proxy_ignoring_node_tcp_bypassed_proxy"]
            and checks["native_udp_bypassed_proxy"]
        )
        return {
            "status": "PARTIAL" if synthetic_ok else "FAIL",
            "summary": (
                "Synthetic Chromium TCP entered SOCKS5 while Node/UDP mocks bypassed directly; real Chromium and Discord client are tested separately."
                if synthetic_ok
                else "Synthetic Chromium/Node/UDP proxy routing check failed."
            ),
            "checks": checks,
        }
    finally:
        await proxy.stop()
        udp_transport.close()
        srv.close()
        await srv.wait_closed()


async def run_poc_04() -> dict:
    """POC-04: Multi-session independent ephemeral proxies, quota, invalid commands, no cross-talk."""
    srv, mock_port, _peers = await _start_mock_tcp_echo()
    proxy_a = LocalTestSocks5Proxy(
        ProxyConfig(
            profile_name="app-a",
            bind_host="127.0.0.1",
            max_connections=2,
            test_allowed_targets={("127.0.0.1", mock_port)},
            mock_resolver=lambda _h: ["127.0.0.1"],
        )
    )
    proxy_c = LocalTestSocks5Proxy(
        ProxyConfig(
            profile_name="app-c",
            bind_host="127.0.0.1",
            max_connections=8,
            test_allowed_targets={("127.0.0.1", mock_port)},
            mock_resolver=lambda _h: ["127.0.0.1"],
        )
    )
    port_a = await proxy_a.start()
    port_c = await proxy_c.start()
    try:
        distinct_ports = port_a != port_c

        # Send App A traffic to proxy_a and App C traffic to proxy_c concurrently
        rc_a, ra, wa = await socks5_connect("127.0.0.1", port_a, "alpha.example.test", mock_port, atyp="domain")
        rc_c, rc_r, wc = await socks5_connect("127.0.0.1", port_c, "gamma.example.test", mock_port, atyp="domain")
        hello_a = build_synthetic_client_hello("alpha.example.test")
        hello_c = build_synthetic_client_hello("gamma.example.test")
        wa.write(hello_a)
        wc.write(hello_c)
        await wa.drain()
        await wc.drain()
        await asyncio.wait_for(ra.readexactly(len(hello_a)), 2.0)
        await asyncio.wait_for(rc_r.readexactly(len(hello_c)), 2.0)

        # Quota check on proxy_a (max_connections=2): open 1 more (total 2), then 3rd must be quota_rejected
        rc_a2, _ra2, wa2 = await socks5_connect("127.0.0.1", port_a, "127.0.0.1", mock_port)
        quota_rejected = False
        try:
            _rc3, _r3, w3 = await socks5_connect("127.0.0.1", port_a, "127.0.0.1", mock_port, timeout=1.0)
            if w3 is not None:
                w3.close()
        except (asyncio.IncompleteReadError, ConnectionResetError, OSError, asyncio.TimeoutError):
            quota_rejected = True

        # Invalid SOCKS5 commands: UDP ASSOCIATE (0x03) and BIND (0x02) -> 0x07
        rc_udp, _, _ = await socks5_connect("127.0.0.1", port_c, "127.0.0.1", mock_port, cmd=0x03)
        rc_bind, _, _ = await socks5_connect("127.0.0.1", port_c, "127.0.0.1", mock_port, cmd=0x02)

        wa.close()
        wa2.close()
        await wa.wait_closed()
        await wa2.wait_closed()

        # Stop proxy_a and verify proxy_c still serves traffic cleanly
        await proxy_a.stop()
        rc_c2, rc_r2, wc2 = await socks5_connect("127.0.0.1", port_c, "gamma2.example.test", mock_port, atyp="domain")
        hello_c2 = build_synthetic_client_hello("gamma2.example.test")
        wc2.write(hello_c2)
        await wc2.drain()
        echo_c2 = await asyncio.wait_for(rc_r2.readexactly(len(hello_c2)), 2.0)
        wc.close()
        wc2.close()
        await wc.wait_closed()
        await wc2.wait_closed()

        no_crosstalk = (
            proxy_a.stats.parsed_sni == ["alpha.example.test"]
            and proxy_c.stats.parsed_sni == ["gamma.example.test", "gamma2.example.test"]
        )
        passed = (
            distinct_ports
            and rc_a == 0
            and rc_a2 == 0
            and rc_c == 0
            and rc_c2 == 0
            and quota_rejected
            and proxy_a.stats.quota_rejected >= 1
            and rc_udp == 0x07
            and rc_bind == 0x07
            and no_crosstalk
            and echo_c2 == hello_c2
        )
        return {
            "status": "PASS" if passed else "FAIL",
            "summary": "Independent ephemeral sessions had distinct ports, zero profile cross-talk, quota enforcement, and 0x07 command rejection.",
            "checks": {
                "distinct_ephemeral_ports": distinct_ports,
                "zero_profile_crosstalk": no_crosstalk,
                "quota_enforced_when_full": quota_rejected and proxy_a.stats.quota_rejected >= 1,
                "udp_associate_reply_code": hex(rc_udp),
                "bind_reply_code": hex(rc_bind),
                "session_c_healthy_after_a_stopped": rc_c2 == 0 and echo_c2 == hello_c2,
            },
        }
    finally:
        await proxy_a.stop()
        await proxy_c.stop()
        srv.close()
        await srv.wait_closed()


async def run_poc_05() -> dict:
    """POC-05: 3-app selectivity (App A selected, App B unselected, App C second session) + unshare probe."""
    srv, mock_port, _peers = await _start_mock_tcp_echo()
    proxy_a = LocalTestSocks5Proxy(
        ProxyConfig(
            profile_name="app-a",
            bind_host="127.0.0.1",
            test_allowed_targets={("127.0.0.1", mock_port)},
        )
    )
    proxy_c = LocalTestSocks5Proxy(
        ProxyConfig(
            profile_name="app-c",
            bind_host="127.0.0.1",
            test_allowed_targets={("127.0.0.1", mock_port)},
        )
    )
    port_a = await proxy_a.start()
    port_c = await proxy_c.start()
    try:
        # App A -> proxy_a; App B (unselected) -> direct to mock_port; App C -> proxy_c
        rc_a, ra, wa = await socks5_connect("127.0.0.1", port_a, "127.0.0.1", mock_port)
        rb, wb = await asyncio.open_connection("127.0.0.1", mock_port)
        rc_c, rc_r, wc = await socks5_connect("127.0.0.1", port_c, "127.0.0.1", mock_port)

        wa.write(b"APP_A")
        wb.write(b"APP_B_UNSELECTED")
        wc.write(b"APP_C")
        await wa.drain()
        await wb.drain()
        await wc.drain()

        ea = await asyncio.wait_for(ra.readexactly(5), 2.0)
        eb = await asyncio.wait_for(rb.readexactly(16), 2.0)
        ec = await asyncio.wait_for(rc_r.readexactly(5), 2.0)

        wa.close()
        wb.close()
        wc.close()
        await wa.wait_closed()
        await wb.wait_closed()
        await wc.wait_closed()

        # Close proxy_a; verify App B still reaches mock_port directly without hindrance
        await proxy_a.stop()
        rb2, wb2 = await asyncio.open_connection("127.0.0.1", mock_port)
        wb2.write(b"APP_B_AFTER_A_STOP")
        await wb2.drain()
        eb2 = await asyncio.wait_for(rb2.readexactly(18), 2.0)
        wb2.close()
        await wb2.wait_closed()

        # Probe unshare for netns/pcap baseline comparison
        unshare_probe = subprocess.run(
            ["unshare", "--user", "--map-root-user", "--net", "true"],
            capture_output=True,
            text=True,
        )

        selectivity_ok = (
            rc_a == 0
            and rc_c == 0
            and ea == b"APP_A"
            and eb == b"APP_B_UNSELECTED"
            and eb2 == b"APP_B_AFTER_A_STOP"
            and ec == b"APP_C"
            and proxy_a.stats.accepted == 1
            and proxy_c.stats.accepted == 1
            and os.environ.get("ALL_PROXY") is None
        )
        unshare_ok = unshare_probe.returncode == 0
        if not selectivity_ok:
            poc05_status = "FAIL"
            poc05_summary = "3-app loopback selectivity check failed."
        elif unshare_ok:
            poc05_status = "PARTIAL"
            poc05_summary = (
                "3-app selectivity verified on loopback (App B bypassed proxies cleanly); "
                "unshare userns/netns probe succeeded (full netns capture runs in netns_lab_poc.py)."
            )
        else:
            poc05_status = "PARTIAL"
            poc05_summary = (
                "3-app selectivity verified on loopback (App B bypassed proxies cleanly); "
                f"unshare --user --net probe failed (rc={unshare_probe.returncode}: {unshare_probe.stderr.strip()})."
            )
        return {
            "status": poc05_status,
            "summary": poc05_summary,
            "checks": {
                "app_a_via_proxy_a": ea == b"APP_A" and proxy_a.stats.accepted == 1,
                "app_b_unselected_direct_and_unaffected": eb == b"APP_B_UNSELECTED" and eb2 == b"APP_B_AFTER_A_STOP",
                "app_c_via_proxy_c": ec == b"APP_C" and proxy_c.stats.accepted == 1,
                "no_global_proxy_env_set": os.environ.get("ALL_PROXY") is None,
                "netns_unshare_rc": unshare_probe.returncode,
                "netns_unshare_err": unshare_probe.stderr.strip(),
            },
        }
    finally:
        await proxy_a.stop()
        await proxy_c.stop()
        srv.close()
        await srv.wait_closed()


async def async_main() -> dict:
    return {
        "suite": "proxy_isolation",
        "environment": detect_environment(),
        "pocs": {
            "POC-02": await run_poc_02(),
            "POC-04": await run_poc_04(),
            "POC-05": await run_poc_05(),
        },
    }


def main() -> int:
    out = asyncio.run(async_main())
    res_path = results_dir() / "proxy_isolation.json"
    res_path.parent.mkdir(parents=True, exist_ok=True)
    res_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
