#!/usr/bin/env python3
"""PoC Suite: TCP Semantics, Server-First, Timeouts, Synthetic Parsing, and Wire Probe (POC-10, POC-11, POC-12, POC-16, POC-17)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import random
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (
    LocalTestSocks5Proxy,
    ProxyConfig,
    build_synthetic_client_hello,
    count_fds,
    detect_environment,
    parse_http_host,
    parse_tls_client_hello_sni,
    results_dir,
    socks5_connect,
)


async def run_poc_10() -> dict:
    """POC-10: Full-duplex transfer, TCP half-close (SHUT_WR), and half-close timeout cleanup."""
    async def hc_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            mode = await asyncio.wait_for(r.readexactly(4), 2.0)
            if mode == b"ECHO":
                # Client sends EOF, server waits 150ms then sends 4 KiB and EOF
                while await r.read(4096):
                    pass
                await asyncio.sleep(0.15)
                w.write(b"X" * 4096)
                await w.drain()
                if w.can_write_eof():
                    w.write_eof()
            elif mode == b"HANG":
                # Drain client EOF, then stall WITHOUT sending server FIN (tests half_close_timeout)
                while await r.read(64):
                    pass
                await asyncio.sleep(0.55)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            w.close()
            try:
                await w.wait_closed()
            except OSError:
                pass

    srv = await asyncio.start_server(hc_handler, "127.0.0.1", 0)
    tport = srv.sockets[0].getsockname()[1]
    proxy = LocalTestSocks5Proxy(
        ProxyConfig(
            profile_name="half-close",
            bind_host="127.0.0.1",
            peek_timeout=0.1,
            half_close_timeout=0.35,
            test_allowed_targets={("127.0.0.1", tport)},
        )
    )
    pport = await proxy.start()
    pid = os.getpid()
    try:
        fd_before = count_fds(pid)

        # 1. Clean half-close: client writes ECHO + write_eof, still reads 4096B from server
        rc1, r1, w1 = await socks5_connect("127.0.0.1", pport, "127.0.0.1", tport)
        w1.write(b"ECHO")
        await w1.drain()
        w1.write_eof()
        got = await asyncio.wait_for(r1.readexactly(4096), 2.0)
        eof_after = await asyncio.wait_for(r1.read(16), 2.0)
        w1.close()
        await w1.wait_closed()

        # 2. Stalled half-close: client writes HANG + write_eof, proxy must reap after 0.35s
        rc2, r2, w2 = await socks5_connect("127.0.0.1", pport, "127.0.0.1", tport)
        w2.write(b"HANG")
        await w2.drain()
        w2.write_eof()
        t0 = time.monotonic()
        hang_eof = await asyncio.wait_for(r2.read(16), 2.0)
        reap_ms = round((time.monotonic() - t0) * 1000.0, 2)
        w2.close()
        await w2.wait_closed()
        await asyncio.sleep(0.35)
        fd_after = count_fds(pid)

        passed = (
            rc1 == 0
            and rc2 == 0
            and got == b"X" * 4096
            and eof_after == b""
            and hang_eof == b""
            and 250.0 <= reap_ms <= 1000.0
            and fd_after <= fd_before
        )
        return {
            "status": "PASS" if passed else "FAIL",
            "summary": "Half-close delivered 4096B response after client EOF with 0 byte loss; stalled half-close reaped on timeout with 0 FD leak.",
            "checks": {
                "half_close_4k_intact": got == b"X" * 4096 and eof_after == b"",
                "stalled_half_close_reap_ms": reap_ms,
                "fd_before": fd_before,
                "fd_after": fd_after,
            },
        }
    finally:
        await proxy.stop()
        srv.close()
        await srv.wait_closed()


async def run_poc_11() -> dict:
    """POC-11: Server-speaks-first immediate passthrough (< 50 ms vs 2000 ms peek_timeout)."""
    async def banner_srv(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            w.write(b"220 MOCK-SERVER-FIRST\r\n")
            await w.drain()
            msg = await asyncio.wait_for(r.read(64), 2.0)
            if msg:
                w.write(b"ACK:" + msg)
                await w.drain()
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            w.close()
            try:
                await w.wait_closed()
            except OSError:
                pass

    srv = await asyncio.start_server(banner_srv, "127.0.0.1", 0)
    tport = srv.sockets[0].getsockname()[1]
    proxy = LocalTestSocks5Proxy(
        ProxyConfig(
            profile_name="srv-first",
            bind_host="127.0.0.1",
            peek_timeout=2.0,
            test_allowed_targets={("127.0.0.1", tport)},
        )
    )
    pport = await proxy.start()
    try:
        rc, r, w = await socks5_connect("127.0.0.1", pport, "127.0.0.1", tport)
        t0 = time.monotonic()
        banner = await asyncio.wait_for(r.readexactly(23), 1.0)
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        w.write(b"CLIENT_HI")
        await w.drain()
        ack = await asyncio.wait_for(r.readexactly(13), 1.0)
        w.close()
        await w.wait_closed()

        passed = (
            rc == 0
            and banner == b"220 MOCK-SERVER-FIRST\r\n"
            and latency_ms < 50.0
            and ack == b"ACK:CLIENT_HI"
            and proxy.stats.server_first_fastpath == 1
        )
        return {
            "status": "PASS" if passed else "FAIL",
            "summary": f"Server-speaks-first banner arrived in {latency_ms} ms (< 50 ms) without waiting for 2000 ms peek timeout.",
            "checks": {
                "banner_received": banner == b"220 MOCK-SERVER-FIRST\r\n",
                "first_byte_latency_ms": latency_ms,
                "bidirectional_after_banner_ok": ack == b"ACK:CLIENT_HI",
                "fastpath_counter": proxy.stats.server_first_fastpath,
            },
        }
    finally:
        await proxy.stop()
        srv.close()
        await srv.wait_closed()


async def run_poc_12() -> dict:
    """POC-12: Timeouts (handshake, idle), partial read/write, backpressure, EOF, TCP RST, and FD cleanup."""
    async def proto_srv(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(r.readexactly(4), 2.0)
            if head == b"PART":
                # Partial writes in small chunks
                for ch in (b"AB", b"CD", b"EF"):
                    w.write(ch)
                    await w.drain()
                    await asyncio.sleep(0.02)
            elif head == b"BACK":
                # Send 256 KiB payload to test backpressure
                w.write(b"Z" * (256 * 1024))
                await w.drain()
            elif head == b"RST!":
                sock = w.get_extra_info("socket")
                if sock is not None:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            elif head == b"IDLE":
                # Wait until proxy closes socket on idle timeout
                await asyncio.wait_for(r.read(64), 2.0)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            w.close()
            try:
                await w.wait_closed()
            except OSError:
                pass

    srv = await asyncio.start_server(proto_srv, "127.0.0.1", 0)
    tport = srv.sockets[0].getsockname()[1]

    # Reserve an unused closed port for connection refused test
    tmp_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tmp_s.bind(("127.0.0.1", 0))
    closed_port = tmp_s.getsockname()[1]
    tmp_s.close()

    proxy = LocalTestSocks5Proxy(
        ProxyConfig(
            profile_name="tcp-edge",
            bind_host="127.0.0.1",
            handshake_timeout=0.25,
            peek_timeout=0.1,
            idle_timeout=0.3,
            test_allowed_targets={("127.0.0.1", tport), ("127.0.0.1", closed_port)},
        )
    )
    pport = await proxy.start()
    pid = os.getpid()
    try:
        fd_start = count_fds(pid)

        # 1. Handshake timeout (silent TCP client)
        hr, hw = await asyncio.open_connection("127.0.0.1", pport)
        eof_hs = await asyncio.wait_for(hr.read(16), 1.5)
        hw.close()
        await hw.wait_closed()

        # 2. Upstream connection refused -> SOCKS5 0x05
        rc_refused, _, _ = await socks5_connect("127.0.0.1", pport, "127.0.0.1", closed_port)

        # 3. Partial write/read
        rc_p, rp, wp = await socks5_connect("127.0.0.1", pport, "127.0.0.1", tport)
        wp.write(b"PART")
        await wp.drain()
        part_data = await asyncio.wait_for(rp.readexactly(6), 2.0)
        wp.close()
        await wp.wait_closed()

        # 4. Backpressure (256 KiB read slowly)
        rc_b, rb, wb = await socks5_connect("127.0.0.1", pport, "127.0.0.1", tport)
        wb.write(b"BACK")
        await wb.drain()
        total_bp = 0
        while total_bp < 256 * 1024:
            chunk = await asyncio.wait_for(rb.read(16384), 3.0)
            if not chunk:
                break
            total_bp += len(chunk)
            await asyncio.sleep(0.005)
        wb.close()
        await wb.wait_closed()

        # 5. TCP RST handling
        rc_rst, r_rst, w_rst = await socks5_connect("127.0.0.1", pport, "127.0.0.1", tport)
        w_rst.write(b"RST!")
        await w_rst.drain()
        rst_clean = False
        try:
            data = await asyncio.wait_for(r_rst.read(64), 1.5)
            rst_clean = data == b""
        except ConnectionResetError:
            rst_clean = True
        w_rst.close()
        try:
            await w_rst.wait_closed()
        except OSError:
            pass

        # 6. Idle timeout
        rc_idle, r_idle, w_idle = await socks5_connect("127.0.0.1", pport, "127.0.0.1", tport)
        w_idle.write(b"IDLE")
        await w_idle.drain()
        idle_eof = await asyncio.wait_for(r_idle.read(16), 2.0)
        w_idle.close()
        await w_idle.wait_closed()

        await asyncio.sleep(0.05)
        fd_end = count_fds(pid)

        passed = (
            eof_hs == b""
            and rc_refused == 0x05
            and rc_p == 0 and part_data == b"ABCDEF"
            and rc_b == 0 and total_bp == 256 * 1024
            and rc_rst == 0 and rst_clean
            and rc_idle == 0 and idle_eof == b""
            and fd_end <= fd_start
        )
        return {
            "status": "PASS" if passed else "FAIL",
            "summary": "Handshake/idle timeouts, upstream refused (0x05), partial reads, 256 KiB backpressure, TCP RST, and 0 FD leak verified.",
            "checks": {
                "handshake_timeout_closed": eof_hs == b"",
                "upstream_refused_0x05": rc_refused == 0x05,
                "partial_rw_intact": part_data == b"ABCDEF",
                "backpressure_256k_bytes": total_bp,
                "tcp_rst_handled": rst_clean,
                "idle_timeout_closed": idle_eof == b"",
                "fd_start": fd_start,
                "fd_end": fd_end,
            },
        }
    finally:
        await proxy.stop()
        srv.close()
        await srv.wait_closed()


async def run_poc_16() -> dict:
    """POC-16: Bounded (<= 16 KiB) synthetic TLS/HTTP parsing and byte-identical fail-open relay."""
    # 1. Synthetic valid parsing + malformed fuzz corpus (200 inputs, 0 exceptions)
    hello = build_synthetic_client_hello("discord.com")
    sni_ok = parse_tls_client_hello_sni(hello) == "discord.com"
    http_ok = parse_http_host(b"GET /api/v10 HTTP/1.1\r\nHost: discord.com:443\r\n\r\n") == "discord.com"
    oversized_tls_rejected = parse_tls_client_hello_sni(b"\x16\x03\x01" + b"\x00" * 17000) is None
    oversized_http_rejected = parse_http_host(b"GET / HTTP/1.1\r\nHost: a\r\n" + b"X-Pad: a\r\n" * 2000) is None

    rng = random.Random(42)
    malformed_exceptions = 0
    for i in range(200):
        sample = bytes(rng.getrandbits(8) for _ in range((i * 83) % 2048))
        try:
            parse_tls_client_hello_sni(sample)
            parse_http_host(sample)
        except Exception:
            malformed_exceptions += 1

    # 2. Live fail-open relay through proxy with synthetic binary/SSH-like payload
    async def echo_srv(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            while True:
                d = await r.read(16384)
                if not d:
                    break
                w.write(d)
                await w.drain()
        except OSError:
            pass
        finally:
            w.close()
            try:
                await w.wait_closed()
            except OSError:
                pass

    srv = await asyncio.start_server(echo_srv, "127.0.0.1", 0)
    tport = srv.sockets[0].getsockname()[1]
    proxy = LocalTestSocks5Proxy(
        ProxyConfig(
            profile_name="parse-failopen",
            bind_host="127.0.0.1",
            test_allowed_targets={("127.0.0.1", tport)},
        )
    )
    pport = await proxy.start()
    try:
        raw_blob = b"SSH-2.0-MockClient\r\n" + bytes(range(256)) * 10
        rc, r, w = await socks5_connect("127.0.0.1", pport, "127.0.0.1", tport)
        w.write(raw_blob)
        await w.drain()
        got = await asyncio.wait_for(r.readexactly(len(raw_blob)), 2.0)
        w.close()
        await w.wait_closed()

        sha_match = hashlib.sha256(raw_blob).hexdigest() == hashlib.sha256(got).hexdigest()
        passed = (
            sni_ok
            and http_ok
            and oversized_tls_rejected
            and oversized_http_rejected
            and malformed_exceptions == 0
            and rc == 0
            and sha_match
        )
        return {
            "status": "PASS" if passed else "FAIL",
            "summary": "Bounded <=16 KiB TLS/HTTP parsing, 200 malformed inputs (0 exceptions), and SHA-256 byte-exact fail-open relay verified (NOT a DPI efficacy proof).",
            "checks": {
                "synthetic_tls_sni_ok": sni_ok,
                "synthetic_http_host_ok": http_ok,
                "oversized_16kib_bounded": oversized_tls_rejected and oversized_http_rejected,
                "malformed_200_exceptions": malformed_exceptions,
                "fail_open_binary_sha256_match": sha_match,
                "proves_wire_segments_or_isp_dpi": False,
            },
        }
    finally:
        await proxy.stop()
        srv.close()
        await srv.wait_closed()


def run_poc_17() -> dict:
    """POC-17: Probe userns+netns availability; full wire observation executes in netns_lab_poc.py."""
    probe = subprocess.run(
        ["unshare", "--user", "--map-root-user", "--net", "true"],
        capture_output=True,
        text=True,
    )
    if probe.returncode == 0:
        return {
            "status": "PARTIAL",
            "summary": "unshare --user --map-root-user --net probe succeeded; full isolated netns + tcpdump wire observation executes in netns_lab_poc.py.",
            "checks": {
                "unshare_rc": probe.returncode,
                "unshare_stderr": probe.stderr.strip(),
                "wire_tcpdump_ran": False,
            },
        }
    return {
        "status": "BLOCKED",
        "summary": f"unshare --user --map-root-user --net failed (rc={probe.returncode}: {probe.stderr.strip()}); veth + tcpdump wire observation requires userns-enabled host.",
        "checks": {
            "unshare_rc": probe.returncode,
            "unshare_stderr": probe.stderr.strip(),
            "wire_tcpdump_ran": False,
        },
    }


async def async_main() -> dict:
    return {
        "suite": "tcp_protocol",
        "environment": detect_environment(),
        "pocs": {
            "POC-10": await run_poc_10(),
            "POC-11": await run_poc_11(),
            "POC-12": await run_poc_12(),
            "POC-16": await run_poc_16(),
            "POC-17": run_poc_17(),
        },
    }


def main() -> int:
    out = asyncio.run(async_main())
    res_path = results_dir() / "tcp_protocol.json"
    res_path.parent.mkdir(parents=True, exist_ok=True)
    res_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
