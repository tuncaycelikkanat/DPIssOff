"""Shared local-only PoC utilities for DPIssOff Phase 1 validation.

Strictly scoped to localhost/loopback mock servers and synthetic traffic.
Contains NO operational DPI circumvention or packet manipulation.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import platform
import shutil
import socket
import struct
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional, Sequence


def results_dir() -> Path:
    """Return output directory for PoC JSON files, honoring DPISSOFF_RESULTS_DIR."""
    override = os.environ.get("DPISSOFF_RESULTS_DIR")
    if override:
        return Path(override)
    return Path(__file__).resolve().parent.parent / "results"


def detect_environment() -> dict:
    """Dynamically probe current runtime environment capabilities (host vs sandbox)."""
    rustc_bin = shutil.which("rustc")
    cargo_bin = shutil.which("cargo")
    rust_installed = bool(rustc_bin and cargo_bin)
    rustc_version: Optional[str] = None
    if rustc_bin:
        try:
            r = subprocess.run([rustc_bin, "--version"], capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                rustc_version = r.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass

    systemd_user_available = False
    if shutil.which("systemd-run"):
        try:
            sd = subprocess.run(
                ["systemd-run", "--user", "--scope", "--", "true"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            systemd_user_available = sd.returncode == 0
        except (OSError, subprocess.SubprocessError):
            pass

    userns_available = False
    if shutil.which("unshare"):
        try:
            ns = subprocess.run(
                ["unshare", "--user", "--map-root-user", "--net", "true"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            userns_available = ns.returncode == 0
        except (OSError, subprocess.SubprocessError):
            pass

    chromium_available = bool(shutil.which("chromium") or shutil.which("google-chrome"))
    env_kind = "host" if (systemd_user_available or userns_available) else "sandbox"
    return {
        "kind": env_kind,
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpu_count": os.cpu_count(),
        "python_version": platform.python_version(),
        "rust_installed": rust_installed,
        "rustc_version": rustc_version,
        "systemd_user_available": systemd_user_available,
        "userns_available": userns_available,
        "chromium_available": chromium_available,
    }

NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
NLM_F_REQUEST = 0x01
NLMSG_ERROR = 2
NLMSG_DONE = 3

# Blocked CIDRs per REQ-V2-S03
BLOCKED_V4 = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
]

BLOCKED_V6 = [
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]


def canonical_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse IP and unwrap IPv4-mapped IPv6 (::ffff:0:0/96) to IPv4."""
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def is_blocked_destination(ip_str: str, port: int, allowed_ports: Sequence[int]) -> tuple[bool, str]:
    """Evaluate SSRF and port allowlist policy (REQ-V2-S03)."""
    if port not in allowed_ports:
        return True, f"port {port} not in allowlist"
    try:
        addr = canonical_ip(ip_str)
    except ValueError:
        return True, "invalid ip"
    if isinstance(addr, ipaddress.IPv4Address):
        for net in BLOCKED_V4:
            if addr in net:
                return True, f"blocked ipv4 cidr {net}"
    else:
        for net in BLOCKED_V6:
            if addr in net:
                return True, f"blocked ipv6 cidr {net}"
    return False, "allowed"


def query_sock_diag_uid(
    family: int,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
) -> Optional[int]:
    """Query Linux NETLINK_SOCK_DIAG exact 4-tuple for socket owner UID.

    Returns owner UID on match, or None on error / not found (caller must fail-closed).
    """
    try:
        nl = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_SOCK_DIAG)
        nl.settimeout(1.0)
        nl.bind((0, 0))
    except OSError:
        return None

    try:
        if family == socket.AF_INET:
            saddr = socket.inet_pton(socket.AF_INET, src_ip) + b"\x00" * 12
            daddr = socket.inet_pton(socket.AF_INET, dst_ip) + b"\x00" * 12
        elif family == socket.AF_INET6:
            saddr = socket.inet_pton(socket.AF_INET6, src_ip)
            daddr = socket.inet_pton(socket.AF_INET6, dst_ip)
        else:
            return None

        # INET_DIAG_NOCOOKIE = ~0ULL (0xFFFFFFFFFFFFFFFF) required for exact 4-tuple lookup
        sockid = struct.pack("!HH", src_port, dst_port) + saddr + daddr + struct.pack("=IQ", 0, 0xFFFFFFFFFFFFFFFF)
        req = struct.pack("=BBBBI", family, socket.IPPROTO_TCP, 0, 0, 0xFFFFFFFF) + sockid
        nlmsg_len = 16 + len(req)
        hdr = struct.pack("=IHHII", nlmsg_len, SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST, 1, 0)
        nl.sendall(hdr + req)

        data = nl.recv(65536)
        if len(data) < 16:
            return None
        _rlen, rtype, _rflags, _rseq, _rpid = struct.unpack("=IHHII", data[:16])
        if rtype == NLMSG_ERROR or rtype == NLMSG_DONE:
            return None
        if len(data) < 16 + 72:
            return None
        uid = struct.unpack("=I", data[16 + 64 : 16 + 68])[0]
        return uid
    except OSError:
        return None
    finally:
        nl.close()


def query_proc_net_tcp_uid(
    family: int,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
) -> Optional[int]:
    """Fallback lookup in /proc/net/tcp or /proc/net/tcp6."""
    path = "/proc/net/tcp" if family == socket.AF_INET else "/proc/net/tcp6"
    try:
        if family == socket.AF_INET:
            s_hex = struct.pack("<I", struct.unpack("!I", socket.inet_aton(src_ip))[0]).hex().upper()
            d_hex = struct.pack("<I", struct.unpack("!I", socket.inet_aton(dst_ip))[0]).hex().upper()
        else:
            raw_s = socket.inet_pton(socket.AF_INET6, src_ip)
            raw_d = socket.inet_pton(socket.AF_INET6, dst_ip)
            s_hex = "".join(struct.pack("<I", w).hex().upper() for w in struct.unpack("!4I", raw_s))
            d_hex = "".join(struct.pack("<I", w).hex().upper() for w in struct.unpack("!4I", raw_d))
        want_local = f"{s_hex}:{src_port:04X}"
        want_rem = f"{d_hex}:{dst_port:04X}"
        with open(path, "r", encoding="utf-8") as f:
            next(f, None)
            for line in f:
                parts = line.split()
                if len(parts) < 8:
                    continue
                if parts[1] == want_local and parts[2] == want_rem:
                    return int(parts[7])
    except OSError:
        return None
    return None


def verify_peer_uid(
    sock: socket.socket,
    expected_uid: int,
    force_lookup_failure: bool = False,
) -> tuple[bool, str]:
    """Verify loopback TCP client UID via NETLINK_SOCK_DIAG with /proc fallback (fail-closed)."""
    if force_lookup_failure:
        return False, "forced lookup failure (fail-closed)"
    try:
        peer = sock.getpeername()
        local = sock.getsockname()
    except OSError as exc:
        return False, f"addr error: {exc}"
    family = sock.family
    peer_ip, peer_port = peer[0], peer[1]
    local_ip, local_port = local[0], local[1]

    uid = query_sock_diag_uid(family, peer_ip, peer_port, local_ip, local_port)
    source = "sock_diag"
    if uid is None:
        uid = query_proc_net_tcp_uid(family, peer_ip, peer_port, local_ip, local_port)
        source = "proc_fallback"
    if uid is None:
        return False, "lookup failed (fail-closed)"
    if uid != expected_uid:
        return False, f"{source}: uid {uid} != {expected_uid}"
    return True, f"{source}: uid {uid} matched"


def parse_tls_client_hello_sni(data: bytes) -> Optional[str]:
    """Pure bounded TLS ClientHello SNI parser (max 16 KiB, never raises on malformed input)."""
    if len(data) < 5 or len(data) > 16384:
        return None
    if data[0] != 0x16:
        return None
    rec_len = int.from_bytes(data[3:5], "big")
    if 5 + rec_len > len(data) or rec_len < 4:
        return None
    hs = data[5 : 5 + rec_len]
    if hs[0] != 0x01:
        return None
    hs_len = int.from_bytes(hs[1:4], "big")
    if 4 + hs_len > len(hs):
        return None
    pos = 4
    if pos + 34 > len(hs):
        return None
    pos += 34
    if pos + 1 > len(hs):
        return None
    sid_len = hs[pos]
    pos += 1 + sid_len
    if pos + 2 > len(hs):
        return None
    cs_len = int.from_bytes(hs[pos : pos + 2], "big")
    pos += 2 + cs_len
    if pos + 1 > len(hs):
        return None
    cm_len = hs[pos]
    pos += 1 + cm_len
    if pos + 2 > len(hs):
        return None
    ext_total = int.from_bytes(hs[pos : pos + 2], "big")
    pos += 2
    end = min(len(hs), pos + ext_total)
    while pos + 4 <= end:
        ext_type = int.from_bytes(hs[pos : pos + 2], "big")
        ext_len = int.from_bytes(hs[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + ext_len > end:
            return None
        if ext_type == 0x0000:
            ext_data = hs[pos : pos + ext_len]
            if len(ext_data) < 5:
                return None
            list_len = int.from_bytes(ext_data[0:2], "big")
            if 2 + list_len > len(ext_data):
                return None
            ep = 2
            while ep + 3 <= 2 + list_len:
                ntype = ext_data[ep]
                nlen = int.from_bytes(ext_data[ep + 1 : ep + 3], "big")
                ep += 3
                if ep + nlen > 2 + list_len:
                    return None
                if ntype == 0x00:
                    try:
                        return ext_data[ep : ep + nlen].decode("ascii")
                    except UnicodeDecodeError:
                        return None
                ep += nlen
        pos += ext_len
    return None


def parse_http_host(data: bytes) -> Optional[str]:
    """Pure bounded HTTP/1.x Host header parser (max 16 KiB, never raises)."""
    if not data or len(data) > 16384:
        return None
    header_end = data.find(b"\r\n\r\n")
    chunk = data[:header_end] if header_end != -1 else data
    lines = chunk.split(b"\r\n")
    if not lines:
        return None
    first = lines[0].split(b" ")
    if len(first) != 3 or not first[2].startswith(b"HTTP/1."):
        return None
    for line in lines[1:]:
        if line.lower().startswith(b"host:"):
            val = line[5:].strip()
            try:
                host = val.decode("ascii")
                if ":" in host and not host.startswith("["):
                    host = host.split(":", 1)[0]
                return host if host else None
            except UnicodeDecodeError:
                return None
    return None


def build_synthetic_client_hello(sni: str) -> bytes:
    """Build a minimal valid synthetic TLS ClientHello carrying the given SNI."""
    sni_bytes = sni.encode("ascii")
    sname_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sname_list = struct.pack("!H", len(sname_entry)) + sname_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sname_list)) + sname_list
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext
    body = (
        b"\x03\x03"
        + b"\x11" * 32
        + b"\x00"
        + struct.pack("!H", 2)
        + b"\x13\x01"
        + b"\x01\x00"
        + extensions
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def read_proc_start_time(pid: int) -> Optional[int]:
    """Read process start time (field 22) from /proc/<pid>/stat."""
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
            raw = f.read()
        rparen = raw.rfind(")")
        if rparen == -1:
            return None
        fields = raw[rparen + 2 :].split()
        return int(fields[19])
    except (OSError, IndexError, ValueError):
        return None


def read_rss_kb(pid: int) -> tuple[int, int]:
    """Return (VmRSS_kB, VmHWM_kB) from /proc/<pid>/status."""
    rss = hwm = 0
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
                elif line.startswith("VmHWM:"):
                    hwm = int(line.split()[1])
    except OSError:
        pass
    return rss, hwm


def count_fds(pid: int) -> int:
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return -1


@dataclass
class ProxyConfig:
    profile_name: str = "test"
    bind_host: str = "127.0.0.1"
    allowed_ports: tuple[int, ...] = (80, 443)
    max_connections: int = 256
    handshake_timeout: float = 5.0
    dns_timeout: float = 5.0
    connect_timeout: float = 5.0
    peek_timeout: float = 2.0
    half_close_timeout: float = 3.0
    idle_timeout: float = 10.0
    verify_uid: bool = True
    force_uid_lookup_fail: bool = False
    test_allowed_targets: Optional[set[tuple[str, int]]] = None
    mock_resolver: Optional[Callable[[str], asyncio.Future | list[str]]] = None


@dataclass
class ProxyStats:
    accepted: int = 0
    uid_rejected: int = 0
    ssrf_rejected: int = 0
    quota_rejected: int = 0
    cmd_rejected: int = 0
    completed: int = 0
    server_first_fastpath: int = 0
    parsed_sni: list[str] = field(default_factory=list)
    parsed_hosts: list[str] = field(default_factory=list)


class LocalTestSocks5Proxy:
    """Minimal RFC 1928 loopback-only SOCKS5 CONNECT proxy for Phase 1 PoC validation.

    Strictly refuses non-loopback bind and enforces SSRF/port allowlist unless
    explicitly matched in `test_allowed_targets` for controlled local mocks.
    """

    def __init__(self, cfg: ProxyConfig):
        self.cfg = cfg
        self.stats = ProxyStats()
        self.server: Optional[asyncio.base_events.Server] = None
        self.port: int = 0
        self._active_count: int = 0
        self._active_tasks: set[asyncio.Task] = set()
        self._expected_uid = os.geteuid()

    async def start(self) -> int:
        addr = ipaddress.ip_address(self.cfg.bind_host)
        if not addr.is_loopback:
            raise ValueError(f"Non-loopback bind forbidden: {self.cfg.bind_host}")
        self.server = await asyncio.start_server(
            self._on_client,
            host=self.cfg.bind_host,
            port=0,
        )
        self.port = self.server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self, grace: float = 1.0) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
        if self._active_tasks:
            _, pending = await asyncio.wait(self._active_tasks, timeout=grace)
            for t in pending:
                t.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

    def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(self._handle_client(reader, writer))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    async def _handle_client(
        self,
        c_reader: asyncio.StreamReader,
        c_writer: asyncio.StreamWriter,
    ) -> None:
        self.stats.accepted += 1
        if self._active_count >= self.cfg.max_connections:
            self.stats.quota_rejected += 1
            c_writer.close()
            await c_writer.wait_closed()
            return

        self._active_count += 1
        u_writer: Optional[asyncio.StreamWriter] = None
        try:
            raw_sock = c_writer.get_extra_info("socket")
            if self.cfg.verify_uid:
                ok, _reason = verify_peer_uid(
                    raw_sock,
                    self._expected_uid,
                    force_lookup_failure=self.cfg.force_uid_lookup_fail,
                )
                if not ok:
                    self.stats.uid_rejected += 1
                    return

            hdr = await asyncio.wait_for(c_reader.readexactly(2), self.cfg.handshake_timeout)
            if hdr[0] != 0x05:
                return
            nmethods = hdr[1]
            methods = await asyncio.wait_for(
                c_reader.readexactly(nmethods), self.cfg.handshake_timeout
            )
            if 0x00 not in methods:
                c_writer.write(b"\x05\xff")
                await c_writer.drain()
                return
            c_writer.write(b"\x05\x00")
            await c_writer.drain()

            req = await asyncio.wait_for(c_reader.readexactly(4), self.cfg.handshake_timeout)
            ver, cmd, _rsv, atyp = req
            if ver != 0x05:
                return
            if cmd != 0x01:
                self.stats.cmd_rejected += 1
                c_writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return

            if atyp == 0x01:
                raw_ip = await asyncio.wait_for(c_reader.readexactly(4), self.cfg.handshake_timeout)
                host_or_ip = socket.inet_ntop(socket.AF_INET, raw_ip)
                is_domain = False
            elif atyp == 0x04:
                raw_ip = await asyncio.wait_for(c_reader.readexactly(16), self.cfg.handshake_timeout)
                host_or_ip = socket.inet_ntop(socket.AF_INET6, raw_ip)
                is_domain = False
            elif atyp == 0x03:
                dlen = (await asyncio.wait_for(c_reader.readexactly(1), self.cfg.handshake_timeout))[0]
                raw_dom = await asyncio.wait_for(c_reader.readexactly(dlen), self.cfg.handshake_timeout)
                host_or_ip = raw_dom.decode("ascii")
                is_domain = True
            else:
                c_writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return

            port = struct.unpack(
                "!H",
                await asyncio.wait_for(c_reader.readexactly(2), self.cfg.handshake_timeout),
            )[0]

            if is_domain:
                resolved_ips = await self._resolve_once(host_or_ip)
                if not resolved_ips:
                    c_writer.write(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                    await c_writer.drain()
                    return
            else:
                resolved_ips = [host_or_ip]

            target_ip: Optional[str] = None
            for cand in resolved_ips:
                if (
                    self.cfg.test_allowed_targets is not None
                    and (str(canonical_ip(cand)), port) in self.cfg.test_allowed_targets
                ):
                    if target_ip is None:
                        target_ip = cand
                    continue
                blocked, _why = is_blocked_destination(cand, port, self.cfg.allowed_ports)
                if blocked:
                    self.stats.ssrf_rejected += 1
                    c_writer.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                    await c_writer.drain()
                    return
                if target_ip is None:
                    target_ip = cand

            if target_ip is None:
                self.stats.ssrf_rejected += 1
                c_writer.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return

            try:
                u_reader, u_writer = await asyncio.wait_for(
                    asyncio.open_connection(target_ip, port),
                    self.cfg.connect_timeout,
                )
            except (OSError, asyncio.TimeoutError):
                c_writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return

            c_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await c_writer.drain()

            # Initial bounded peek (16 KiB) with concurrent server-speaks-first select
            c_task = asyncio.create_task(c_reader.read(16384))
            u_task = asyncio.create_task(u_reader.read(16384))
            done, pending = await asyncio.wait(
                {c_task, u_task},
                timeout=self.cfg.peek_timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            for p in pending:
                p.cancel()
                try:
                    await p
                except asyncio.CancelledError:
                    pass

            if u_task in done:
                first_u = u_task.result()
                if first_u:
                    self.stats.server_first_fastpath += 1
                    c_writer.write(first_u)
                    await c_writer.drain()
            elif c_task in done:
                first_c = c_task.result()
                if first_c:
                    sni = parse_tls_client_hello_sni(first_c)
                    if sni:
                        self.stats.parsed_sni.append(sni)
                    else:
                        h = parse_http_host(first_c)
                        if h:
                            self.stats.parsed_hosts.append(h)
                    u_writer.write(first_c)
                    await u_writer.drain()

            await self._relay(c_reader, c_writer, u_reader, u_writer)
            self.stats.completed += 1
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError, UnicodeDecodeError):
            pass
        finally:
            self._active_count -= 1
            for w in (u_writer, c_writer):
                if w is not None:
                    try:
                        w.close()
                        await w.wait_closed()
                    except OSError:
                        pass

    async def _resolve_once(self, host: str) -> list[str]:
        if self.cfg.mock_resolver is not None:
            try:
                res = self.cfg.mock_resolver(host)
                if asyncio.iscoroutine(res):
                    res = await asyncio.wait_for(res, self.cfg.dns_timeout)
                return list(res)
            except (asyncio.TimeoutError, OSError, ValueError):
                return []
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, None, type=socket.SOCK_STREAM),
                self.cfg.dns_timeout,
            )
            return list(dict.fromkeys(info[4][0] for info in infos))
        except (OSError, asyncio.TimeoutError):
            return []

    async def _relay(
        self,
        c_reader: asyncio.StreamReader,
        c_writer: asyncio.StreamWriter,
        u_reader: asyncio.StreamReader,
        u_writer: asyncio.StreamWriter,
    ) -> None:
        async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            while True:
                chunk = await asyncio.wait_for(src.read(8192), self.cfg.idle_timeout)
                if not chunk:
                    if dst.can_write_eof():
                        dst.write_eof()
                    return
                dst.write(chunk)
                await dst.drain()

        t1 = asyncio.create_task(pump(c_reader, u_writer))
        t2 = asyncio.create_task(pump(u_reader, c_writer))
        done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        if pending:
            done2, still_pending = await asyncio.wait(pending, timeout=self.cfg.half_close_timeout)
            for p in still_pending:
                p.cancel()
            if still_pending:
                await asyncio.gather(*still_pending, return_exceptions=True)
            await asyncio.gather(*done2, return_exceptions=True)
        await asyncio.gather(*done, return_exceptions=True)


async def socks5_connect(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    atyp: str = "auto",
    cmd: int = 0x01,
    timeout: float = 5.0,
) -> tuple[int, Optional[asyncio.StreamReader], Optional[asyncio.StreamWriter]]:
    """Perform RFC 1928 SOCKS5 handshake and return (reply_code, reader, writer)."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy_host, proxy_port), timeout
    )
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    resp = await asyncio.wait_for(reader.readexactly(2), timeout)
    if resp != b"\x05\x00":
        writer.close()
        await writer.wait_closed()
        return 0xFF, None, None

    if atyp == "auto":
        try:
            ip = ipaddress.ip_address(target_host)
            atyp = "ipv4" if isinstance(ip, ipaddress.IPv4Address) else "ipv6"
        except ValueError:
            atyp = "domain"

    if atyp == "ipv4":
        body = b"\x01" + socket.inet_pton(socket.AF_INET, target_host)
    elif atyp == "ipv6":
        body = b"\x04" + socket.inet_pton(socket.AF_INET6, target_host)
    else:
        raw = target_host.encode("ascii")
        body = b"\x03" + bytes([len(raw)]) + raw

    writer.write(bytes([0x05, cmd, 0x00]) + body + struct.pack("!H", target_port))
    await writer.drain()
    rep_hdr = await asyncio.wait_for(reader.readexactly(4), timeout)
    rep_code = rep_hdr[1]
    rep_atyp = rep_hdr[3]
    if rep_atyp == 0x01:
        await asyncio.wait_for(reader.readexactly(6), timeout)
    elif rep_atyp == 0x04:
        await asyncio.wait_for(reader.readexactly(18), timeout)
    elif rep_atyp == 0x03:
        ln = (await asyncio.wait_for(reader.readexactly(1), timeout))[0]
        await asyncio.wait_for(reader.readexactly(ln + 2), timeout)

    if rep_code != 0x00:
        writer.close()
        await writer.wait_closed()
        return rep_code, None, None
    return 0x00, reader, writer
