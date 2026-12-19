#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DPI_SIM="${ROOT_DIR}/testkit/dpi-sim/target/release/dpissoff-dpi-sim"

if [[ ! -x "$DPI_SIM" ]]; then
    echo "error: build testkit/dpi-sim first: cargo build --manifest-path testkit/dpi-sim/Cargo.toml --release" >&2
    exit 1
fi

exec unshare --user --map-root-user --net bash -euo pipefail -s -- "$DPI_SIM" <<'INNER'
DPI_SIM="$1"

ip link set lo up

# Start isolated server network namespace sharing our user namespace.
unshare --net sleep 60 &
SPID=$!
sleep 0.1

SINK_PID=""
ECHO_PID=""
SINK6_PID=""
PROXY_PID=""
TPUT_PROXY_PID=""
PROXY6_PID=""
PROXY_B_PID=""

cleanup() {
    for p in "$SINK_PID" "$ECHO_PID" "$SINK6_PID" "$PROXY_PID" "$TPUT_PROXY_PID" "$PROXY6_PID" "$PROXY_B_PID" "$SPID"; do
        [[ -n "$p" ]] && kill "$p" 2>/dev/null || true
    done
    for p in "$SINK_PID" "$ECHO_PID" "$SINK6_PID" "$PROXY_PID" "$TPUT_PROXY_PID" "$PROXY6_PID" "$PROXY_B_PID" "$SPID"; do
        [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
    done
}
trap cleanup EXIT

# Wire dual-stack veth pair: client (10.200.1.1 / fd00:1::1) <-> server (10.200.1.2 / fd00:1::2).
ip link add veth-c type veth peer name veth-s
ip link set veth-s netns "$SPID"

ip addr add 10.200.1.1/24 dev veth-c
ip -6 addr add fd00:1::1/64 dev veth-c nodad
ip link set veth-c mtu 1500 up

nsenter -t "$SPID" -n ip link set lo up
nsenter -t "$SPID" -n ip addr add 10.200.1.2/24 dev veth-s
nsenter -t "$SPID" -n ip -6 addr add fd00:1::2/64 dev veth-s nodad
nsenter -t "$SPID" -n ip link set veth-s mtu 1500 up

# Single-hop egress shaper on client->server veth link (100 Mbit/s).
tc qdisc add dev veth-c root tbf rate 100mbit burst 128kbit latency 100ms

# Launch servers in ns-server.
nsenter -t "$SPID" -n "$DPI_SIM" --mode throughput --listen 10.200.1.2:19443 2>/dev/null &
SINK_PID=$!
nsenter -t "$SPID" -n "$DPI_SIM" --mode echo --listen 10.200.1.2:19444 2>/dev/null &
ECHO_PID=$!
nsenter -t "$SPID" -n "$DPI_SIM" --mode echo --listen "[fd00:1::2]:19444" 2>/dev/null &
SINK6_PID=$!

# Launch dpi-sim proxies in ns-client (local unshaped loopback leg -> shaped single-hop veth leg).
"$DPI_SIM" --mode proxy --listen 127.0.0.1:18443 --upstream 10.200.1.2:19444 --block blocked.example 2>/dev/null &
PROXY_PID=$!
"$DPI_SIM" --mode proxy --listen 127.0.0.1:18445 --upstream 10.200.1.2:19443 --block blocked.example 2>/dev/null &
TPUT_PROXY_PID=$!
"$DPI_SIM" --mode proxy --listen "[::1]:18446" --upstream "[fd00:1::2]:19444" --block blocked.example 2>/dev/null &
PROXY6_PID=$!
"$DPI_SIM" --mode proxy --listen 127.0.0.1:18447 --upstream 10.200.1.2:19444 --block other.example 2>/dev/null &
PROXY_B_PID=$!

sleep 0.25

python3 - <<'PY'
import socket, struct, time

def synthetic_client_hello(sni: str) -> bytes:
    sni_b = sni.encode("ascii")
    name_len = len(sni_b)
    list_len = name_len + 3
    ext = struct.pack("!HHH", 0x0000, list_len + 2, list_len) + b"\x00" + struct.pack("!H", name_len) + sni_b
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

def split_tlsrec(hello: bytes, split_at: int) -> tuple[bytes, bytes]:
    hs = hello[5:]
    r1 = b"\x16\x03\x01" + struct.pack("!H", split_at) + hs[:split_at]
    r2 = b"\x16\x03\x01" + struct.pack("!H", len(hs) - split_at) + hs[split_at:]
    return r1, r2

def verify_dpi_bypass(family: int, addr: tuple, label: str) -> None:
    hello = synthetic_client_hello("blocked.example")

    # Baseline single-record ClientHello MUST be dropped.
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(3)
        s.connect(addr)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(hello)
        resp = s.recv(4096)
        assert resp == b"", f"{label}: expected baseline drop, got {resp!r}"

    # Segmented TLS record (tlsrec) MUST pass unmodified.
    r1, r2 = split_tlsrec(hello, 50)
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(3)
        s.connect(addr)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(r1)
        time.sleep(0.03)
        s.sendall(r2)
        data = b""
        s.settimeout(1.0)
        while len(data) < 3 + len(r1):
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        assert data.startswith(b"OK:"), f"{label}: expected OK echo, got {data!r}"

    print(f"[{label}] baseline drop + tlsrec allow: PASS")

verify_dpi_bypass(socket.AF_INET, ("127.0.0.1", 18443), "TEST-V2-E01 IPv4")
verify_dpi_bypass(socket.AF_INET6, ("::1", 18446), "TEST-V2-E04 IPv6")

# Parallel multi-policy isolation: proxy A blocks blocked.example; proxy B blocks other.example.
def check_unsegmented(addr: tuple, sni: str, expect_allow: bool) -> None:
    hello = synthetic_client_hello(sni)
    with socket.create_connection(addr, timeout=3) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(hello)
        resp = s.recv(4096)
        if expect_allow:
            assert resp.startswith(b"OK:"), f"{addr} {sni}: expected allow, got {resp!r}"
        else:
            assert resp == b"", f"{addr} {sni}: expected block, got {resp!r}"

check_unsegmented(("127.0.0.1", 18443), "blocked.example", False)
check_unsegmented(("127.0.0.1", 18443), "other.example", True)
check_unsegmented(("127.0.0.1", 18447), "blocked.example", True)
check_unsegmented(("127.0.0.1", 18447), "other.example", False)
print("[TEST-V2-E02] parallel isolated policies: PASS")

def measure(addr: tuple, nbytes: int = 16 * 1024 * 1024) -> float:
    chunk = b"x" * (64 * 1024)
    sent = 0
    t0 = time.monotonic()
    with socket.create_connection(addr, timeout=30) as s:
        while sent < nbytes:
            s.sendall(chunk)
            sent += len(chunk)
        s.shutdown(socket.SHUT_WR)
        ack = s.recv(128).decode().strip()
        assert int(ack) == nbytes, f"short transfer: {ack} != {nbytes}"
    dt = time.monotonic() - t0
    return (nbytes * 8) / (dt * 1_000_000)

direct_mbps = measure(("10.200.1.2", 19443))
proxied_mbps = measure(("127.0.0.1", 18445))
ratio = (proxied_mbps / direct_mbps) * 100.0
print(f"[TEST-V2-P03-SHAPED] 16MiB single-hop veth @100Mbit/s tbf: direct={direct_mbps:.2f} Mbps | dpi_sim_proxy={proxied_mbps:.2f} Mbps ({ratio:.1f}%)")
assert ratio >= 80.0, f"shaped throughput ratio below 80%: {ratio:.1f}%"
print("[TEST-V2-P03-SHAPED] threshold >= 80%: PASS")
PY
INNER
