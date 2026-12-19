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

ip link set lo mtu 1500 up
tc qdisc add dev lo root tbf rate 100mbit burst 128kbit latency 100ms

"$DPI_SIM" --mode throughput --listen 127.0.0.1:19443 2>/tmp/dpi_sink.log &
SINK_PID=$!
"$DPI_SIM" --mode echo --listen 127.0.0.1:19444 2>/tmp/dpi_echo.log &
ECHO_PID=$!
"$DPI_SIM" --mode proxy --listen 127.0.0.1:18443 --upstream 127.0.0.1:19444 --block blocked.example 2>/tmp/dpi_proxy.log &
PROXY_PID=$!
"$DPI_SIM" --mode proxy --listen 127.0.0.1:18445 --upstream 127.0.0.1:19443 --block blocked.example 2>/tmp/dpi_tput_proxy.log &
TPUT_PROXY_PID=$!

cleanup() {
    kill "$SINK_PID" "$ECHO_PID" "$PROXY_PID" "$TPUT_PROXY_PID" 2>/dev/null || true
    wait "$SINK_PID" "$ECHO_PID" "$PROXY_PID" "$TPUT_PROXY_PID" 2>/dev/null || true
    rm -f /tmp/dpi_sink.log /tmp/dpi_echo.log /tmp/dpi_proxy.log /tmp/dpi_tput_proxy.log
}
trap cleanup EXIT

sleep 0.2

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

hello = synthetic_client_hello("blocked.example")

# 1. Baseline single-record ClientHello MUST be dropped by dpi-sim
with socket.create_connection(("127.0.0.1", 18443), timeout=3) as s:
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(hello)
    resp = s.recv(4096)
    assert resp == b"", f"expected baseline drop, got {resp!r}"
print("[TEST-V2-E01] baseline single-record ClientHello blocked: PASS")

# 2. Segmented TLS record (tlsrec) MUST pass dpi-sim unmodified
r1, r2 = split_tlsrec(hello, 50)
with socket.create_connection(("127.0.0.1", 18443), timeout=3) as s:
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
    assert data.startswith(b"OK:"), f"expected OK echo for segmented hello, got {data!r}"
print("[TEST-V2-E01] segmented tlsrec ClientHello allowed: PASS")

# 3. Shaped 100 Mbit/s throughput (16 MiB)
def measure(port: int, nbytes: int = 16 * 1024 * 1024) -> float:
    chunk = b"x" * (64 * 1024)
    sent = 0
    t0 = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=30) as s:
        while sent < nbytes:
            s.sendall(chunk)
            sent += len(chunk)
        s.shutdown(socket.SHUT_WR)
        ack = s.recv(128).decode().strip()
        assert int(ack) == nbytes, f"short transfer: {ack} != {nbytes}"
    dt = time.monotonic() - t0
    return (nbytes * 8) / (dt * 1_000_000)

direct_mbps = measure(19443)
proxied_mbps = measure(18445)
ratio = (proxied_mbps / direct_mbps) * 100.0
print(f"[TEST-V2-P03-SHAPED] 16MiB @100Mbit/s tbf: direct={direct_mbps:.2f} Mbps | dpi_sim_proxy={proxied_mbps:.2f} Mbps ({ratio:.1f}%)")
PY
INNER
