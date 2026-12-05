#!/usr/bin/env bash
set -uo pipefail

# DPIssOff — Phase 1B Real Arch Host Test Runner
# Safety guarantees:
# - Zero sudo / root usage
# - Zero package installation
# - Zero firewall, routing, DNS, or persistent systemd modifications
# - Runs strictly on localhost/loopback, isolated userns/netns, and temp profiles

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

if [ "$(id -u)" -eq 0 ]; then
    echo "ERROR: Do not run Phase 1B PoC suite as root/sudo." >&2
    exit 1
fi

CHILD_PIDS=()
cleanup() {
    for pid in "${CHILD_PIDS[@]:-}"; do
        if kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null || true
        fi
    done
}
trap cleanup EXIT INT TERM

echo "=== DPIssOff Phase 1B Host Environment Pre-check ==="
for tool in python3 rustc cargo chromium systemd-run unshare ip; do
    if command -v "$tool" >/dev/null 2>&1; then
        echo "  [OK] $tool -> $(command -v "$tool")"
    else
        echo "  [MISSING] $tool"
    fi
done

echo ""
echo "=== 1/6 Running systemd_scope_poc.py (POC-01, POC-03) ==="
python3 research/poc/systemd_scope_poc.py || echo "WARN: systemd_scope_poc.py exited $?"

echo ""
echo "=== 2/6 Running chromium_proxy_poc.py (POC-02, POC-09) ==="
python3 research/poc/chromium_proxy_poc.py || echo "WARN: chromium_proxy_poc.py exited $?"

echo ""
echo "=== 3/6 Running netns_lab_poc.py (POC-05, POC-17) ==="
python3 research/poc/netns_lab_poc.py || echo "WARN: netns_lab_poc.py exited $?"

echo ""
echo "=== 4/6 Running rust_std_bench (zero-dep baseline) ==="
cargo run --release --manifest-path research/poc/rust_std_bench/Cargo.toml || echo "WARN: rust_std_bench exited $?"

echo ""
echo "=== 5/6 Running rust_tokio_bench (POC-13 / OQ-11) ==="
if [ -f research/poc/rust_tokio_bench/Cargo.lock ]; then
    cargo run --release --locked --manifest-path research/poc/rust_tokio_bench/Cargo.toml || echo "WARN: rust_tokio_bench exited $?"
else
    cargo run --release --manifest-path research/poc/rust_tokio_bench/Cargo.toml || echo "WARN: rust_tokio_bench exited $?"
fi

echo ""
echo "=== 6/6 Running Phase 1 regression suite (run_all.py) ==="
python3 research/run_all.py || echo "WARN: run_all.py exited $?"

echo ""
echo "=== Consolidated Phase 1B Results Summary ==="
python3 - <<'PY'
import json
from pathlib import Path

res_dir = Path("research/results")
for jf in sorted(res_dir.glob("*.json")):
    try:
        data = json.loads(jf.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"  {jf.name}: ERROR reading JSON ({exc})")
        continue
    suite = data.get("suite", jf.stem)
    if "pocs" in data and isinstance(data["pocs"], dict):
        for pid, info in data["pocs"].items():
            st = info.get("status", data.get("status", "UNKNOWN"))
            print(f"  [{st:7}] {pid} ({suite})")
    else:
        st = data.get("status", "UNKNOWN")
        print(f"  [{st:7}] {suite}")
PY
