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

HOST_RESULTS_DIR="${REPO_ROOT}/research/results/host"
RESULTS_DIR="${REPO_ROOT}/research/results"
mkdir -p "${HOST_RESULTS_DIR}" "${RESULTS_DIR}"
export DPISSOFF_RESULTS_DIR="${HOST_RESULTS_DIR}"

cleanup() {
    local rc=$?
    # Terminate any direct background descendants of this runner shell on exit
    pkill -P $$ 2>/dev/null || true
    return "$rc"
}
trap cleanup EXIT INT TERM

FAILED_STEPS=()
BLOCKED_STEPS=()

run_step() {
    local label="$1"
    local timeout_sec="$2"
    local out_json="$3"
    shift 3

    echo ""
    echo "=== ${label} ==="
    if [ -n "${out_json}" ]; then
        rm -f "${HOST_RESULTS_DIR}/${out_json}" "${RESULTS_DIR}/${out_json}"
    fi

    timeout "${timeout_sec}" "$@"
    local rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "  -> OK (${label})"
    elif [ "$rc" -eq 2 ]; then
        echo "  -> BLOCKED (${label}, rc=2)"
        BLOCKED_STEPS+=("${label}")
    elif [ "$rc" -eq 124 ]; then
        echo "  -> TIMEOUT (${label}, >${timeout_sec}s)" >&2
        FAILED_STEPS+=("${label} (timeout)")
    else
        echo "  -> FAIL (${label}, rc=${rc})" >&2
        FAILED_STEPS+=("${label} (rc=${rc})")
    fi
}

echo "=== DPIssOff Phase 1B Host Environment Pre-check ==="
for tool in python3 rustc cargo chromium systemd-run unshare ip tcpdump; do
    if command -v "$tool" >/dev/null 2>&1; then
        echo "  [OK] $tool -> $(command -v "$tool")"
    else
        echo "  [MISSING] $tool"
    fi
done

run_step "1/6 systemd_scope_poc.py (POC-01, POC-03)" 60 "systemd_scope_poc.json" \
    python3 research/poc/systemd_scope_poc.py

run_step "2/6 chromium_proxy_poc.py (POC-02, POC-09)" 60 "chromium_proxy_poc.json" \
    python3 research/poc/chromium_proxy_poc.py

run_step "3/6 netns_lab_poc.py (POC-05, POC-17)" 60 "netns_lab_poc.json" \
    python3 research/poc/netns_lab_poc.py

run_step "4/6 rust_std_bench (zero-dep baseline)" 180 "rust_std_bench.json" \
    cargo run --release --manifest-path research/poc/rust_std_bench/Cargo.toml

if [ -f research/poc/rust_tokio_bench/Cargo.lock ]; then
    run_step "5/6 rust_tokio_bench (POC-13 / OQ-11, locked)" 180 "rust_tokio_bench.json" \
        cargo run --release --locked --manifest-path research/poc/rust_tokio_bench/Cargo.toml
else
    run_step "5/6 rust_tokio_bench (POC-13 / OQ-11)" 180 "rust_tokio_bench.json" \
        cargo run --release --manifest-path research/poc/rust_tokio_bench/Cargo.toml
fi

echo ""
echo "=== 6/6 Running Phase 1 regression suite (run_all.py) ==="
for stale in launcher_lifecycle.json proxy_isolation.json security_access.json ipv4_ipv6_dns.json tcp_protocol.json performance_limits.json; do
    rm -f "${HOST_RESULTS_DIR}/${stale}" "${RESULTS_DIR}/${stale}"
done
timeout 180 python3 research/run_all.py
run_all_rc=$?
if [ "$run_all_rc" -ne 0 ]; then
    echo "  -> FAIL (run_all.py, rc=${run_all_rc})" >&2
    FAILED_STEPS+=("6/6 run_all.py (rc=${run_all_rc})")
else
    echo "  -> OK (run_all.py)"
fi

# Mirror fresh host results into top-level research/results/ as well
cp -f "${HOST_RESULTS_DIR}"/*.json "${RESULTS_DIR}/" 2>/dev/null || true

echo ""
echo "=== Reconciling Central Evidence Table (aggregate_results.py) ==="
python3 research/aggregate_results.py --results-dir "${RESULTS_DIR}"
agg_rc=$?

echo ""
echo "=== Runner Summary ==="
echo "  Blocked steps: ${#BLOCKED_STEPS[@]}"
for b in "${BLOCKED_STEPS[@]}"; do
    echo "    - $b"
done
echo "  Failed steps : ${#FAILED_STEPS[@]}"
for f in "${FAILED_STEPS[@]}"; do
    echo "    - $f"
done

if [ "${#FAILED_STEPS[@]}" -gt 0 ] || [ "$agg_rc" -ne 0 ]; then
    exit 1
fi
exit 0
