#!/usr/bin/env python3
"""Central evidence-based PoC aggregator for DPIssOff (POC-01..POC-17).

Aggregates per-suite JSON artifacts with strict provenance tracking:
- Prefers real host results under `research/results/host/` (unless top-level JSONs
  in `research/results/` carry `"environment": {"kind": "host"}`).
- Never lets sandbox runs overwrite or downgrade verified host evidence.
- Never blindly coerces "FAIL" to "PASS"; any failed required check yields `FAIL`.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _env_kind(data: dict[str, Any], default_kind: str) -> str:
    env = data.get("environment")
    if isinstance(env, dict) and isinstance(env.get("kind"), str):
        return env["kind"]
    return default_kind


def _load_suites(results_root: Path) -> tuple[dict[str, dict[str, Any]], dict[str, str], dict[str, str]]:
    """Load suite JSONs, returning (suites_data, suite_env, suite_ref_path)."""
    host_dir = results_root / "host"
    suites: dict[str, dict[str, Any]] = {}
    suite_env: dict[str, str] = {}
    suite_ref: dict[str, str] = {}

    if host_dir.is_dir():
        for jf in sorted(host_dir.glob("*.json")):
            try:
                data = json.loads(jf.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            suites[jf.stem] = data
            suite_env[jf.stem] = _env_kind(data, "host")
            suite_ref[jf.stem] = f"research/results/host/{jf.name}"

    for jf in sorted(results_root.glob("*.json")):
        if jf.name == "aggregated_poc_status.json":
            continue
        try:
            data = json.loads(jf.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        stem = jf.stem
        top_kind = _env_kind(data, "sandbox")
        # Never allow sandbox runs in results/ to override verified host/ results.
        if stem in suites and suite_env[stem] == "host" and top_kind != "host":
            continue
        if stem not in suites or top_kind == "host":
            suites[stem] = data
            suite_env[stem] = top_kind
            suite_ref[stem] = f"research/results/{jf.name}"

    return suites, suite_env, suite_ref


def _compute_status(
    required_checks: list[str],
    passed: list[str],
    failed: list[str],
    blocked: list[str],
) -> str:
    if failed:
        return "FAIL"
    if not passed and blocked:
        return "BLOCKED"
    if not passed and not blocked:
        return "NOT RUN"
    if not blocked and set(required_checks).issubset(set(passed)):
        return "PASS"
    return "PARTIAL"


def _combine_envs(envs: list[str]) -> str:
    uniq = sorted(set(e for e in envs if e))
    if not uniq:
        return "unknown"
    if len(uniq) == 1:
        return uniq[0]
    return "+".join(uniq)


def _record(
    passed: list[str],
    failed: list[str],
    blocked: list[str],
    name: str,
    state: str,
) -> None:
    if state == "pass":
        passed.append(name)
    elif state == "fail":
        failed.append(name)
    elif state == "blocked":
        blocked.append(name)


def aggregate(results_root: Path) -> dict[str, Any]:
    suites, suite_env, suite_ref = _load_suites(results_root)

    def poc_block(suite_name: str, poc_id: str) -> dict[str, Any]:
        return suites.get(suite_name, {}).get("pocs", {}).get(poc_id, {})

    def ref(suite_name: str) -> str | None:
        return suite_ref.get(suite_name)

    entries: list[dict[str, Any]] = []

    def add_entry(
        poc_id: str,
        title: str,
        required: list[str],
        passed: list[str],
        failed: list[str],
        blocked: list[str],
        used_suites: list[str],
        limitations: list[str],
    ) -> None:
        refs = [suite_ref[s] for s in used_suites if s in suite_ref]
        envs = [suite_env[s] for s in used_suites if s in suite_env]
        entries.append(
            {
                "poc_id": poc_id,
                "title": title,
                "required_checks": required,
                "passed_checks": passed,
                "failed_checks": failed,
                "blocked_checks": blocked,
                "evidence_references": refs,
                "environment": _combine_envs(envs),
                "final_status": _compute_status(required, passed, failed, blocked),
                "remaining_limitations": limitations,
            }
        )

    # POC-01
    p01_ll = poc_block("launcher_lifecycle", "POC-01").get("checks", {})
    sd_data = suites.get("systemd_scope_poc", {})
    sd_checks = sd_data.get("checks", {})
    req = [
        "argv_metachar_literal_preserved",
        "no_all_proxy_env_leak",
        "canonicalize_and_lockfile_single_instance_exit6",
        "systemd_user_scope_app_slice",
        "usr_bin_discord_wrapper_inspection",
    ]
    pa, fa, bl = [], [], []
    if p01_ll:
        _record(pa, fa, bl, "argv_metachar_literal_preserved", "pass" if p01_ll.get("argv_metachar_literal_preserved") else "fail")
        _record(pa, fa, bl, "no_all_proxy_env_leak", "pass" if p01_ll.get("no_all_proxy_env_leak") else "fail")
        _record(pa, fa, bl, "canonicalize_and_lockfile_single_instance_exit6", "pass" if p01_ll.get("canonicalize_and_lockfile_single_instance_exit6") else "fail")
        if sd_data.get("status") == "BLOCKED":
            _record(pa, fa, bl, "systemd_user_scope_app_slice", "blocked")
        elif sd_checks:
            ok = bool(sd_checks.get("in_app_slice")) and bool(sd_checks.get("child_inherited_same_scope"))
            _record(pa, fa, bl, "systemd_user_scope_app_slice", "pass" if ok else "fail")
        else:
            _record(pa, fa, bl, "systemd_user_scope_app_slice", "pass" if p01_ll.get("systemd_user_scope_rc") == 0 else "blocked")
        _record(pa, fa, bl, "usr_bin_discord_wrapper_inspection", "pass" if p01_ll.get("usr_bin_discord_present") else "blocked")
    add_entry(
        "POC-01",
        "Rootless Launcher, Env Scope & systemd app.slice",
        req, pa, fa, bl,
        ["launcher_lifecycle", "systemd_scope_poc"],
        (["/usr/bin/discord not installed on host; wrapper tested via synthetic executable/symlink."] if "usr_bin_discord_wrapper_inspection" in bl else []),
    )

    # POC-02
    p02_pi = poc_block("proxy_isolation", "POC-02").get("checks", {})
    chr_data = suites.get("chromium_proxy_poc", {})
    chr_checks = chr_data.get("checks", {})
    req = [
        "synthetic_chromium_socks5_routing",
        "synthetic_node_tcp_bypass",
        "synthetic_native_udp_bypass",
        "real_chromium_proxy_server",
        "live_discord_client",
    ]
    pa, fa, bl = [], [], []
    if p02_pi:
        syn_chr = p02_pi.get("chromium_socks5_rc") == 0 and p02_pi.get("chromium_sni_captured_by_proxy") and p02_pi.get("chromium_payload_intact")
        _record(pa, fa, bl, "synthetic_chromium_socks5_routing", "pass" if syn_chr else "fail")
        _record(pa, fa, bl, "synthetic_node_tcp_bypass", "pass" if p02_pi.get("proxy_ignoring_node_tcp_bypassed_proxy") else "fail")
        _record(pa, fa, bl, "synthetic_native_udp_bypass", "pass" if p02_pi.get("native_udp_bypassed_proxy") else "fail")
        if chr_data.get("status") == "BLOCKED" or not chr_data:
            _record(pa, fa, bl, "real_chromium_proxy_server", "blocked")
        elif chr_data.get("status") == "PASS" and chr_checks.get("chromium_dom_received_marker"):
            _record(pa, fa, bl, "real_chromium_proxy_server", "pass")
        else:
            _record(pa, fa, bl, "real_chromium_proxy_server", "fail")
        _record(pa, fa, bl, "live_discord_client", "pass" if p02_pi.get("live_discord_tested") else "blocked")
    add_entry(
        "POC-02",
        "App Proxy Routing Split (Chromium vs Node/UDP)",
        req, pa, fa, bl,
        ["proxy_isolation", "chromium_proxy_poc"],
        (["Closed-source Discord/Electron client not installed; Chromium --proxy-server verified with local HTTP only."] if "live_discord_client" in bl else []),
    )

    # POC-03
    p03_ll = poc_block("launcher_lifecycle", "POC-03").get("checks", {})
    req = [
        "parent_start_time_recorded",
        "parent_pidfd_signaled_exit",
        "child_survived_parent_exit",
        "child_pidfd_signaled_exit",
        "systemd_cgroup_events_cleanup",
    ]
    pa, fa, bl = [], [], []
    if p03_ll:
        for k in req[:4]:
            _record(pa, fa, bl, k, "pass" if p03_ll.get(k) else "fail")
        if not sd_data or sd_data.get("status") == "BLOCKED":
            _record(pa, fa, bl, "systemd_cgroup_events_cleanup", "blocked")
        else:
            sd_ok = (
                sd_checks.get("in_app_slice") is True
                and sd_checks.get("child_inherited_same_scope") is True
                and sd_checks.get("populated_while_alive") == "1"
                and sd_checks.get("populated_after_exit_or_collected") in ("0", "collected")
                and sd_checks.get("independent_scope_b_unaffected") is True
            )
            _record(pa, fa, bl, "systemd_cgroup_events_cleanup", "pass" if sd_ok else "fail")
    lims = []
    if "systemd_cgroup_events_cleanup" in fa:
        lims.append(
            f"Host systemd_scope_poc reported populated_after_exit_or_collected={sd_checks.get('populated_after_exit_or_collected')!r}; "
            "fixed in systemd_scope_poc.py (re-run ./research/run_phase1b.sh on host to verify)."
        )
    elif "systemd_cgroup_events_cleanup" in bl:
        lims.append("systemd --user cgroup.events blocked outside systemd user session.")
    add_entry(
        "POC-03",
        "Session Lifecycle Tracking (pidfd + systemd cgroup.events)",
        req, pa, fa, bl,
        ["launcher_lifecycle", "systemd_scope_poc"],
        lims,
    )

    # POC-04
    p04 = poc_block("proxy_isolation", "POC-04").get("checks", {})
    req = [
        "distinct_ephemeral_ports",
        "zero_profile_crosstalk",
        "quota_enforced_when_full",
        "unsupported_cmds_0x07",
        "session_c_healthy_after_a_stopped",
    ]
    pa, fa, bl = [], [], []
    if p04:
        _record(pa, fa, bl, "distinct_ephemeral_ports", "pass" if p04.get("distinct_ephemeral_ports") else "fail")
        _record(pa, fa, bl, "zero_profile_crosstalk", "pass" if p04.get("zero_profile_crosstalk") else "fail")
        _record(pa, fa, bl, "quota_enforced_when_full", "pass" if p04.get("quota_enforced_when_full") else "fail")
        cmds_ok = p04.get("udp_associate_reply_code") == "0x7" and p04.get("bind_reply_code") == "0x7"
        _record(pa, fa, bl, "unsupported_cmds_0x07", "pass" if cmds_ok else "fail")
        _record(pa, fa, bl, "session_c_healthy_after_a_stopped", "pass" if p04.get("session_c_healthy_after_a_stopped") else "fail")
    add_entry(
        "POC-04",
        "Concurrent Multi-Session Isolation & Quotas",
        req, pa, fa, bl,
        ["proxy_isolation"],
        ["Validated using Python asyncio test proxy harness on loopback."],
    )

    # POC-05
    p05_pi = poc_block("proxy_isolation", "POC-05").get("checks", {})
    ns_data = suites.get("netns_lab_poc", {})
    ns_checks = ns_data.get("checks", {})
    req = [
        "loopback_app_a_via_proxy_a",
        "loopback_app_b_unselected_direct",
        "loopback_app_c_via_proxy_c",
        "no_global_proxy_env_set",
        "isolated_netns_selectivity",
    ]
    pa, fa, bl = [], [], []
    if p05_pi:
        _record(pa, fa, bl, "loopback_app_a_via_proxy_a", "pass" if p05_pi.get("app_a_via_proxy_a") else "fail")
        _record(pa, fa, bl, "loopback_app_b_unselected_direct", "pass" if p05_pi.get("app_b_unselected_direct_and_unaffected") else "fail")
        _record(pa, fa, bl, "loopback_app_c_via_proxy_c", "pass" if p05_pi.get("app_c_via_proxy_c") else "fail")
        _record(pa, fa, bl, "no_global_proxy_env_set", "pass" if p05_pi.get("no_global_proxy_env_set") else "fail")
        if not ns_data or ns_data.get("status") == "BLOCKED":
            _record(pa, fa, bl, "isolated_netns_selectivity", "blocked")
        elif ns_data.get("status") == "PASS" and ns_checks.get("lo_up_and_isolated"):
            _record(pa, fa, bl, "isolated_netns_selectivity", "pass")
        else:
            _record(pa, fa, bl, "isolated_netns_selectivity", "fail")
    lims = []
    if "isolated_netns_selectivity" in fa:
        lims.append(
            f"Host netns_lab_poc failed (rc={ns_data.get('status')}, err={ns_data.get('stderr', '')[:120]!r}); "
            "fixed via netns_inner.py (re-run ./research/run_phase1b.sh on host to verify)."
        )
    elif "isolated_netns_selectivity" in bl:
        lims.append("unshare --user --net blocked in sandbox environment.")
    add_entry(
        "POC-05",
        "Unselected App Non-Interference & netns Selectivity",
        req, pa, fa, bl,
        ["proxy_isolation", "netns_lab_poc"],
        lims,
    )

    # POC-06
    p06 = poc_block("security_access", "POC-06").get("checks", {})
    req = [
        "all_ssrf_rejected_0x02",
        "flip_rebind_single_resolver_call",
        "flip_rebind_connected_to_first_ip_only",
        "proxy_survived_malformed_socks5",
    ]
    pa, fa, bl = [], [], []
    if p06:
        _record(pa, fa, bl, "all_ssrf_rejected_0x02", "pass" if p06.get("all_ssrf_rejected_0x02") else "fail")
        _record(pa, fa, bl, "flip_rebind_single_resolver_call", "pass" if p06.get("flip_rebind_resolver_calls") == 1 else "fail")
        _record(pa, fa, bl, "flip_rebind_connected_to_first_ip_only", "pass" if p06.get("flip_rebind_connected_to_first_ip_only") else "fail")
        _record(pa, fa, bl, "proxy_survived_malformed_socks5", "pass" if p06.get("proxy_survived_malformed_socks5") else "fail")
    add_entry(
        "POC-06",
        "SSRF CIDR Filter, ::ffff Unwrap & DNS Rebinding Guard",
        req, pa, fa, bl,
        ["security_access"],
        ["Uses mock DNS resolver and loopback test harness."],
    )

    # POC-07
    p07 = poc_block("security_access", "POC-07").get("checks", {})
    req = [
        "sock_diag_and_proc_ipv4",
        "sock_diag_and_proc_ipv6",
        "fail_closed_on_lookup_failure",
        "same_uid_boundary_confirmed",
        "cross_user_multi_uid_vm_tested",
    ]
    pa, fa, bl = [], [], []
    if p07:
        diag = p07.get("sock_diag_and_proc_v4_v6", {})
        _record(pa, fa, bl, "sock_diag_and_proc_ipv4", "pass" if diag.get("127.0.0.1", {}).get("matched_geteuid") else "fail")
        _record(pa, fa, bl, "sock_diag_and_proc_ipv6", "pass" if diag.get("::1", {}).get("matched_geteuid") else "fail")
        _record(pa, fa, bl, "fail_closed_on_lookup_failure", "pass" if p07.get("fail_closed_on_lookup_failure") else "fail")
        _record(pa, fa, bl, "same_uid_boundary_confirmed", "pass" if p07.get("same_uid_port_discovered_in_proc_and_accepted") else "fail")
        _record(pa, fa, bl, "cross_user_multi_uid_vm_tested", "pass" if p07.get("cross_user_multi_uid_vm_tested") else "blocked")
    add_entry(
        "POC-07",
        "NETLINK_SOCK_DIAG Cross-UID Boundary & Same-UID Limit",
        req, pa, fa, bl,
        ["security_access"],
        (["Single-user host lacks UID 1001 vs UID 1000 + hidepid=2 VM; same-UID /proc port discovery risk empirically confirmed."] if "cross_user_multi_uid_vm_tested" in bl else []),
    )

    # POC-08
    p08 = poc_block("ipv4_ipv6_dns", "POC-08").get("checks", {})
    req = ["dual_stack_v4_v6_combinations", "ipv4_mapped_v6_canonicalized"]
    pa, fa, bl = [], [], []
    if p08:
        combos = p08.get("dual_stack_combinations", {})
        _record(pa, fa, bl, "dual_stack_v4_v6_combinations", "pass" if combos and all(combos.values()) else "fail")
        _record(pa, fa, bl, "ipv4_mapped_v6_canonicalized", "pass" if p08.get("ipv4_mapped_v6_canonicalized") else "fail")
    add_entry(
        "POC-08",
        "IPv4 / IPv6 Dual-Stack Parity",
        req, pa, fa, bl,
        ["ipv4_ipv6_dns"],
        ["Validated on loopback interfaces (127.0.0.1 and ::1)."],
    )

    # POC-09
    p09 = poc_block("ipv4_ipv6_dns", "POC-09").get("checks", {})
    req = [
        "mock_valid_domain_echo_ok",
        "nxdomain_reply_0x04",
        "dns_timeout_reply_0x04",
        "multi_ip_with_private_rejected_0x02",
        "multi_ip_all_validated",
        "invalid_non_ascii_hostname_rejected",
        "real_chromium_delegated_dns_atyp_0x03",
        "real_electron_async_dns",
    ]
    pa, fa, bl = [], [], []
    if p09:
        _record(pa, fa, bl, "mock_valid_domain_echo_ok", "pass" if (p09.get("valid_domain_rc") == 0 and p09.get("valid_domain_echo_ok")) else "fail")
        _record(pa, fa, bl, "nxdomain_reply_0x04", "pass" if p09.get("nxdomain_reply_code") == "0x4" else "fail")
        _record(pa, fa, bl, "dns_timeout_reply_0x04", "pass" if p09.get("dns_timeout_reply_code") == "0x4" else "fail")
        _record(pa, fa, bl, "multi_ip_with_private_rejected_0x02", "pass" if p09.get("multi_ip_with_private_rejected_0x02") else "fail")
        _record(pa, fa, bl, "multi_ip_all_validated", "pass" if p09.get("multi_ip_all_validated") else "fail")
        _record(pa, fa, bl, "invalid_non_ascii_hostname_rejected", "pass" if p09.get("invalid_non_ascii_hostname_rejected") else "fail")
        if chr_data.get("status") == "BLOCKED" or not chr_data:
            _record(pa, fa, bl, "real_chromium_delegated_dns_atyp_0x03", "blocked")
        elif chr_checks.get("chromium_delegated_dns_atyp_0x03") is True:
            _record(pa, fa, bl, "real_chromium_delegated_dns_atyp_0x03", "pass")
        else:
            _record(pa, fa, bl, "real_chromium_delegated_dns_atyp_0x03", "fail")
        _record(pa, fa, bl, "real_electron_async_dns", "pass" if p09.get("real_electron_async_dns_tested") else "blocked")
    add_entry(
        "POC-09",
        "Remote DNS ATYP 0x03 Delegation & Guardrails (OQ-12)",
        req, pa, fa, bl,
        ["ipv4_ipv6_dns", "chromium_proxy_poc"],
        (["Electron async DNS UDP/53 leak check pending Electron/Discord client test."] if "real_electron_async_dns" in bl else []),
    )

    # POC-10
    p10 = poc_block("tcp_protocol", "POC-10").get("checks", {})
    req = ["half_close_4k_intact", "stalled_half_close_reap_in_bounds", "zero_fd_leak"]
    pa, fa, bl = [], [], []
    if p10:
        _record(pa, fa, bl, "half_close_4k_intact", "pass" if p10.get("half_close_4k_intact") else "fail")
        reap_ms = p10.get("stalled_half_close_reap_ms", -1)
        _record(pa, fa, bl, "stalled_half_close_reap_in_bounds", "pass" if 250.0 <= reap_ms <= 1000.0 else "fail")
        _record(pa, fa, bl, "zero_fd_leak", "pass" if p10.get("fd_after", 1) <= p10.get("fd_before", 0) else "fail")
    add_entry(
        "POC-10",
        "TCP Half-Close (SHUT_WR) & Timeout Reap",
        req, pa, fa, bl,
        ["tcp_protocol"],
        ["Validated with scaled 0.35s test half_close_timeout."],
    )

    # POC-11
    p11 = poc_block("tcp_protocol", "POC-11").get("checks", {})
    req = ["banner_received", "first_byte_latency_under_50ms", "bidirectional_after_banner_ok", "fastpath_counter_eq_1"]
    pa, fa, bl = [], [], []
    if p11:
        _record(pa, fa, bl, "banner_received", "pass" if p11.get("banner_received") else "fail")
        _record(pa, fa, bl, "first_byte_latency_under_50ms", "pass" if p11.get("first_byte_latency_ms", 9999) < 50.0 else "fail")
        _record(pa, fa, bl, "bidirectional_after_banner_ok", "pass" if p11.get("bidirectional_after_banner_ok") else "fail")
        _record(pa, fa, bl, "fastpath_counter_eq_1", "pass" if p11.get("fastpath_counter") == 1 else "fail")
    add_entry(
        "POC-11",
        "Server-Speaks-First Immediate Fastpath",
        req, pa, fa, bl,
        ["tcp_protocol"],
        [],
    )

    # POC-12
    p12 = poc_block("tcp_protocol", "POC-12").get("checks", {})
    req = [
        "handshake_timeout_closed",
        "upstream_refused_0x05",
        "partial_rw_intact",
        "backpressure_256k_bytes",
        "tcp_rst_handled",
        "idle_timeout_closed",
        "zero_fd_leak",
    ]
    pa, fa, bl = [], [], []
    if p12:
        _record(pa, fa, bl, "handshake_timeout_closed", "pass" if p12.get("handshake_timeout_closed") else "fail")
        _record(pa, fa, bl, "upstream_refused_0x05", "pass" if p12.get("upstream_refused_0x05") else "fail")
        _record(pa, fa, bl, "partial_rw_intact", "pass" if p12.get("partial_rw_intact") else "fail")
        _record(pa, fa, bl, "backpressure_256k_bytes", "pass" if p12.get("backpressure_256k_bytes") == 262144 else "fail")
        _record(pa, fa, bl, "tcp_rst_handled", "pass" if p12.get("tcp_rst_handled") else "fail")
        _record(pa, fa, bl, "idle_timeout_closed", "pass" if p12.get("idle_timeout_closed") else "fail")
        _record(pa, fa, bl, "zero_fd_leak", "pass" if p12.get("fd_end", 1) <= p12.get("fd_start", 0) else "fail")
    add_entry(
        "POC-12",
        "Connection Timeouts, Partial R/W, Backpressure & RST",
        req, pa, fa, bl,
        ["tcp_protocol"],
        ["Uses scaled short timeouts on loopback mock blackhole/RST servers."],
    )

    # POC-13
    p13_py = poc_block("performance_limits", "POC-13").get("measurements", {})
    tokio_data = suites.get("rust_tokio_bench", {})
    std_data = suites.get("rust_std_bench", {})
    req = [
        "python_asyncio_256_conns",
        "rust_std_baseline_measured",
        "rust_tokio_256_of_256_conns",
        "rust_tokio_max_blocking_threads_16",
        "rust_tokio_rss_within_targets",
        "rust_tokio_fd_cleanup",
    ]
    pa, fa, bl = [], [], []
    lims = []
    if p13_py:
        py_scale = p13_py.get("concurrency_scaling", [])
        py_256 = next((x for x in py_scale if x.get("concurrent_connections") == 256), {})
        _record(pa, fa, bl, "python_asyncio_256_conns", "pass" if py_256.get("opened_ok") == 256 else "fail")
    if std_data:
        std_m = std_data.get("measurements", {})
        std_scale = std_m.get("concurrency_scaling", [])
        std_256 = next((x for x in std_scale if x.get("concurrent_connections") == 256), {})
        _record(pa, fa, bl, "rust_std_baseline_measured", "pass" if std_scale else "fail")
        if std_256 and std_256.get("opened_ok", 0) < 256:
            lims.append(
                f"Comparison baseline rust_std_bench (thread-per-conn) reached only "
                f"{std_256.get('opened_ok')}/256 connections ({std_256.get('threads')} OS threads), "
                "confirming Tokio current_thread + Semaphore is required."
            )
    else:
        _record(pa, fa, bl, "rust_std_baseline_measured", "blocked")
    if tokio_data:
        tm = tokio_data.get("measurements", {})
        t_scale = tm.get("concurrency_scaling", [])
        t_256 = next((x for x in t_scale if x.get("concurrent_connections") == 256), {})
        _record(pa, fa, bl, "rust_tokio_256_of_256_conns", "pass" if t_256.get("opened_ok") == 256 else "fail")
        peak_th = tm.get("peak_threads_under_32_blocking", 999)
        _record(pa, fa, bl, "rust_tokio_max_blocking_threads_16", "pass" if peak_th <= 17 else "fail")
        idle_rss = tm.get("idle", {}).get("vm_rss_mib", 999.0)
        c256_rss = t_256.get("vm_rss_mib", 999.0)
        _record(pa, fa, bl, "rust_tokio_rss_within_targets", "pass" if (idle_rss <= 15.0 and c256_rss <= 35.0) else "fail")
        base_fds = tm.get("idle", {}).get("base_fds", -1)
        after_fds = tm.get("fds_after_scaling", -2)
        _record(pa, fa, bl, "rust_tokio_fd_cleanup", "pass" if (base_fds > 0 and after_fds <= base_fds) else "fail")
    else:
        for k in req[2:]:
            _record(pa, fa, bl, k, "blocked")
        lims.append("rust_tokio_bench.json missing (Tokio dependency cannot be fetched offline in sandbox).")
    add_entry(
        "POC-13",
        "Performance, RSS, FD Scaling & max_blocking_threads(16) (OQ-11)",
        req, pa, fa, bl,
        ["performance_limits", "rust_std_bench", "rust_tokio_bench"],
        lims,
    )

    # POC-14
    p14 = poc_block("launcher_lifecycle", "POC-14").get("checks", {})
    req = ["sigint_graceful_cleanup_0700_0600", "sigterm_graceful_cleanup_0700_0600"]
    pa, fa, bl = [], [], []
    if p14:
        for sig, k in (("SIGINT", req[0]), ("SIGTERM", req[1])):
            d = p14.get(sig, {})
            ok = (
                d.get("rc") == 0
                and d.get("dir_mode") == "0o700"
                and d.get("file_mode") == "0o600"
                and d.get("listener_alive_before")
                and d.get("listener_closed_after")
                and d.get("session_json_deleted")
            )
            _record(pa, fa, bl, k, "pass" if ok else "fail")
    add_entry(
        "POC-14",
        "Graceful Shutdown (SIGINT/SIGTERM) & Runtime Permissions",
        req, pa, fa, bl,
        ["launcher_lifecycle"],
        [],
    )

    # POC-15
    p15 = poc_block("launcher_lifecycle", "POC-15").get("checks", {})
    req = [
        "sigkill_listener_closed",
        "other_session_unaffected",
        "stale_and_pid_reuse_pruned_safely",
        "partial_startup_rejection_clean",
        "fresh_session_restart_ok",
    ]
    pa, fa, bl = [], [], []
    if p15:
        _record(pa, fa, bl, "sigkill_listener_closed", "pass" if p15.get("sigkill_listener_closed") else "fail")
        _record(pa, fa, bl, "other_session_unaffected", "pass" if p15.get("other_session_unaffected") else "fail")
        pruned = set(p15.get("pruned_sessions", []))
        prune_ok = {"sess_a", "sess_reused"}.issubset(pruned) and bool(p15.get("innocent_pid_reuse_target_untouched"))
        _record(pa, fa, bl, "stale_and_pid_reuse_pruned_safely", "pass" if prune_ok else "fail")
        _record(pa, fa, bl, "partial_startup_rejection_clean", "pass" if p15.get("partial_startup_rejection_clean") else "fail")
        _record(pa, fa, bl, "fresh_session_restart_ok", "pass" if p15.get("fresh_session_restart_ok") else "fail")
    add_entry(
        "POC-15",
        "Crash Recovery (SIGKILL), Stale Pruning & PID-Reuse Safety",
        req, pa, fa, bl,
        ["launcher_lifecycle"],
        [],
    )

    # POC-16
    p16 = poc_block("tcp_protocol", "POC-16").get("checks", {})
    req = [
        "synthetic_tls_sni_ok",
        "synthetic_http_host_ok",
        "oversized_16kib_bounded",
        "malformed_200_zero_exceptions",
        "fail_open_binary_sha256_match",
    ]
    pa, fa, bl = [], [], []
    if p16:
        _record(pa, fa, bl, "synthetic_tls_sni_ok", "pass" if p16.get("synthetic_tls_sni_ok") else "fail")
        _record(pa, fa, bl, "synthetic_http_host_ok", "pass" if p16.get("synthetic_http_host_ok") else "fail")
        _record(pa, fa, bl, "oversized_16kib_bounded", "pass" if p16.get("oversized_16kib_bounded") else "fail")
        _record(pa, fa, bl, "malformed_200_zero_exceptions", "pass" if p16.get("malformed_200_exceptions") == 0 else "fail")
        _record(pa, fa, bl, "fail_open_binary_sha256_match", "pass" if p16.get("fail_open_binary_sha256_match") else "fail")
    add_entry(
        "POC-16",
        "Bounded <=16 KiB Parser & Fail-Open Binary Relay",
        req, pa, fa, bl,
        ["tcp_protocol"],
        ["Synthetic inputs only; NOT a proof of ISP DPI evasion efficacy."],
    )

    # POC-17
    req = [
        "unshare_userns_netns_lo_up",
        "inner_tcp_poc10_poc11_pass",
        "tcpdump_wire_capture",
    ]
    pa, fa, bl = [], [], []
    lims = []
    if not ns_data:
        for k in req:
            _record(pa, fa, bl, k, "blocked")
        lims.append("netns_lab_poc.json not available.")
    elif ns_data.get("status") == "BLOCKED":
        for k in req:
            _record(pa, fa, bl, k, "blocked")
        lims.append("unshare --user --map-root-user --net blocked in sandbox environment.")
    else:
        inner = ns_checks.get("inner_selectivity_and_tcp", {})
        _record(pa, fa, bl, "unshare_userns_netns_lo_up", "pass" if ns_checks.get("lo_up_and_isolated") else "fail")
        inner_ok = inner.get("poc10") == "PASS" and inner.get("poc11") == "PASS"
        _record(pa, fa, bl, "inner_tcp_poc10_poc11_pass", "pass" if inner_ok else "fail")
        td_status = ns_checks.get("tcpdump_status")
        td_pkts = ns_checks.get("tcpdump_packets_captured", 0)
        td_rc = ns_checks.get("tcpdump_in_userns_rc")
        if td_status == "captured" and isinstance(td_pkts, int) and td_pkts > 0 and ns_checks.get("lo_up_and_isolated"):
            _record(pa, fa, bl, "tcpdump_wire_capture", "pass")
        elif td_status == "unavailable" or (td_rc == 127 and ns_data.get("status") == "PASS"):
            _record(pa, fa, bl, "tcpdump_wire_capture", "blocked")
            lims.append("tcpdump binary not installed inside netns environment.")
        else:
            _record(pa, fa, bl, "tcpdump_wire_capture", "fail")
            lims.append(
                f"Host netns_lab_poc failed wire observation (lo_up={ns_checks.get('lo_up_and_isolated')}, "
                f"tcpdump_rc={td_rc}, err={ns_data.get('stderr', '')[:120]!r}); fixed via netns_inner.py (re-run on host)."
            )
    add_entry(
        "POC-17",
        "Isolated netns TCP & tcpdump Wire Observation",
        req, pa, fa, bl,
        ["netns_lab_poc", "tcp_protocol"],
        lims,
    )

    counts = {"PASS": 0, "PARTIAL": 0, "FAIL": 0, "BLOCKED": 0, "NOT RUN": 0}
    for e in entries:
        st = e["final_status"]
        counts[st] = counts.get(st, 0) + 1

    return {
        "schema_version": 1,
        "counts": counts,
        "total_pocs": len(entries),
        "pocs": {e["poc_id"]: e for e in entries},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Aggregate DPIssOff Phase 1 & 1B PoC evidence.")
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "results",
        help="Path to results directory (default: research/results)",
    )
    args = parser.parse_args()
    out = aggregate(args.results_dir)
    out_path = args.results_dir / "aggregated_poc_status.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")

    print("=== Aggregated PoC Evidence Status (17 PoCs) ===")
    for pid, entry in out["pocs"].items():
        print(
            f"  [{entry['final_status']:7}] {pid} ({entry['environment']:7}) "
            f"pass={len(entry['passed_checks'])} fail={len(entry['failed_checks'])} blocked={len(entry['blocked_checks'])}"
        )
    print("Counts:", out["counts"])
    return 1 if out["counts"]["FAIL"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
