# DPIssOff — Phase 1 Proof of Concept (`research/`)

This directory contains reproducible test code and sanitized results for the **Phase 1 Proof of Concept (`POC-01`..`POC-17`)** verification experiments defined in `docs/POC_PLAN.md`.

## Security and Scope Boundaries
- **Not production code:** Code under `research/` consists solely of isolated PoC tests written to validate architectural assumptions.
- **Local and synthetic traffic only:** All experiments use IPv4/IPv6 loopback (`127.0.0.1`, `::1`), Unix sockets, local mock servers, and synthetic fixtures.
- **No system modifications:** No root/`sudo`, firewall (`nftables`/`iptables`), routing, system DNS, or persistent `systemd` service changes are made.
- **No DPI manipulation:** This PoC suite contains no operational DPI circumvention or fake packet injection; it validates only standard TCP/SOCKS5 handling, bounded protocol parsing, security boundaries, session lifecycle, and resource consumption.
- **Real Discord sessions untouched:** All application tests are executed using synthetic test processes.

## Running

To run all PoC groups independently:
```bash
python3 research/run_all.py
```

To run a single experiment group:
```bash
python3 research/poc/launcher_lifecycle.py
python3 research/poc/proxy_isolation.py
python3 research/poc/security_access.py
python3 research/poc/ipv4_ipv6_dns.py
python3 research/poc/tcp_protocol.py
python3 research/poc/performance_limits.py
```

## File Map
- [ENVIRONMENT.md](./ENVIRONMENT.md): Hardware/software specs and sandbox constraints of the test environment.
- [POC_SUMMARY.md](./POC_SUMMARY.md): `POC-01`..`POC-17` central results table, discrepancy analysis, and Architecture Freeze assessment.
- `poc/`: Reproducible Python 3 PoC modules and shared test helper (`common.py`).
- `results/`: Sanitized JSON experiment outputs (personal username, hostname, and private paths stripped).
