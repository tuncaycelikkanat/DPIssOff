# Security Policy

## Supported Versions

DPIssOff is currently in **alpha** (`v0.1.x-alpha`). Security fixes are applied to the latest alpha release on `main` and `develop`.

| Version | Supported |
| :--- | :---: |
| `0.1.0-alpha.x` | Yes |
| Older pre-releases | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Report suspected vulnerabilities privately using one of the following channels:

1. **GitHub Private Vulnerability Reporting** (preferred): open a draft security advisory under the repository's **Security → Advisories** tab once public.
2. **Email / Maintainer contact**: contact the repository maintainer listed on the GitHub profile with `[DPIssOff Security]` in the subject line.

Please include:
- A clear description of the vulnerability and potential impact
- Minimal reproduction steps (synthetic/local environment only — **never** include real user `pcap` files, credentials, or private network logs)
- Affected version/commit and relevant environment details (OS, kernel, systemd version)

## Scope & Threat Model

For DPIssOff's security architecture, invariants, and explicit non-goals (such as same-UID local isolation), see:
- [docs/SECURITY.md](./docs/SECURITY.md)
- [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md)
- [docs/VM_SECURITY_EVIDENCE.md](./docs/VM_SECURITY_EVIDENCE.md)

## Safe Testing Rules

- Only test against localhost, mock services, synthetic traffic, isolated network namespaces, or virtual machines you own or have permission to test.
- DPIssOff is strictly rootless in MVP (`euid == 0` is rejected at startup), performs no TLS interception/MITM, and collects zero telemetry.
