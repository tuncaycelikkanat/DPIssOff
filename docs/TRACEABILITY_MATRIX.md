# DPIssOff — İzlenebilirlik Matrisi (`TRACEABILITY_MATRIX`)

Bu belge Architecture V2'deki tüm `REQ-V2-*` gereksinimleri, V1 denetim bulguları (`ARCH-001`..`DOC-001`), V2 ADR'leri (`ADR-V2-001`..`009`), yol haritası görevleri (`T-V2-*`) ve PoC/Test hedefleri arasındaki uçtan uca izlenebilirliği doğrular.

---

## 1. Ana İzlenebilirlik Matrisi

| Requirement | Audit Finding | ADR | Task / Milestone | PoC / Test | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-V2-F01` (Profil seçimi & şema) | `ARCH-001`, `DOC-001` | `ADR-V2-002` | `M2` (`T-V2-3.4`, `4.2`), `M6` (`4.5`) | `TEST-V2-U04`, `TEST-V2-F03`, `TEST-V2-I06` | `SPECIFIED IN V2` |
| `REQ-V2-F02` (Rootless launcher & flag) | `ISO-001`, `COMPAT-002` | `ADR-V2-003` | `T-V2-1.1`, `M5` (`T-V2-4.1`), `M7` | `POC-01`, `POC-02`, `TEST-V2-I05`, `TEST-V2-S05` | `PARTIALLY VERIFIED IN POC (Discord M7)` |
| `REQ-V2-F03` (Ephemeral SOCKS5 `:0`) | `ARCH-001`, `ARCH-003` | `ADR-V2-002` | `T-V2-1.2`, `M3` (`T-V2-3.3`, `3.5`) | `POC-04`, `TEST-V2-U03`, `TEST-V2-F04`, `TEST-V2-I01` | `VERIFIED IN POC` |
| `REQ-V2-F04` (Çoklu bağımsız oturum) | `ARCH-001`, `ARCH-003` | `ADR-V2-002` | `T-V2-1.2`, `M3` (`T-V2-3.5`), `M5` (`4.2`) | `POC-04`, `TEST-V2-I06`, `TEST-V2-E02` | `VERIFIED IN POC` |
| `REQ-V2-F05` (IPv4 & IPv6 eşdeğerliği) | `ARCH-001`, `SEC-001` | `ADR-V2-002`, `ADR-V2-005` | `T-V2-1.3`, `M3` (`T-V2-3.5`) | `POC-08`, `TEST-V2-I01`, `TEST-V2-E04` | `VERIFIED IN POC` |
| `REQ-V2-F06` (`dpissoff-core` safe parser) | `PROTO-001`, `TEST-001` | `ADR-V2-001`, `ADR-V2-004` | `T-V2-1.4`, `M3` (`T-V2-3.2..3.4`) | `POC-16`, `TEST-V2-U01..U03`, `TEST-V2-F01..F04` | `VERIFIED IN POC` |
| `REQ-V2-F07` (Desync, server-first, fail-open) | `PROTO-001`, `REL-001`, `COMPAT-002` | `ADR-V2-004`, `ADR-V2-007` | `T-V2-1.4`, `M3` (`3.3`), `M4` (`3.6`, `3.7`) | `POC-10`, `POC-11`, `POC-16`, `POC-17`, `TEST-V2-I02..I03`, `TEST-V2-E01` | `VERIFIED IN POC (Synthetic/Lab)` |
| `REQ-V2-F08` (Remote system DNS) | `ISO-001` | `ADR-V2-004` | `T-V2-1.1`, `M3` (`T-V2-3.5`), `M7` | `POC-09`, `POC-12`, `TEST-V2-I01` | `PARTIALLY VERIFIED IN POC (Electron M7)` |
| `REQ-V2-F09` (`app.slice`, `pidfd`, single-instance) | `ISO-001` | `ADR-V2-003` | `T-V2-1.1..1.2`, `M5` (`T-V2-4.1..4.2`), `M7` | `POC-01`, `POC-03`, `TEST-V2-I05`, `TEST-V2-E03` | `PARTIALLY VERIFIED IN POC (POC-03 PASS; Discord M7)` |
| `REQ-V2-F10` (Graceful stop & crash pruning) | `REL-001` | `ADR-V2-003`, `ADR-V2-007` | `T-V2-1.2`, `M5` (`4.2`), `M6` (`4.3`), `M7` (`5.2`) | `POC-14`, `POC-15`, `TEST-V2-R01..R05`, `TEST-V2-E05` | `VERIFIED IN POC` |
| `REQ-V2-F11` (CLI, exit codes, doctor, validation) | `DOC-001` | `ADR-V2-002`, `ADR-V2-009` | `M2` (`T-V2-3.4`), `M6` (`T-V2-4.3`) | `TEST-V2-U04`, `TEST-V2-I04`, `TEST-V2-I07` | `SPECIFIED IN V2` |
| `REQ-V2-S01` (`euid == 0` reddi, zero cap/sys mut) | `TEST-001`, `SEC-003` | `ADR-V2-002` | `M6` (`4.3`), `M7` (`5.1`), `M8` (`6.1`) | `TEST-V2-S01` | `SPECIFIED IN V2` |
| `REQ-V2-S02` (Loopback + `sock_diag` UID fail-closed) | `SEC-001`, `TEST-001` | `ADR-V2-005` | `T-V2-1.3`, `M3` (`3.5`), `M7` (`5.1`, `5.4`) | `POC-07`, `TEST-V2-S02`, `TEST-V2-S02-VM`, `TEST-V2-S04` | `MANDATORY ALPHA GATE (POC-07 VM)` |
| `REQ-V2-S03` (SSRF, port allowlist & DNS rebinding) | `SEC-001`, `TEST-001` | `ADR-V2-005` | `T-V2-1.3`, `M3` (`3.3`, `3.5`), `M7` (`5.1`) | `POC-06`, `TEST-V2-U03`, `TEST-V2-S03` | `VERIFIED IN POC` |
| `REQ-V2-S04` (No MITM, zero telemetry) | — | `ADR-V2-009` | `M1` (`T-V2-3.1`), `M6` (`T-V2-4.4`) | `TEST-V2-S08`, `TEST-V2-S09` | `ACCEPTED` |
| `REQ-V2-S05` (No shell, `--` boundary, perms warn) | `ISO-001` | `ADR-V2-003` | `M2` (`3.4`), `M5` (`4.1`), `M6` (`4.3`) | `TEST-V2-U04`, `TEST-V2-I07`, `TEST-V2-S05`, `TEST-V2-S06` | `VERIFIED IN POC (argv/no-shell)` |
| `REQ-V2-S06` (Kotalar, `RLIMIT_NOFILE`, `16 KiB` drop, `16` threads) | `PERF-001`, `PROTO-001` | `ADR-V2-001` | `T-V2-1.4`, `M3` (`3.5`), `M4` (`3.6`), `M7` (`5.5`) | `POC-12`, `POC-13`, `TEST-V2-I08`, `TEST-V2-S07`, `TEST-V2-P01..P05` | `VERIFIED IN POC (Proto; Prod M7)` |
| `REQ-V2-S07` (Gizlilik korumalı log & `--redact`) | `DOC-001` | `ADR-V2-009` | `M6` (`T-V2-4.4`), `M8` (`T-V2-6.2`) | `TEST-V2-S08`, `TEST-V2-I07` | `SPECIFIED IN V2` |
| `REQ-V2-S08` (`Cargo.lock`, `cargo-deny`, lisans) | `ARCH-002` | `ADR-V2-008` | `T-V2-0.3`, `M1` (`T-V2-3.1`), `M8` | `TEST-V2-S09` | `REQUIRES USER DECISION (OQ-08)` |
| `REQ-V2-I01` (Seçilmeyen uygulamalar dokunulmaz) | `ISO-001`, `SEC-001` | `ADR-V2-006` | `T-V2-1.4`, `M4` (`3.7`), `M7` (`5.3`) | `POC-05`, `TEST-V2-E01`, `TEST-V2-E02` | `VERIFIED IN POC (Revised E01)` |
| `REQ-V2-I02` (Cross-user izole) | `SEC-001`, `TEST-001` | `ADR-V2-005`, `ADR-V2-006` | `T-V2-1.3`, `M7` (`T-V2-5.4`) | `POC-07`, `TEST-V2-S02`, `TEST-V2-S02-VM` | `MANDATORY ALPHA GATE (POC-07 VM)` |
| `REQ-V2-I03` (PID reuse güvenliği & stop sonrası normalleşme) | `ISO-001`, `REL-001`, `TEST-001` | `ADR-V2-003`, `ADR-V2-007` | `T-V2-1.2`, `M5` (`4.2`), `M7` (`5.2`) | `POC-03`, `POC-14`, `POC-15`, `TEST-V2-E05`, `TEST-V2-E06`, `TEST-V2-R01..R05` | `VERIFIED IN POC` |
| `DEFERRED` (Helper/`nft`/`flags owner`/A2) | `COMPAT-001`, `SEC-002`, `ARCH-002` | `ADR-V2-002` | `T-V2-7.1`..`T-V2-7.4` | Faz 7 VM paketi | `DEFERRED TO PHASE 7` |
| `DEFERRED` (Daemon/IPC/GUI/UDP A3/Global) | `ARCH-003`, `COMPAT-002`, `REL-001`, `SEC-003` | `ADR-V2-002`, `ADR-V2-009` | `T-V2-7.3`, `T-V2-7.5` | Faz 7 değerlendirmesi | `DEFERRED TO PHASE 7` |

---

## 2. Bütünlük ve Eksiksizlik Denetimi

- **Sahipsiz `MUST` gereksinimi:** **0** (`REQ-V2-F01..F11`, `REQ-V2-S01..S08`, `REQ-V2-I01..I03` toplam `22` gereksinimin tamamı hem `T-V2-*` görevine hem `TEST-V2-*` testine bağlıdır).
- **Karşılıksız kritik/yüksek bulgu:** **0** (`ARCH-001`..`DOC-001` toplam `14` bulgunun tümü V2 çözümü veya Faz 7 ertelemesi ile eşleştirilmiştir).
- **Doğrulanmamış kritik ADR:** **0** (`ADR-V2-001`, `002`, `007`, `009` `ACCEPTED`; `ADR-V2-003..006` `ACCEPTED WITH LIMITATIONS`; `ADR-V2-008` ise yalnızca kullanıcı lisans kararı `OQ-08` için `PROPOSED` tutulmuştur).
- **V1'den Kasıtlı Çıkarılan Görevler:** V1 `T3.1` (`dpissoff-ipc`/`control.sock`), `T3.3` `sessions.json`, `T3.6` `dpissoffd.service` user unit'i ve erken `T4.*` helper iskeletleri gereksiz karmaşıklık (`ARCH-003`) nedeniyle çıkarılmıştır.
