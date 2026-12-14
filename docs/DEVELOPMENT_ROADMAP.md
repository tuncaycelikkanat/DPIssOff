# DPIssOff — Geliştirme Yol Haritası (`DEVELOPMENT_ROADMAP`)

Bu belge Architecture V2 için Faz 0–7 geliştirme yol haritasını, tek geliştiricinin sürdürebileceği kaba efor tahminlerini (`XS`/`S`/`M`/`L`) ve her görev için 9 zorunlu alanı tanımlar.

---

## 1. Faz Bağımlılık Akışı

```mermaid
flowchart LR
    P0["Phase 0: Architecture V2"] --> P1["Phase 1: Proof of Concept (POC-01..17)"]
    P1 --> P2["Phase 2: Architecture Freeze (G1..G6)"]
    P2 --> P3["Phase 3: Core Implementation"]
    P3 --> P4["Phase 4: Application Integration"]
    P4 --> P5["Phase 5: Security and Reliability"]
    P5 --> P6["Phase 6: MVP Release (v0.1)"]
    P6 --> P7["Phase 7: Future Architecture (Helper/Daemon/UDP/GUI)"]
```

*Efor Ölçeği (Tek Geliştirici, Net Odaklı Süre):* `XS` (`≤ 0.5 gün`), `S` (`1–2 gün`), `M` (`3–5 gün`), `L` (`6–10 gün`). Takvim süresi yarı zamanlı çalışmada `~2x` alınmalıdır; yapay gün/saat hassasiyeti kullanılmaz.

---

## 2. Faz ve Görev Tabloları

### Phase 0 — Architecture V2
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-0.1` | V2 mimari, kapsam, güvenlik, PoC ve test dokümanlarının oluşturulması | — | `docs/*.md` | Tüm `REQ-V2-*` | `ARCH-001`..`DOC-001` | Tüm 14 bulgu ve 14 `REM-*` kararlı, linkler tutarlı, `audit/` değişmemiş | SHA-256 + link denetimi | `S` (Tamamlandı) |
| `T-V2-0.2` | V2 ADR setinin ve eski ADR kararlarının kayıt altına alınması | `T-V2-0.1` | `docs/adr/*.md` | Tüm `REQ-V2-*` | `ARCH-002`, `ARCH-003` | 11 eski ADR değerlendirilmiş, 9 V2 ADR yazılmış | Doküman inceleme | `XS` (Tamamlandı) |
| `T-V2-0.3` | Açık lisans kararının (`OQ-08`) seçilmesi (`MIT OR Apache-2.0`) | `T-V2-0.2` | `docs/adr/0008-*`, `LICENSE-MIT`, `LICENSE-APACHE`, `CONTRIBUTING.md` | `REQ-V2-S08` | `ARCH-002` | `MIT OR Apache-2.0` onaylandı, resmî lisans dosyaları ve katkı kuralı eklendi | Karar kaydı (`G5`) | `XS` (Tamamlandı) |

### Phase 1 — Proof of Concept (Tamamlandı: `13 PASS`, `4 PARTIAL`, `0 FAIL`)
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-1.1` | Launcher, Chromium proxy kapsamı ve DNS PoC'ları | `T-V2-0.1` | `research/poc/{launcher_lifecycle,chromium_proxy_poc}.py` | `REQ-V2-F02`, `REQ-V2-F08`, `REQ-V2-F09` | `ISO-001`, `COMPAT-002` | `POC-01`/`02`/`09`: `systemd --user` + `Chromium 158` geçti; Discord/Electron M7'ye ertelendi (`PARTIAL`) | `POC-01`, `POC-02`, `POC-09` | `S` (Tamamlandı) |
| `T-V2-1.2` | Oturum yaşam döngüsü, çoklu oturum, kapanış ve PID reuse PoC'ları | `T-V2-0.1` | `research/poc/{launcher_lifecycle,systemd_scope_poc,proxy_isolation}.py` | `REQ-V2-F03`, `REQ-V2-F04`, `REQ-V2-F10`, `REQ-V2-I03` | `ARCH-001`, `REL-001` | `POC-03`, `POC-04`, `POC-14`, `POC-15` gerçek hostta `PASS` | `POC-03`, `POC-04`, `POC-14`, `POC-15` | `S` (Tamamlandı) |
| `T-V2-1.3` | Proxy güvenliği, SSRF/rebinding, multi-UID `sock_diag` ve dual-stack PoC'ları | `T-V2-0.1` | `research/poc/{security_access,ipv4_ipv6_dns}.py` | `REQ-V2-F05`, `REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-I02` | `SEC-001` | `POC-06`, `POC-08` `PASS`; `POC-07` `PARTIAL` (Alpha öncesi zorunlu VM kapısı) | `POC-06`, `POC-07`, `POC-08` | `S` (Tamamlandı) |
| `T-V2-1.4` | Executor, half-close, server-first, timeout, Tokio `OQ-11` ve `netns` `tcpdump` PoC'ları | `T-V2-0.1` | `research/poc/{tcp_protocol,netns_lab_poc,rust_tokio_bench}` | `REQ-V2-F06`, `REQ-V2-F07`, `REQ-V2-S06`, `REQ-V2-I01` | `PROTO-001`, `PERF-001` | `POC-05`, `POC-10..13`, `POC-16`, `POC-17` gerçek hostta `PASS` | `POC-05`, `POC-10..13`, `POC-16`, `POC-17` | `M` (Tamamlandı) |

### Phase 2 — Architecture Freeze (Tamamlandı — `GO`, `G6` Risk Kabulü Onaylandı)
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-2.1` | PoC bulgularına göre V2 doküman, güvenlik sözleşmesi, `TEST-V2-E01` ve ADR güncellemeleri | `T-V2-1.1`..`1.4` | `docs/*.md`, `docs/adr/*.md` | Tümü | Tümü | Çelişkiler giderilir, `TEST-V2-E01` revize edilir, ADR'ler güncellenir | Çapraz tutarlılık + link kontrolü | `XS` (Tamamlandı) |
| `T-V2-2.2` | `OQ-08` (`MIT OR Apache-2.0`) kapanışı + `G6` kalan risk kabulü onayı | `T-V2-0.3`, `T-V2-2.1` | `docs/ARCHITECTURE_FREEZE.md`, `LICENSE-MIT`, `LICENSE-APACHE` | Tümü | Tümü | `OQ-08` ve `G6` proje sahibi tarafından onaylandı | Freeze kontrol listesi | `XS` (Tamamlandı) |

### Phase 3 — Core Implementation
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-3.1` | 2-crate Cargo workspace, `rust-toolchain.toml`, `deny.toml`, `LICENSE-*`, CI iskeleti *(Milestone 1)* | `T-V2-2.2` | `Cargo.toml`, `Cargo.lock`, `deny.toml`, `LICENSE-MIT`, `LICENSE-APACHE`, `crates/*`, `.github/workflows/ci.yml`, `fuzz/` | `REQ-V2-S04`, `REQ-V2-S08` | `ARCH-002`, `ARCH-003` | `fmt`, `clippy`, `test --locked` (`18/18` MSRV `1.85.0` dahil), debug/release `build`, `cargo deny check` (`advisories/bans/licenses/sources ok`) gerçek Arch Linux host'ta yeşil | `TEST-V2-S09` | **`COMPLETE`** (`ae5a8df`, `feature/workspace-foundation`) |
| `T-V2-3.2` | `dpissoff-core` TLS ClientHello/SNI/ECH ve HTTP/1.x Host parser'ları | `T-V2-3.1` | `crates/dpissoff-core/src/{protocol,tls,http}.rs` | `REQ-V2-F06` | `PROTO-001` | `#![forbid(unsafe_code)]`, `unwrap` yok, tüm RFC/sınır testleri geçer | `TEST-V2-U01`, `TEST-V2-U02` | **`COMPLETE`** (`feature/local-protocol-foundation`; Stable + MSRV `1.85.0` `69/69 PASS`, sentetik fikstür `6/6 PASS`, seeded `tls_client_hello` `1,381,368` + `http_request` `993,545` iterasyon `0` crash) |
| `T-V2-3.3` | `dpissoff-core` SOCKS5 parser, SSRF/CIDR filtresi, strateji ve domain eşleme | `T-V2-3.1` | `crates/dpissoff-core/src/{socks5,ssrf,strategy,domain}.rs` | `REQ-V2-F03`, `REQ-V2-F07`, `REQ-V2-S03` | `SEC-001`, `PROTO-001` | `::ffff:` unwrap, `0x07`/`0x02` kararları, `split`/`tlsrec` planı testten geçer | `TEST-V2-U03`, `TEST-V2-U05`, `TEST-V2-U06` | **`COMPLETE`** (M3 kapanışında tamamlandı; aktif desync yürütmesi M4 `T-V2-3.6`'da bekler) |
| `T-V2-3.4` | `dpissoff-core` config/profil TOML doğrulayıcı ve fuzz hedefleri + sentetik fixture'lar | `T-V2-3.2`, `T-V2-3.3` | `crates/dpissoff-core/src/{config,profile,resource,session}.rs`, `fuzz/fuzz_targets/*.rs`, `tests/fixtures/*` | `REQ-V2-F01`, `REQ-V2-S05` | `TEST-001` | Geçersiz `exec`/loopback dışı IP reddi; tüm fuzz hedeflerinde sıfır panic | `TEST-V2-U04`, `TEST-V2-F01..F04` | **`COMPLETE`** (M2 3 hedef `8.39M` iterasyon `0` crash; M3 3 protokol hedefi ikili tohum + invariantlarla toplam `3,133,673` iterasyon `0` crash) |
| `T-V2-3.5` | `dpissoff-cli` ephemeral SOCKS5 dinleyici, `sys::sock_diag`, tek-çözümleme DNS + post-DNS SSRF, kota/RLIMIT | `T-V2-3.3`, `T-V2-3.4` | `crates/dpissoff-cli/src/{proxy,resolver,sys/sock_diag}.rs` | `REQ-V2-F03`, `REQ-V2-F05`, `REQ-V2-F08`, `REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-S06` | `ARCH-001`, `SEC-001`, `PERF-001` | Ephemeral `:0` bind, fail-closed `sock_diag`, DNS rebinding reddi | `TEST-V2-I01`, `TEST-V2-I08`, `TEST-V2-S02..S04` | **`COMPLETE`** (M3 Parça 2 + kontrollü loopback testleri geçti; çok kullanıcılı `TEST-V2-S02-VM` Alpha kapısı açık) |
| `T-V2-3.6` | Desync executor (`tlsrec`/`split`, `select!` server-first, `half_close`/`idle` timeout, `16 KiB` drop) | `T-V2-3.5` | `crates/dpissoff-cli/src/{executor,sys/sockopt}.rs` | `REQ-V2-F07`, `REQ-V2-S06` | `PROTO-001`, `REL-001` | Server-first `< 50 ms`, half-close `30 s` kapanış, fail-open byte koruma | `TEST-V2-I02`, `TEST-V2-I03` | **`IN PROGRESS`** (pass-through relay + `sockopt` + timeout temeli tamamlandı; aktif `tlsrec`/`split` yürütmesi `PENDING`) |
| `T-V2-3.7` | Rootless `netns` test laboratuvarı (`testkit/lab`) ve sentetik `dpi-sim` | `T-V2-3.2` | `testkit/lab/*`, `testkit/dpi-sim/*` | `REQ-V2-F07`, `REQ-V2-I01` | `TEST-001` | `dpi-sim` baseline'ı keser; `tlsrec`/`split` + çoklu oturum & IPv6 geçer | `TEST-V2-E01`, `TEST-V2-E02`, `TEST-V2-E04` | `M` |

### Phase 4 — Application Integration
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-4.1` | `systemd-run --user --scope --slice=app.slice`, `--proxy-server` enjeksiyonu, `pidfd` + `cgroup.events` | `T-V2-3.5` | `crates/dpissoff-cli/src/{launcher,sys/pidfd}.rs` | `REQ-V2-F02`, `REQ-V2-F09`, `REQ-V2-S05` | `ISO-001` | Alt süreçler aynı scope'ta kalır, `sh -c` yok, `--` sınırı korunur | `TEST-V2-I05`, `TEST-V2-E03`, `TEST-V2-S05..S06` | `M` |
| `T-V2-4.2` | Single-instance (`canonicalize` + `cmdline` + `lockfile`) ve oturum meta veri (`0700`/`0600`) + stale budama | `T-V2-4.1` | `crates/dpissoff-cli/src/{launcher,session}.rs` | `REQ-V2-F04`, `REQ-V2-F09`, `REQ-V2-F10`, `REQ-V2-I03` | `ISO-001`, `REL-001` | Dışarıda çalışan örnek `exit 6`; PID reuse simülasyonunda sıfır yanlış sinyal | `TEST-V2-I05`, `TEST-V2-I06`, `TEST-V2-E06` | `S` |
| `T-V2-4.3` | CLI komutları (`run`, `stop`, `status`, `profile`, `doctor`), `--detach`, `--json`, çıkış kodları `0`–`6` | `T-V2-4.2` | `crates/dpissoff-cli/src/{main,cli,doctor}.rs` | `REQ-V2-F10`, `REQ-V2-F11`, `REQ-V2-S01` | `DOC-001` | `euid == 0` reddi; tüm komutlar & çıkış kodları çalışır | `TEST-V2-I04`, `TEST-V2-I07`, `TEST-V2-S01` | `M` |
| `T-V2-4.4` | Gizlilik korumalı loglama (`INFO` domain/IP'siz, `DEBUG` uyarısı, `--redact`) | `T-V2-4.3` | `crates/dpissoff-cli/src/log.rs` | `REQ-V2-S04`, `REQ-V2-S07` | `DOC-001` | `TRACE` dahil secret/payload yok; `--redact` doğrulandı | `TEST-V2-S08`, `TEST-V2-I07` | `S` |
| `T-V2-4.5` | Örnek `discord.toml` profili (`POC-01`/`POC-02` ile uyumlu) | `T-V2-4.3` | `packaging/profiles/discord.toml` | `REQ-V2-F01` | `COMPAT-002` | `dpissoff profile validate discord` geçer | `TEST-V2-U04` | `XS` |

### Phase 5 — Security and Reliability
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-5.1` | Güvenlik test paketi (`euid=0`, `sock_diag`, SSRF/rebinding, shell/arg injection, kotalar) | `T-V2-4.4` | `crates/*/tests/`, `testkit/lab/` | `REQ-V2-S01..S08` | `SEC-001`, `TEST-001` | Tüm `TEST-V2-S01..S09` rootless yeşil | `TEST-V2-S01..S09` | `S` |
| `T-V2-5.2` | Yaşam döngüsü & crash recovery testleri (`SIGTERM`/`SIGINT`/`SIGKILL`/app crash/network loss) | `T-V2-4.4` | `crates/*/tests/`, `testkit/lab/` | `REQ-V2-F10`, `REQ-V2-I03` | `REL-001` | `TEST-V2-R01..R05` ve `TEST-V2-E05..E06` yeşil | `TEST-V2-R01..R05` | `S` |
| `T-V2-5.3` | Kapsamlı rootless E2E izolasyon & `pcap` baseline doğrulaması | `T-V2-3.7`, `T-V2-4.4` | `testkit/lab/` | `REQ-V2-I01`, `REQ-V2-F04`, `REQ-V2-F05` | `ARCH-001`, `ISO-001` | `TEST-V2-E01..E06` yeşil | `TEST-V2-E01..E06` | `S` |
| `T-V2-5.4` | Opsiyonel çok kullanıcılı VM doğrulaması (`UID 1000 vs 1001` `sock_diag`) | `T-V2-5.1` | `testkit/lab/vm/` | `REQ-V2-I02`, `REQ-V2-S02` | `SEC-001`, `TEST-001` | `TEST-V2-S02-VM` ek doğrulama raporu | `TEST-V2-S02-VM` | `S` |
| `T-V2-5.5` | Performans ve kaynak bütçesi ölçümleri (`VmRSS`, `VmHWM`, FD, thread, CPU, throughput) | `T-V2-5.3` | `testkit/lab/` | `REQ-V2-S06` | `PERF-001` | `TEST-V2-P01..P05` hedefler içinde ölçülür | `TEST-V2-P01..P05` | `S` |

### Phase 6 — MVP Release (`v0.1`) & `Milestone 1–8` Uygulama Planı
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-6.1` | Yerel Arch `PKGBUILD` (servis enable yok, `--frozen` build) | `T-V2-5.1..5.5` | `packaging/arch/PKGBUILD` | `REQ-V2-S01`, `REQ-V2-S08` | `SEC-003` | Temiz `makepkg` kurulum/kaldırma; sıfır sistem servisi/firewall değişimi | Yerel paket testi | `S` |
| `T-V2-6.2` | Kullanıcı dokümantasyonu (`README.md`, TR/EN, dürüst Discord & UDP sınırları) | `T-V2-5.5` | `README.md`, kullanıcı rehberleri | `REQ-V2-S07` | `COMPAT-002`, `ISO-001` | Ölçülmemiş performans veya tam Discord desteği iddiası yok | Doküman denetimi | `S` |
| `T-V2-6.3` | MVP (`v0.1`) Sürüm Kapısı & imzalı tag (`SHA256SUMS` + `.asc`/`.minisig`) | `T-V2-6.1`, `T-V2-6.2` | Release artefact'ları | Tüm `REQ-V2-*` | Tümü | Tüm MVP rootless testleri + zorunlu `TEST-V2-S02-VM` + `cargo deny` yeşil | MVP DoD kontrolü | `XS` |

---

## 3. Freeze Sonrası Kontrollü Uygulama Planı (`Milestone 1`–`Milestone 8`)

> [!IMPORTANT]
> **Uygulama Kapsam Sınırı:** Faz 3–6 implementasyonu standart güvenli ağ programlama temelleri (SOCKS5 `CONNECT`, bounded parsing, TCP relay, timeout, launcher, sentetik `testkit/lab`) ile sınırlıdır; operasyonel DPI etkisizleştirme mekanizmaları gerçek üçüncü taraf ISS/uygulama ağlarına karşı test edilmez.

### Milestone 1 — Rust Workspace Foundation
- **Goal:** 2-crate Cargo workspace (`dpissoff-core` + `dpissoff-cli`), derleme/lint disiplini ve test iskeletini kurmak (`T-V2-3.1`).
- **Scope (Atomik Görevler):**
  1. `T-V2-3.1a`: Mevcut `LICENSE-MIT` ve `LICENSE-APACHE` ile uyumlu kök `Cargo.toml` (`[workspace.package] license = "MIT OR Apache-2.0"`, `members = ["crates/dpissoff-core", "crates/dpissoff-cli"]`) + `rust-toolchain.toml` (`stable`).
  2. `T-V2-3.1b`: `crates/dpissoff-core` (`#![forbid(unsafe_code)]`, sıfır I/O/Tokio, `license.workspace = true`) + `crates/dpissoff-cli` iskelet modülleri ve paylaşılan yapılandırılmış hata enum'ları (`CoreError`, `CliExitCode` `0..6`).
  3. `T-V2-3.1c`: `deny.toml` (`advisories`, `licenses`, `bans = ["rustls", "openssl", "native-tls", "zbus", "libnftables"]`, `sources`), `.github/workflows/ci.yml` (`fmt`, `clippy --all-targets -- -D warnings`, `test --locked`, `cargo deny check`).
  4. `T-V2-3.1d`: `fuzz/` iskeleti + sentetik test fixture dizini (`tests/fixtures/`, `pcap` yasağı) + rootless mock test yardımcıları.
- **Dependencies:** `T-V2-2.2` (`OQ-08` tamamlandı; `G6` kalan risk kabulü ve branch merge onayı).
- **Deliverables:** `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `deny.toml`, `crates/dpissoff-{core,cli}`, `fuzz/`, `.github/workflows/ci.yml`.
- **Acceptance criteria:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace --locked`, `cargo deny check` sıfır uyarıyla geçer.
- **Security requirements:** `REQ-V2-S04`, `REQ-V2-S08`, `#![forbid(unsafe_code)]` (`dpissoff-core`), `.unwrap()`/`.expect()` üretim kodunda yasak.
- **Test requirements:** `TEST-V2-S09` + boş iskelet derleme/smoke testleri.
- **Suggested Git branch:** `feature/workspace-foundation` *(develop üzerinden)*.
- **Definition of Done (Milestone 1 — `COMPLETE`):** Gerçek Arch Linux host doğrulamasında (`ae5a8df`) `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace --locked` (`18/18`, Rust `1.85.0` MSRV dahil), debug/release `cargo build` ve tam `cargo deny check` (`advisories`, `bans`, `licenses`, `sources ok`) geçti (`94/100 — GO`). Kalan operasyonel notlar: remote CI action SHA sabitlemesi (`M1-005`) remote kurulumuna, gerçek süreç düzeyi root reddi doğrulaması ise güvenlik entegrasyon kapısına ertelenmiştir.

### Milestone 2 — Configuration and Session Model
- **Goal:** Tip güvenli TOML config/profil doğrulaması, oturum ID üretimi, güvenli tmpfs metadata (`0700`/`0600`) ve kaynak bütçesi yapısını kurmak (`T-V2-3.4`, `T-V2-4.2` ön yapısı).
- **Scope:** `config.rs` + `profile.rs` + `resource.rs` (`config.toml` + `profiles/<name>.toml` doğrulama, `RLIMIT_NOFILE` tavan hesabı), `session.rs` (değişmez doğrulanmış `SessionMetadata`, `SessionId`), `runtime.rs` (`XDG_RUNTIME_DIR` + üst dizin zinciri sahiplik/sticky ve tam `0700`/`0600` izin sözleşmesi, atomik `create_session`/`update_session`, `/dev/urandom` tabanlı `reserve_session` ID tutarlılık kontrolü).
- **Dependencies:** Milestone 1.
- **Deliverables:** `crates/dpissoff-core/src/{resource,config,profile,session}.rs`, `crates/dpissoff-cli/src/runtime.rs`, `crates/dpissoff-cli/tests/runtime_security.rs`, `tests/fixtures/*`, `fuzz/fuzz_targets/{config_toml,profile_toml,session_metadata_json}.rs`, `fuzz/Cargo.lock`.
- **Acceptance criteria:** Geçersiz `exec`/loopback dışı bind IP/bilinmeyen strateji `exit 5` döner; tam `0700`/`0600` izinleri sağlanır; `create_session` çakışmada üzerine yazmaz (`exit 6`); `RLIMIT_NOFILE` düşükse `max_connections` güvenli düşürülür.
- **Security requirements:** `REQ-V2-F01`, `REQ-V2-F04`, `REQ-V2-I02`, `REQ-V2-S01`, `REQ-V2-S02`, `REQ-V2-S05`, `REQ-V2-S06`.
- **Test requirements:** `TEST-V2-U04`, `TEST-V2-F03`, `TEST-V2-I06`, `TEST-V2-I08`.
- **Suggested Git branch:** `feature/config-session-model`.
- **Definition of Done (Milestone 2 — `COMPLETE`):** Gerçek Arch Linux host doğrulamasında (`1ef8e4f`, `94/100`) `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace --locked` (`51/51`, Rust `1.85.0` MSRV dahil), `cargo deny check` (`advisories ok, bans ok, licenses ok, sources ok`, `serde_json 1.0.157` ile `RUSTSEC-2026-0649`/`0650`/`0659` giderildi) ve 3 ayrıştırılmış fuzz hedefi (`config_toml`: `386,652`, `profile_toml`: `1,971,530`, `session_metadata_json`: `6,034,503` — toplam `8,392,685` iterasyon, `0` crash) geçti (`cov` ve fuzzer RSS üretim metrikleri değildir ve tam güvenlik kanıtı sayılmaz). Kapanış sonrası `runtime.rs` üst dizin zinciri ve `reserve_session` ID tutarlılık kontrolleri eklenip `51/51` test yeniden doğrulandı. Ertelenen/zorunlu takip maddeleri: M5 (`T-V2-4.1`/`T-V2-4.2`) kapsamında aynı-UID `update_session`/`remove_session` yaşam döngüsü senkronizasyonu, stale `.tmp-*`/oturum budama ve single-instance kilidi; M7 öncesi zorunlu çok-kullanıcılı **`TEST-V2-S02-VM`** alpha güvenlik kapısı; remote repo kurulumu öncesi CI action SHA sabitlemesi (`M1-005`). Aynı-UID saldırgan izolasyonu MVP threat model dışındadır.

### Milestone 3 — Local Protocol Foundation *(COMPLETE — Parça 1 & Parça 2)*
- **Goal:** Saf parser'lar, SSRF/port/DNS rebinding koruma politikaları ve `NETLINK_SOCK_DIAG` fail-closed erişim kontrolünü kurmak (`T-V2-3.2`, `T-V2-3.3`, `T-V2-3.5`).
- **Implemented Scope (Parça 1 — `COMPLETE`, `feature/local-protocol-foundation`):** `dpissoff-core` içinde I/O'suz `#![forbid(unsafe_code)]` modülleri (`protocol.rs`, `socks5.rs`, `tls.rs`, `http.rs`), sentetik protokol fixture'ları (`tests/fixtures/{socks5_connect_synthetic.hex,tls_client_hello_synthetic.hex,http_get_synthetic.http}`), `crates/dpissoff-core/tests/protocol_fixtures.rs`, M2 `runtime.rs` üst-dizin güven zinciri fail-closed düzeltmesi ve `M3-001`..`M3-006` kapanışları (`FIXED`).
- **Implemented Scope (Parça 2 & Linux I/O Adaptörleri — `COMPLETE`, `feature/local-protocol-foundation`):** Doğrulanmış runtime bağımlılık entegrasyonu (`rustix 1.1.6` [`RUSTSEC-2026-0486` yamalı], `tokio 1.54.1`, `serde 1.0.230`) ve izole `fuzz/deny.toml` (`libfuzzer-sys@0.4.13` için dar kapsamlı `NCSA` istisnası); I/O'suz `ssrf.rs`, `domain.rs`, `access.rs` ve pass-through varsayılanlı `strategy.rs` arayüzü; `dpissoff-cli` içinde `#![forbid(unsafe_code)]` altında `sys/sock_diag.rs` (`NETLINK_SOCK_DIAG` + kernel sender/truncation/timeout kontrolleri + yalnızca desteklenmeyen durumlarda `4 MiB` `/proc/net/tcp{,6}` fallback), `resolver.rs` (`BoundedResolver` + `SystemDnsBackend` + `Semaphore(16)`), `proxy.rs` (`LocalLoopbackProxy` + `spawn_blocking` peer UID kontrolü + sınırlı `accept()` backoff + graceful shutdown) ve kontrollü loopback/çevrimdışı test paketleri (`security_invariants.rs`, `resource_lifecycle.rs`, `access_control.rs`, `proxy_integration.rs`, `linux_io_integration.rs`). Kapanış incelemesi bulguları (`M3-F01`..`M3-F06`) giderildi ve M3 kapanışında sentetik ikili tohumlarla taze fuzz regresyonu doğrulandı (`socks5_request`: `1,676,121`, `tls_client_hello`: `1,042,300`, `http_request`: `1,490,277` — toplam `4,208,698` koşu, `0` crash; kısa fuzz-smoke regresyonudur, tek başına tam güvenlik kanıtı oluşturmaz).
- **Deferred Scope (M4–M7 — Uygulanmadı / Doğrulanmadı):** Upstream TCP bağlantı/çift-yönlü relay ve desync yürütmesi (`executor.rs`, `sys/sockopt.rs` — M4); `launcher.rs` / `sys/pidfd.rs` ve lifecycle stale budama (`T-V2-4.1`/`T-V2-4.2` — M5); CLI alt komutları ve `doctor.rs` (M6); zorunlu çok-kullanıcılı **`TEST-V2-S02-VM`** Alpha güvenlik kapısı (M7 — `BLOCKED`); remote CI öncesi `M1-005` SHA pinning.
- **Dependencies:** Milestone 2.
- **Security requirements:** `REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-I02`; hem `dpissoff-core` hem `dpissoff-cli` üzerinde `#![forbid(unsafe_code)]` korunur; `sys/sock_diag.rs` için proje kodunda doğrudan `unsafe` ihtiyacını azaltan `rustix` (`1.1.6`) güvenli API kullanılır (bağımlılık içi `unsafe` yokluğu garanti edilmez; aynı-UID izolasyonu MVP threat model dışındadır).
- **Test requirements:** `TEST-V2-U01..U03`, `TEST-V2-U05..U06`, `TEST-V2-F01..F04`, çevrimdışı + kontrollü loopback I/O testleri (`PASS`), ertelenen `TEST-V2-I01..I05` / `TEST-V2-E01..E06` (M4–M6) ve zorunlu Alpha kapısı **`TEST-V2-S02-VM`**.
- **Suggested Git branch:** `feature/local-protocol-foundation`.
- **Definition of Done (Milestone 3 — `COMPLETE`):** `fmt`, `clippy --all-targets -- -D warnings`, release build, fuzz check, ana + fuzz `cargo deny check`, taze seeded fuzz regresyonları (`4,208,698` koşu, `0` crash) ve M3 çekirdek + Linux loopback I/O/proxy testleri Stable ve MSRV `1.85.0` üzerinde geçti; kalan canlı upstream relay/desync, launcher ve çok-kullanıcılı **`TEST-V2-S02-VM`** doğrulamaları M4–M7 kapsamına bırakıldı.

### Milestone 4 — TCP Relay and Reliability *(IN PROGRESS — Pass-Through Temeli)*
- **Goal:** Çift yönlü standart TCP relay, `tlsrec`/`split` yazma planı, `select!` server-speaks-first, backpressure, kotalar ve 6 zaman aşımını implemente etmek (`T-V2-3.6`, `T-V2-3.7`).
- **Implemented Scope:** `crates/dpissoff-cli/src/{executor.rs,sys/sockopt.rs}`, genel amaçlı çift yönlü pass-through TCP relay, `TCP_NODELAY` yönetimi, backpressure, EOF/half-close, idle/handshake/connect/shutdown timeout'ları, kota/izin temizliği ve kontrollü loopback doğrulaması (`tests/tcp_relay_integration.rs`).
- **Pending Scope (Tamamlanmadı):** Aktif `tlsrec`/`split` trafik manipülasyonu yürütmesi, rootless `netns` `testkit/lab` ve `testkit/dpi-sim` (`TEST-V2-E01`..`E04`), kayıtlı düşük öncelikli `M4-L01`/`M4-L02` bulguları.
- **Dependencies:** Milestone 3 (`COMPLETE`).
- **Acceptance criteria:** Half-close `0` kayıp / `0` FD sızıntısı; server-first `< 50 ms`; parse hatasında SHA-256 özdeş fail-open; `tokio` `current_thread` + `max_blocking_threads(16)` korunur.
- **Security requirements:** `REQ-V2-F06`, `REQ-V2-F07`, `REQ-V2-S06`.
- **Test requirements:** `TEST-V2-I02..I03`, `TEST-V2-S07`, `TEST-V2-E01` (revize), `TEST-V2-E02`, `TEST-V2-E04`.
- **Suggested Git branch:** `feature/tcp-relay-reliability`.
- **Status (`IN PROGRESS`):** Pass-through TCP relay ve güvenilirlik sözleşmeleri doğrulandı; strateji yürütmesi ile `testkit/lab` henüz uygulanmadığından `IN PROGRESS` korunur.

### Milestone 5 — Launcher and Lifecycle *(IN PROGRESS — Süreç & Oturum Temeli)*
- **Goal:** Shell'siz uygulama başlatma, `systemd --user --scope --slice=app.slice`, single-instance tespiti, `pidfd` + `cgroup.events` ve çökme kurtarmasını kurmak (`T-V2-4.1`, `T-V2-4.2`).
- **Implemented Scope:** `crates/dpissoff-cli/src/{session.rs,sys/pidfd.rs}`, `ControlledChildGuard` (proxy env temizliği + mutlak yol yürütme), `LinuxProcessInspector` (`pidfd_open` + PID-reuse korumalı `start_time_ticks`), `SessionManager` / `ManagedSession` mutabakatı, fail-closed sonlandırma (`TerminateOutcome::Unverifiable` sonrası metadata korunumu), çekirdek `rustix::fs::flock` `.lifecycle.lock` kilidi (`M5-F01` düzeltildi) ve `tests/process_lifecycle.rs` + `tests/integrated_reliability.rs`.
- **Pending Scope (Tamamlanmadı):** `launcher.rs` (`systemd-run --user --scope --slice=app.slice`, `--proxy-server` yalnız `kind="chromium"`, `canonicalize`+`cmdline` single-instance) ve `dpissoff run` / `stop` orkestrasyonu.
- **Dependencies:** Milestone 4.
- **Acceptance criteria:** Alt süreçler `app.slice` altında kalır; son alt süreç çıkınca scope temizlenir; `SIGKILL` sonrası `start_time` uyumsuzluğunda sahte sinyal atılmaz.
- **Security requirements:** `REQ-V2-F02`, `REQ-V2-F09`, `REQ-V2-F10`, `REQ-V2-I01`, `REQ-V2-I03`, `REQ-V2-S05`.
- **Test requirements:** `TEST-V2-I05`, `TEST-V2-E03`, `TEST-V2-E05..E06`, `TEST-V2-S05..S06`, `TEST-V2-R01..R05`.
- **Suggested Git branch:** `feature/launcher-lifecycle`.
- **Status (`IN PROGRESS`):** `pidfd` süreç doğrulama, `SessionManager` ve kernel `flock` kurtarma temeli tamamlandı; `launcher.rs` ve `systemd-run --user` başlatma zinciri açık olduğu için `IN PROGRESS` korunur.

### Milestone 6 — CLI Integration *(IN PROGRESS — Profil, Tanı & Gizlilik Temeli)*
- **Goal:** Tüm `dpissoff` CLI alt komutlarını, deterministik çıkış kodlarını (`0`–`6`), `--json`/`--detach`/`--redact` desteğini ve gizlilik korumalı loglamayı tamamlamak (`T-V2-4.3`, `T-V2-4.4`, `T-V2-4.5`).
- **Implemented Scope:** `main.rs` (`euid == 0` reddi), `cli.rs` (`--help`, `--version`, `status [--json]`, `doctor [--json] [--redact]`, `profile list|show|new|validate|rm`, `config validate`, `0`–`6` çıkış kodları), `profile_store.rs` (`ValidatedProfile` ile `0700`/`0600` atomik profil deposu, `O_NOFOLLOW | O_NONBLOCK` dosya okumaları — `M6-F02`), `doctor.rs` (salt-okunur tanı), `log.rs` (birincil yapısal `OperationalEvent` gizlilik loglaması + sertleştirilmiş fallback redaksiyon — `M6-F01`) ve `tests/cli_integration.rs`.
- **Pending Scope (Tamamlanmadı):** `dpissoff run` ve `dpissoff stop` (`exit 1` / `not implemented`), `--detach` akışı ve `packaging/profiles/discord.toml`.
- **Dependencies:** Milestone 5.
- **Acceptance criteria:** `euid == 0` deterministik `exit 1`; tüm komutlar & `0`–`6` çıkış kodları ve `--json` sözleşmesi geçer; loglarda hassas veri yok.
- **Security requirements:** `REQ-V2-S01`, `REQ-V2-S04`, `REQ-V2-S07`, `REQ-V2-F11`.
- **Test requirements:** `TEST-V2-S01`, `TEST-V2-S08`, `TEST-V2-I04`, `TEST-V2-I07`.
- **Suggested Git branch:** `feature/cli-integration`.
- **Status (`IN PROGRESS`):** Profil CRUD, tanı, yapısal gizlilik loglaması ve güvenli dosya erişimi doğrulandı; `run`/`stop` ile `packaging/profiles/discord.toml` eksik olduğundan `IN PROGRESS` korunur.

### Milestone 7 — Security and Application Validation (Alpha Exit Gate)
- **Goal:** Alpha öncesi zorunlu çok kullanıcılı `POC-07` VM güvenlik doğrulamasını, ertelenen `POC-01`/`02`/`09` uygulama uyumluluk kontrollerini ve tam `dpissoff-cli` performans benchmarklarını gerçekleştirmek (`T-V2-5.1..T-V2-5.5`).
- **Scope:**
  - **Zorunlu Alpha Güvenlik Kapısı:** İzole VM içinde `UID 1001 vs UID 1000` + `hidepid=2` + `/proc` fallback testi (`TEST-V2-S02-VM`).
  - **Ertelenen Uygulama Entegrasyonu:** `/usr/bin/discord` wrapper incelemesi (`POC-01`), Discord Electron/Node/updater/UDP gözlemi (`POC-02`) ve Electron async DNS kontrolü (`POC-09`) — kontrollü yerel/izinli ortamda.
  - **Üretim Performans & Çökme Testleri:** `TEST-V2-P01..P05` (`256` & `1024` bağlantı, `VmHWM`, `FD_base` gerçek farkı, `100 Mbit/s` CPU) + `TEST-V2-R01..R05`.
- **Dependencies:** Milestone 6.
- **Deliverables:** `TEST-V2-S02-VM` raporu, `TEST-V2-P01..P05` üretim benchmark raporu, güncellenmiş `DISCORD_COMPATIBILITY.md`.
- **Acceptance criteria:** `UID 1001` bağlantıları %100 fail-closed düşer; `hidepid=2` davranışı doğrulanır; üretim RSS/FD/thread bütçeleri tutturulur; `DISCORD_COMPATIBILITY.md` ölçülmemiş hiçbir özelliği desteklenmiş göstermez.
- **Security requirements:** `REQ-V2-I02`, `REQ-V2-S01..S09` ve `SECURITY.md` §6 tümü doğrulanır.
- **Test requirements:** `TEST-V2-S01..S09`, `TEST-V2-S02-VM`, `TEST-V2-R01..R05`, `TEST-V2-E01..E06`, `TEST-V2-P01..P05`.
- **Suggested Git branch:** `feature/security-app-validation`.
- **Definition of Done:** Alpha öncesi zorunlu multi-UID VM güvenlik kapısı geçti; tüm performans/uyumluluk sınırlamaları doğrulandı.

### Milestone 8 — Release Readiness
- **Goal:** `v0.1.0` MVP sürümünü kabul testleri, bağımlılık/lisans denetimi, Arch `PKGBUILD` ve dürüst kullanıcı dokümantasyonuyla yayına hazırlamak (`T-V2-6.1..T-V2-6.3`).
- **Scope:** `packaging/arch/PKGBUILD` (`--frozen`, servis yok), `README.md` TR/EN + bilinen sınırlar, son `cargo deny check`, `SHA256SUMS` & imzalama kontrol listesi *(sürüm etiketi ancak kullanıcı release onayıyla basılır)*.
- **Dependencies:** Milestone 7.
- **Deliverables:** `packaging/arch/PKGBUILD`, release dokümantasyonu ve release kapısı raporu.
- **Acceptance criteria:** Tüm Milestone 1–7 test kapıları yeşil; `cargo deny` 0 ihlal; lisans dosyası & telif bilgisi tutarlı; `clean makepkg` geçer.
- **Security requirements:** `REQ-V2-S08`, `SECURITY.md` bildirim kanalı aktif, release artefact'larında hassas veri/`pcap` sıfır.
- **Test requirements:** Tam MVP DoD doğrulama koşumu + temiz `makepkg` kurulum/kaldırma testi.
- **Suggested Git branch:** `release/v0.1.0` *(yalnız kullanıcı release onayıyla `main`+`develop` birleşimi)*.
- **Definition of Done:** Production Release Readiness kapısı **`GO`**, kullanıcı onayıyla yayıma hazır.

### Phase 7 — Future Architecture (MVP Sonrası)
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-7.1` | A2 `nftables socket cgroupv2` & `flags owner` vs `ExecStopPost` VM spike'ı ve `libnftables` vs saf Rust netlink kararı | `T-V2-6.3` | Araştırma raporu + yeni ADR | Faz 7 `DEFERRED` | `COMPAT-001`, `ARCH-002` | `systemctl reload nftables` `EPERM` vermez; lisans uyumlu (`cargo-deny`) | Faz 7 VM testi | `M` |
| `T-V2-7.2` | `dpissoff-helper` (`CAP_NET_ADMIN`, `O_NOFOLLOW`/`fstat`, port `inode` takibi, `<1024` port reddi) | `T-V2-7.1` | Yeni crate + systemd unit'ler | Faz 7 `DEFERRED` | `SEC-002`, `SEC-003` | Symlink/TOCTOU/port saldırı simülasyonları reddedilir | Faz 7 VM güvenlik paketi | `L` |
| `T-V2-7.3` | Always-on `dpissoffd` + `dpissoff-ipc` + transparent listener (`SO_ORIGINAL_DST`) + `UDP/443 reject` + Global Mode loop koruması | `T-V2-7.2` | Yeni crate'ler + `sys/` | Faz 7 `DEFERRED` | `REL-001`, `ISO-001` | Firefox/Node updater yakalanır; helper timeout `≤ 2s` fail-open | Faz 7 E2E + VM | `L` |
| `T-V2-7.4` | Firewall/ekosistem VM uyumluluğu (`firewalld`, `UFW`, `iptables`, `Docker`, `WireGuard`) + `disorder`/`oob` + `probe` + opt-in DoH | `T-V2-7.3` | `testkit/lab/vm/` + `dpissoff-core` | Faz 7 `DEFERRED` | `COMPAT-001`, `PROTO-001` | Sıfır firewall çakışması; `disorder`/`oob` + DoH opsiyonel çalışır | Faz 7 VM uyumluluk | `L` |
| `T-V2-7.5` | UDP ses/görüntü/QUIC (`A3` `NFQUEUE`) gereklilik değerlendirmesi & `DPIssOff Desktop` GUI (`GTK4`) | `T-V2-7.4` | Ayrı değerlendirme/crate | Faz 7 `DEFERRED` | `COMPAT-002` | Yalnız saha kanıtı gerektirirse yeni ADR ile başlatılır | Faz 7 değerlendirmesi | `L` |
