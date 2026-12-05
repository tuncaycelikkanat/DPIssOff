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
| `T-V2-0.3` | Açık lisans kararının (`OQ-08`) seçilmesi (`MIT OR Apache-2.0` vs `GPL-3.0-or-later`) | `T-V2-0.2` | `docs/adr/0008-*` | `REQ-V2-S08` | `ARCH-002` | Lisans kararı proje sahibi tarafından onaylanır | Karar kaydı (`G5`) | `XS` |

### Phase 1 — Proof of Concept (Üretim Kodu Yok)
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-1.1` | Launcher, Arch Discord wrapper, proxy kapsamı ve DNS PoC'ları | `T-V2-0.1` | İzole geçici PoC dizini + `docs/DISCORD_COMPATIBILITY.md` | `REQ-V2-F02`, `REQ-V2-F08`, `REQ-V2-F09` | `ISO-001`, `COMPAT-002` | `POC-01`, `POC-02`, `POC-09` gözlemleri kaydedilir | `POC-01`, `POC-02`, `POC-09` | `S` |
| `T-V2-1.2` | Oturum yaşam döngüsü, çoklu oturum, kapanış ve PID reuse PoC'ları | `T-V2-0.1` | İzole geçici PoC dizini | `REQ-V2-F03`, `REQ-V2-F04`, `REQ-V2-F10`, `REQ-V2-I03` | `ARCH-001`, `REL-001` | `POC-03`, `POC-04`, `POC-14`, `POC-15` PASS | `POC-03`, `POC-04`, `POC-14`, `POC-15` | `S` |
| `T-V2-1.3` | Proxy güvenliği, SSRF/rebinding, multi-UID `sock_diag` ve dual-stack PoC'ları | `T-V2-0.1` | İzole geçici PoC dizini (ve VM) | `REQ-V2-F05`, `REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-I02` | `SEC-001` | `POC-06`, `POC-07`, `POC-08` PASS | `POC-06`, `POC-07`, `POC-08` | `S` |
| `T-V2-1.4` | Executor, half-close, server-first, timeout, kaynak bütçesi ve wire `tcpdump` PoC'ları | `T-V2-0.1` | İzole geçici PoC dizini + `netns` lab | `REQ-V2-F06`, `REQ-V2-F07`, `REQ-V2-S06`, `REQ-V2-I01` | `PROTO-001`, `PERF-001` | `POC-05`, `POC-10..13`, `POC-16`, `POC-17` PASS | `POC-05`, `POC-10..13`, `POC-16`, `POC-17` | `M` |

### Phase 2 — Architecture Freeze
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-2.1` | PoC bulgularına göre V2 doküman ve ADR güncellemeleri (gerekirse) | `T-V2-1.1`..`1.4` | `docs/*.md`, `docs/adr/*.md` | Etkilenen `REQ-V2-*` | İlgili bulgular | PoC fail/uyumsuzluk varsa mimari notu kapatılır | Gözden geçirme | `XS` |
| `T-V2-2.2` | `G1`–`G6` Freeze Kapıları onayı ve ADR'lerin `Accepted` statüsüne alınması | `T-V2-0.3`, `T-V2-2.1` | `docs/ARCHITECTURE_FREEZE.md` | Tümü | Tümü | `G1`–`G6` tümü `PASS` işaretlenir | Freeze kontrol listesi | `XS` |

### Phase 3 — Core Implementation
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-3.1` | 2-crate Cargo workspace, `rust-toolchain.toml`, `deny.toml`, `LICENSE`, CI iskeleti *(İlk implementasyon görevi)* | `T-V2-2.2` | `Cargo.toml`, `Cargo.lock`, `deny.toml`, `LICENSE`, `crates/*`, `.github/workflows/ci.yml` | `REQ-V2-S04`, `REQ-V2-S08` | `ARCH-002`, `ARCH-003` | `fmt`, `clippy`, `cargo deny check` boş iskelette yeşil | `TEST-V2-S09` | `S` |
| `T-V2-3.2` | `dpissoff-core` TLS ClientHello/SNI/ECH ve HTTP/1.x Host parser'ları | `T-V2-3.1` | `crates/dpissoff-core/src/{tls,http}.rs` | `REQ-V2-F06` | `PROTO-001` | `#![forbid(unsafe_code)]`, `unwrap` yok, tüm RFC/sınır testleri geçer | `TEST-V2-U01`, `TEST-V2-U02` | `S` |
| `T-V2-3.3` | `dpissoff-core` SOCKS5 parser, SSRF/CIDR filtresi, strateji ve domain eşleme | `T-V2-3.1` | `crates/dpissoff-core/src/{socks5,ssrf,strategy,domain}.rs` | `REQ-V2-F03`, `REQ-V2-F07`, `REQ-V2-S03` | `SEC-001`, `PROTO-001` | `::ffff:` unwrap, `0x07`/`0x02` kararları, `split`/`tlsrec` planı testten geçer | `TEST-V2-U03`, `TEST-V2-U05`, `TEST-V2-U06` | `S` |
| `T-V2-3.4` | `dpissoff-core` config/profil TOML doğrulayıcı ve 4 fuzz hedefi + sentetik fixture'lar | `T-V2-3.2`, `T-V2-3.3` | `crates/dpissoff-core/src/config.rs`, `fuzz/`, `tests/fixtures/` | `REQ-V2-F01`, `REQ-V2-S05` | `TEST-001` | Geçersiz `exec`/loopback dışı IP reddi; 4 fuzz hedefinde sıfır panic | `TEST-V2-U04`, `TEST-V2-F01..F04` | `S` |
| `T-V2-3.5` | `dpissoff-cli` ephemeral SOCKS5 dinleyici, `sys::sock_diag`, tek-çözümleme DNS + post-DNS SSRF, kota/RLIMIT | `T-V2-3.3`, `T-V2-3.4` | `crates/dpissoff-cli/src/{proxy,resolver,sys/sock_diag}.rs` | `REQ-V2-F03`, `REQ-V2-F05`, `REQ-V2-F08`, `REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-S06` | `ARCH-001`, `SEC-001`, `PERF-001` | Ephemeral `:0` bind, fail-closed `sock_diag`, DNS rebinding reddi | `TEST-V2-I01`, `TEST-V2-I08`, `TEST-V2-S02..S04` | `M` |
| `T-V2-3.6` | Desync executor (`tlsrec`/`split`, `select!` server-first, `half_close`/`idle` timeout, `16 KiB` drop) | `T-V2-3.5` | `crates/dpissoff-cli/src/{executor,sys/sockopt}.rs` | `REQ-V2-F07`, `REQ-V2-S06` | `PROTO-001`, `REL-001` | Server-first `< 50 ms`, half-close `30 s` kapanış, fail-open byte koruma | `TEST-V2-I02`, `TEST-V2-I03` | `M` |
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

### Phase 6 — MVP Release (`v0.1`)
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-6.1` | Yerel Arch `PKGBUILD` (servis enable yok, `--frozen` build) | `T-V2-5.1..5.5` | `packaging/arch/PKGBUILD` | `REQ-V2-S01`, `REQ-V2-S08` | `SEC-003` | Temiz `makepkg` kurulum/kaldırma; sıfır sistem servisi/firewall değişimi | Yerel paket testi | `S` |
| `T-V2-6.2` | Kullanıcı dokümantasyonu (`README.md`, TR/EN, dürüst Discord & UDP sınırları) | `T-V2-5.5` | `README.md`, kullanıcı rehberleri | `REQ-V2-S07` | `COMPAT-002`, `ISO-001` | Ölçülmemiş performans veya tam Discord desteği iddiası yok | Doküman denetimi | `S` |
| `T-V2-6.3` | MVP (`v0.1`) Sürüm Kapısı & imzalı tag (`SHA256SUMS` + `.asc`/`.minisig`) | `T-V2-6.1`, `T-V2-6.2` | Release artefact'ları | Tüm `REQ-V2-*` | Tümü | Tüm MVP rootless testleri + `cargo deny` yeşil | MVP DoD kontrolü | `XS` |

### Phase 7 — Future Architecture (MVP Sonrası)
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-7.1` | A2 `nftables socket cgroupv2` & `flags owner` vs `ExecStopPost` VM spike'ı ve `libnftables` vs saf Rust netlink kararı | `T-V2-6.3` | Araştırma raporu + yeni ADR | Faz 7 `DEFERRED` | `COMPAT-001`, `ARCH-002` | `systemctl reload nftables` `EPERM` vermez; lisans uyumlu (`cargo-deny`) | Faz 7 VM testi | `M` |
| `T-V2-7.2` | `dpissoff-helper` (`CAP_NET_ADMIN`, `O_NOFOLLOW`/`fstat`, port `inode` takibi, `<1024` port reddi) | `T-V2-7.1` | Yeni crate + systemd unit'ler | Faz 7 `DEFERRED` | `SEC-002`, `SEC-003` | Symlink/TOCTOU/port saldırı simülasyonları reddedilir | Faz 7 VM güvenlik paketi | `L` |
| `T-V2-7.3` | Always-on `dpissoffd` + `dpissoff-ipc` + transparent listener (`SO_ORIGINAL_DST`) + `UDP/443 reject` + Global Mode loop koruması | `T-V2-7.2` | Yeni crate'ler + `sys/` | Faz 7 `DEFERRED` | `REL-001`, `ISO-001` | Firefox/Node updater yakalanır; helper timeout `≤ 2s` fail-open | Faz 7 E2E + VM | `L` |
| `T-V2-7.4` | Firewall/ekosistem VM uyumluluğu (`firewalld`, `UFW`, `iptables`, `Docker`, `WireGuard`) + `disorder`/`oob` + `probe` + opt-in DoH | `T-V2-7.3` | `testkit/lab/vm/` + `dpissoff-core` | Faz 7 `DEFERRED` | `COMPAT-001`, `PROTO-001` | Sıfır firewall çakışması; `disorder`/`oob` + DoH opsiyonel çalışır | Faz 7 VM uyumluluk | `L` |
| `T-V2-7.5` | UDP ses/görüntü/QUIC (`A3` `NFQUEUE`) gereklilik değerlendirmesi & `DPIssOff Desktop` GUI (`GTK4`) | `T-V2-7.4` | Ayrı değerlendirme/crate | Faz 7 `DEFERRED` | `COMPAT-002` | Yalnız saha kanıtı gerektirirse yeni ADR ile başlatılır | Faz 7 değerlendirmesi | `L` |
