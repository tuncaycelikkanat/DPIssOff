# DPIssOff

> **Mind your own packets.**  
> *Application-Selective DPI Circumvention for Linux.*

> [!IMPORTANT]
> **Proje Durumu — `Milestone 1–3 COMPLETE`, `Milestone 4–6 IN PROGRESS` (`feature/tcp-relay-reliability`):** Bu repository **Architecture V2** dokümantasyonunu ([docs/](./docs/README.md)), Phase 1/1B PoC kanıtlarını (`13 PASS`, `4 PARTIAL`, `0 FAIL` — [research/POC_SUMMARY.md](./research/POC_SUMMARY.md)), Kontrollü Loopback Pass-Through Benchmark Kanıtını ([docs/BENCHMARK_EVIDENCE.md](./docs/BENCHMARK_EVIDENCE.md)), **`MIT OR Apache-2.0`** çift lisansını ([LICENSE-MIT](./LICENSE-MIT), [LICENSE-APACHE](./LICENSE-APACHE)), tamamlanmış Milestone 1–3 temelini (`dpissoff-core` I/O'suz parser'lar, SSRF/domain/access/strategy politikaları, `rustix 1.1.6` + `tokio 1.54.1` ile `NETLINK_SOCK_DIAG`/loopback proxy/DNS çözümleme, ana + fuzz `cargo deny check` `PASS`, `M1-005` CI action SHA sabitlemesi) ve kısmen uygulanmış M4–M6 bileşenlerini (pass-through TCP relay, `pidfd`/oturum yöneticisi/startup rollback/`flock(2)` kilitleri, kontrollü yerel süreç için `run`/`stop`, `status`/`doctor`/`config`/`profile` CLI komutları ve yapısal gizlilik loglaması) içerir. Architecture Freeze **`GO`**, **Alpha: `NO-GO`**, **Production Release: `NO-GO`** durumundadır: `launcher.rs` (`systemd-run --user` + `--proxy-server`), `run --detach`, aktif `tlsrec`/`split` trafik manipülasyonu, `testkit/lab`, `packaging/profiles/discord.toml`, `packaging/arch/PKGBUILD` ve zorunlu Alpha güvenlik kapısı **`TEST-V2-S02-VM` (`BLOCKED`)** henüz açık/beklemededir.

---

## DPIssOff Nedir?

DPIssOff, Arch Linux (`x86_64`, `systemd`, `cgroup v2`) başta olmak üzere Linux sistemler için tasarlanan, **uygulama seçimine dayalı** ve açık kaynaklı bir DPI (Deep Packet Inspection) atlatma aracıdır.

Architecture V2 MVP (`v0.1`) **rootless, daemonsuz ve oturum tabanlı** olarak tasarlanmıştır:
- **Seçici Başlatma:** Seçilmeyen uygulamaların (Firefox, Steam, sistem servisleri vb.) ağ ayarlarına, DNS'ine veya trafiğine dokunulmaz.
- **Oturum Başına İzole Proxy:** Her `dpissoff run <application>` çalıştırması kendi sürecinde ephemeral loopback SOCKS5 dinleyicisi (`127.0.0.1:0`, opsiyonel `[::1]:0`) açar, `systemd-run --user --scope --slice=app.slice` içinde uygulamayı başlatır ve oturum bitince kaynaklarını temizler.
- **Stream Düzeyi Desync:** Yalnızca profilin `domains` listesiyle eşleşen `ClientHello` / HTTP istek çerçevelerine `tlsrec` ve `split` uygular; eşleşmeyen veya bilinmeyen protokolleri değiştirmeden relay eder (fail-open).

### Ne Yapmaz?
- **VPN veya anonimlik aracı değildir:** IP adresinizi gizlemez, dış sunucuya trafik yönlendirmez.
- **TLS MITM yapmaz:** Sertifika üretmez/değiştirmez, şifreli içeriği çözmez veya okumaz.
- **Telemetri içermez:** Parola, token, cookie, mesaj veya trafik verisi toplamaz/göndermez.
- **MVP'de sistem değişikliği yapmaz:** Kalıcı daemon, privileged helper, `nftables`/firewall kuralı, routing veya sistem DNS değişikliği yoktur.

---

## Planlanan Mimari Özeti (Architecture V2 MVP)

```mermaid
flowchart LR
    CLI["dpissoff run discord"] -->|"argv + --proxy-server"| SCOPE["systemd --user scope (app.slice)"]
    SCOPE -->|"Loopback Ephemeral SOCKS5 :0"| PROXY["dpissoff Oturum Proxy (Rootless)"]
    PROXY -->|"NETLINK_SOCK_DIAG UID + SSRF Filtresi"| CORE["dpissoff-core (Parser + Desync Planı)"]
    CORE -->|"tlsrec / split veya Fail-Open"| NET["İnternet"]
    OTHER["Diğer Uygulamalar"] -->|"Doğrudan (Dokunulmaz)"| NET
```

## Geliştirme, Derleme ve Test (M1–M3 Tamamlandı; M4–M6 Kısmi)

- **Rust Gereksinimleri:** Edition `2024`, MSRV **`1.85.0`** ([Cargo.toml](./Cargo.toml), [rust-toolchain.toml](./rust-toolchain.toml)); hem `dpissoff-core` hem `dpissoff-cli` üzerinde `#![forbid(unsafe_code)]` korunur.
- **Sürüm Politikası:** Yayımlanmamış geliştirme ön-sürümü `0.1.0-dev`.
- **Tamamlanan Çekirdek Bileşenler (M1–M3 `COMPLETE`):** `dpissoff-core` (sıfır I/O: `resource`, `config`, `profile`, `session`, `protocol`, `socks5`, `tls`, `http`, `ssrf`, `domain`, `access`, `strategy`), `dpissoff-cli` içinde `runtime`, `sys/sock_diag` (`NETLINK_SOCK_DIAG` + `4 MiB` `/proc/net/tcp{,6}` fallback), `resolver` (`SystemDnsBackend` + post-DNS SSRF + `Semaphore(16)`), `proxy` (`LocalLoopbackProxy` + kotalar), sentetik `tests/fixtures/*` ve `fuzz/` hedefleri (`config_toml`, `profile_toml`, `session_metadata_json`, `socks5_request`, `tls_client_hello`, `http_request`).
- **Kısmi Uygulanan Bileşenler (M4–M6 `IN PROGRESS`):**
  - **M4:** `executor.rs` ve `sys/sockopt.rs` ile genel amaçlı pass-through TCP relay, backpressure, half-close/idle timeout ve kota temizliği; aktif `tlsrec`/`split` trafik manipülasyonu ve `testkit/lab` **PENDING**.
  - **M5:** `sys/pidfd.rs` (`ControlledChildGuard`, `LinuxProcessInspector`, `ChildExitOutcome`), `session.rs` (`SessionManager`, `ManagedSession`, `ControlledProcessSession` rollback/iptal) ve çekirdek `flock(2)` oturum/profil kilitleme; `launcher.rs` (`systemd-run --user --scope`, `--proxy-server` enjeksiyonu) **PENDING**.
  - **M6:** `run <profile> [--json]` / `stop <session-id|profile> [--json]` (yalnız kontrollü yerel süreç yönetimi), `status [--json]`, `doctor [--json] [--redact]`, `profile list|show|new|validate|rm`, `config validate` (`O_NOFOLLOW | O_NONBLOCK` dosya doğrulaması), yapısal `OperationalEvent` gizlilik loglaması ve fallback redaksiyon; `run --detach`, canlı proxy/launcher orkestrasyonu ve `packaging/profiles/discord.toml` **PENDING**.
- **Açık Kapılar:** Zorunlu çok-kullanıcılı Alpha güvenlik kapısı `TEST-V2-S02-VM` (`BLOCKED`), `packaging/arch/PKGBUILD` + `packaging/profiles/discord.toml` (`M7–M8`) ve M4/M5 bekleyen ağ/launcher entegrasyonları (**Alpha `NO-GO`**, **Production Release `NO-GO`**). *(Not: `.github/workflows/ci.yml` içindeki `M1-005` action SHA sabitlemesi tamamlanmıştır; kullanıcı namespace sandbox ortamlarında `/tmp` ata UID `65534` görüldüğünden `RuntimeStore` üst-dizin doğrulaması fail-closed reddeder, üretim sahiplik denetimi sandbox için gevşetilmez ve gerçek host doğrulaması gerekir.)*

```bash
# Derleme, statik kalite ve bağımlılık güvenlik kontrolleri
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo +1.85.0 test --workspace --locked
cargo build --workspace --release --locked
cargo deny check

# Mevcut CLI kullanımı (uygulanan alt komutlar)
cargo run --locked -p dpissoff-cli -- --help
cargo run --locked -p dpissoff-cli -- --version
cargo run --locked -p dpissoff-cli -- run demo --json
cargo run --locked -p dpissoff-cli -- stop demo --json
cargo run --locked -p dpissoff-cli -- status --json
cargo run --locked -p dpissoff-cli -- doctor --json --redact
cargo run --locked -p dpissoff-cli -- profile list --json
cargo run --locked -p dpissoff-cli -- profile new demo --exec /usr/bin/true
cargo run --locked -p dpissoff-cli -- profile show demo --json
cargo run --locked -p dpissoff-cli -- profile validate demo
cargo run --locked -p dpissoff-cli -- profile rm demo
cargo run --locked -p dpissoff-cli -- config validate /path/to/config.toml
```

*(`run` ve `stop` şu aşamada yalnızca kontrollü yerel süreç başlatma, durum takibi ve temiz sonlandırma yürütür; `--detach` (`exit 1`), ağ yönlendirmesi, `--proxy-server` enjeksiyonu, `systemd-run --user` kapsaması ve DPI atlatma stratejileri henüz desteklenmez.)*

---

## Bilinen Sınırlamalar (Architecture V2 MVP)

- **Launcher-first:** Çalışmakta olan bir uygulamaya sonradan bağlanma (`attach`) desteklenmez; uygulama `dpissoff run` ile başlatılmalıdır.
- **Proxy Flag Sınırı (`--proxy-server`):** MVP'de yalnızca `--proxy-server` bayrağını onurlandıran Chromium/Electron TCP akışları yakalanır; Node.js çekirdek modülleri, harici updater'lar veya proxy flag'i olmayan uygulamalar (örn. Firefox) kapsam dışındadır.
- **UDP / Ses ve Görüntü:** MVP yalnızca TCP (`HTTP`/`HTTPS`/`WSS`) akışlarını işler; Discord sesli/görüntülü görüşme ve ekran paylaşımı (UDP) trafiğine dokunulmaz (hedef ağda UDP engelliyse MVP çözemez).
- **Aynı-UID Güven Sınırı:** `NETLINK_SOCK_DIAG` yalnızca farklı Linux kullanıcılarının (`UID != owner`) erişimini engeller; aynı kullanıcı altındaki başka yerel süreçlere karşı uygulama kimliği doğrulaması sağlamaz.
- **DNS:** MVP sistem resolver'ını (`getaddrinfo`) kullanır; sistem DNS ayarlarını değiştirmez.

---

## Doküman Haritası

Tek aktif mimari kaynağı **[docs/](./docs/README.md)** dizinidir (`Architecture V2`):

- **Giriş & Kapsam:** [docs/README.md](./docs/README.md) · [docs/PROJECT_SPECIFICATION.md](./docs/PROJECT_SPECIFICATION.md) · [docs/MVP_SPECIFICATION.md](./docs/MVP_SPECIFICATION.md) · [docs/OPEN_QUESTIONS.md](./docs/OPEN_QUESTIONS.md)
- **Mimari & Yapı:** [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) · [docs/REPOSITORY_STRUCTURE.md](./docs/REPOSITORY_STRUCTURE.md) · [docs/AUDIT_REMEDIATION.md](./docs/AUDIT_REMEDIATION.md)
- **İzolasyon & Uyumluluk:** [docs/APP_ISOLATION.md](./docs/APP_ISOLATION.md) · [docs/DISCORD_COMPATIBILITY.md](./docs/DISCORD_COMPATIBILITY.md)
- **Güvenlik:** [docs/SECURITY.md](./docs/SECURITY.md) · [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md)
- **PoC, Test, Yol Haritası, Benchmark & Freeze:** [docs/POC_PLAN.md](./docs/POC_PLAN.md) · [docs/TEST_STRATEGY.md](./docs/TEST_STRATEGY.md) · [docs/BENCHMARK_EVIDENCE.md](./docs/BENCHMARK_EVIDENCE.md) · [docs/DEVELOPMENT_ROADMAP.md](./docs/DEVELOPMENT_ROADMAP.md) · [docs/TRACEABILITY_MATRIX.md](./docs/TRACEABILITY_MATRIX.md) · [docs/ARCHITECTURE_FREEZE.md](./docs/ARCHITECTURE_FREEZE.md)
- **Kararlar & Katkı:** [docs/adr/README.md](./docs/adr/README.md) · [AGENTS.md](./AGENTS.md) · [CONTRIBUTING.md](./CONTRIBUTING.md)
- **Tarihsel Denetim Arşivi (Salt-Okunur):** [audit/AUDIT_REPORT.md](./audit/AUDIT_REPORT.md) *(V1 tasarımı üzerine tarihsel denetimdir; aktif mimari talimatı değildir.)*

---

## English Summary

**DPIssOff** (*"Mind your own packets"*) is a work-in-progress, open-source, application-selective DPI circumvention tool for Linux (targeting Arch Linux `x86_64`, `systemd`, `cgroup v2`). Under **Architecture V2**, the MVP (`v0.1`) is designed as a **rootless, daemonless, session-based CLI launcher** enforcing `#![forbid(unsafe_code)]`, MSRV `1.85.0`, per-session ephemeral loopback SOCKS5 listeners, `NETLINK_SOCK_DIAG` cross-user UID verification, SSRF/DNS-rebinding filtering, and zero TLS MITM or telemetry. **Milestones 1–3 are complete** (bounded I/O-free parsers, SSRF/domain/access/strategy policy modules, Netlink/`/proc` peer UID verification, DNS resolver, loopback proxy, pinned CI action SHAs, `cargo deny check` passing on both root and `fuzz/`). **Milestones 4–6 are in progress** on `feature/tcp-relay-reliability` with pass-through TCP relay (`executor.rs`, `sys/sockopt.rs`, see `docs/BENCHMARK_EVIDENCE.md`), `pidfd`/kernel-`flock` session lifecycle (`sys/pidfd.rs`, `session.rs`, `runtime.rs`), local `profile_store.rs`, structural privacy logging (`log.rs`), and CLI subcommands (`run`/`stop` for controlled local processes only, `status`, `doctor`, `profile list/show/new/validate/rm`, `config validate`). `run --detach`, active `tlsrec`/`split` desync execution, `testkit/lab`, `launcher.rs` (`systemd-run --user` + `--proxy-server`), `packaging/profiles/discord.toml`, `packaging/arch/PKGBUILD`, and the mandatory multi-user VM Alpha gate (`TEST-V2-S02-VM`) remain open; **Alpha and Production Release stay `NO-GO`**.

---

## Yasal Uyarı ve Lisans

- **Yasal Sorumluluk:** Ağ filtreleme atlatma araçlarının kullanımı ve dağıtımı yerel mevzuata tabi olabilir; bu yazılımın kullanımından doğan hukuki sorumluluk tamamen kullanıcıya aittir (`OQ-15`).
- **Lisans:** **`MIT OR Apache-2.0`** çift lisansı ([LICENSE-MIT](./LICENSE-MIT), [LICENSE-APACHE](./LICENSE-APACHE) — bkz. [docs/adr/0008-dependency-and-licensing-strategy.md](./docs/adr/0008-dependency-and-licensing-strategy.md)). Katkılar aksi açıkça belirtilmedikçe aynı çift lisans kapsamında kabul edilir ([CONTRIBUTING.md](./CONTRIBUTING.md)).
