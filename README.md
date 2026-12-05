# DPIssOff

> **Mind your own packets.**  
> *Application-Selective DPI Circumvention for Linux.*

> [!IMPORTANT]
> **Proje Durumu — Faz 3 Core Implementation (`Milestone 2: Configuration & Session Model`):** Bu repository **Architecture V2** dokümantasyonunu ([docs/](./docs/README.md)), Phase 1/1B host PoC kanıtlarını (`13 PASS`, `4 PARTIAL`, `0 FAIL` — [research/POC_SUMMARY.md](./research/POC_SUMMARY.md)), **`MIT OR Apache-2.0`** çift lisansını ([LICENSE-MIT](./LICENSE-MIT), [LICENSE-APACHE](./LICENSE-APACHE)), Milestone 1 workspace entegrasyonunu (`develop`) ve Milestone 2 yapılandırma/profil/oturum/runtime sınır modüllerini (`dpissoff-core` + `dpissoff-cli`, sentetik `tests/fixtures/*`, ayrıştırılmış parser fuzz hedefleri `fuzz/fuzz_targets/{config_toml,profile_toml,session_metadata_json}.rs`) içerir. Architecture Freeze **`GO`**, Production Release **`NO-GO`** durumundadır (`run`/`stop`/`status`/`profile`/`doctor` henüz implemente edilmemiştir).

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

## Geliştirme, Derleme ve Test (Milestone 2)

- **Rust Gereksinimleri:** Edition `2024`, MSRV **`1.85`** ([Cargo.toml](./Cargo.toml), [rust-toolchain.toml](./rust-toolchain.toml); doğrulanan geliştirme ortamı `rustc 1.100.1` `stable` ve `rustc 1.85.0`).
- **Sürüm Politikası:** Yayımlanmamış geliştirme ön-sürümü `0.1.0-dev`.
- **Milestone 2 Bileşenleri:** `dpissoff-core` (`resource`, `config`, `profile`, `session`), `dpissoff-cli` (`runtime` `$XDG_RUNTIME_DIR` tam `0700`/`0600` doğrulaması, atomik `create_session`/`update_session` ve `/dev/urandom` tabanlı `reserve_session`), `tests/fixtures/{valid_config.toml,valid_discord_profile.toml}` ve izole `fuzz/fuzz_targets/{config_toml,profile_toml,session_metadata_json}.rs` hedefleri (`libfuzzer-sys` + nightly gerektirir). Doğrulanan host fuzz smoke çalıştırması (`config_toml`, birleşik hedef): `2,477,583` çalıştırma / `61 s` / `0` crash ([fuzz/README.md](./fuzz/README.md)).

```bash
# Derleme ve statik kalite kontrolleri
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo +1.85.0 test --workspace --locked
cargo build --workspace --locked

# Mevcut CLI kullanımı (--help ve --version çalışır; alt komutlar henüz implemente edilmemiştir)
cargo run --locked -p dpissoff-cli -- --help
cargo run --locked -p dpissoff-cli -- --version
```

*(Planlanan `run`, `stop`, `status`, `profile`, `doctor` alt komutları Milestones 2–6'da geliştirilecektir; şu aşamada açıkça `not implemented` hatası (`exit 1`) verir.)*

### Hedeflenen MVP CLI Deneyimi (Milestones 2–6 Yol Haritası)

```bash
# Henüz implemente edilmedi — hedeflenen v0.1 kullanıcı arayüzü:
dpissoff run discord
dpissoff status
dpissoff stop discord
dpissoff profile validate discord
dpissoff doctor --redact
```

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
- **PoC, Test, Yol Haritası & Freeze:** [docs/POC_PLAN.md](./docs/POC_PLAN.md) · [docs/TEST_STRATEGY.md](./docs/TEST_STRATEGY.md) · [docs/DEVELOPMENT_ROADMAP.md](./docs/DEVELOPMENT_ROADMAP.md) · [docs/TRACEABILITY_MATRIX.md](./docs/TRACEABILITY_MATRIX.md) · [docs/ARCHITECTURE_FREEZE.md](./docs/ARCHITECTURE_FREEZE.md)
- **Kararlar & Katkı:** [docs/adr/README.md](./docs/adr/README.md) · [AGENTS.md](./AGENTS.md) · [CONTRIBUTING.md](./CONTRIBUTING.md)
- **Tarihsel Denetim Arşivi (Salt-Okunur):** [audit/AUDIT_REPORT.md](./audit/AUDIT_REPORT.md) *(V1 tasarımı üzerine tarihsel denetimdir; aktif mimari talimatı değildir.)*

---

## English Summary

**DPIssOff** (*"Mind your own packets"*) is a planned open-source, application-selective DPI circumvention tool for Linux (targeting Arch Linux `x86_64`, `systemd`, `cgroup v2`). Under **Architecture V2**, the MVP (`v0.1`) is designed as a **rootless, daemonless, session-based CLI launcher** with per-session ephemeral loopback SOCKS5 listeners, `NETLINK_SOCK_DIAG` cross-user UID verification, SSRF/DNS-rebinding filtering, and stream-level desync (`tlsrec`, `split`) without TLS MITM, external servers, or telemetry. Currently in **Phase 3 Core Implementation (`Milestone 2: Configuration & Session Model` on `feature/config-session-model`)** following completed Milestone 1 (`develop` integration) and Phase 2 Architecture Freeze (`13 PASS`, `4 PARTIAL`, `0 FAIL` on host PoC validation; dual-licensed under `MIT OR Apache-2.0`; typed TOML config/profile validation, bounded resource/timeout budgets, immutable `SessionId`/`SessionMetadata`, exact `$XDG_RUNTIME_DIR` `0700`/`0600` atomic `create_session`/`update_session`/`reserve_session`, and split parser fuzz targets). Session, launcher, and proxy subcommands are not implemented yet and Production Release remains `NO-GO`.

---

## Yasal Uyarı ve Lisans

- **Yasal Sorumluluk:** Ağ filtreleme atlatma araçlarının kullanımı ve dağıtımı yerel mevzuata tabi olabilir; bu yazılımın kullanımından doğan hukuki sorumluluk tamamen kullanıcıya aittir (`OQ-15`).
- **Lisans:** **`MIT OR Apache-2.0`** çift lisansı ([LICENSE-MIT](./LICENSE-MIT), [LICENSE-APACHE](./LICENSE-APACHE) — bkz. [docs/adr/0008-dependency-and-licensing-strategy.md](./docs/adr/0008-dependency-and-licensing-strategy.md)). Katkılar aksi açıkça belirtilmedikçe aynı çift lisans kapsamında kabul edilir ([CONTRIBUTING.md](./CONTRIBUTING.md)).
