# AGENTS.md — DPIssOff Yapay Zekâ Geliştirici ve Mühendislik Kuralları

**Amaç:** Bu dosya, DPIssOff deposunu okuyacak, PoC hazırlayacak, kodlayacak veya inceleyecek tüm yapay zekâ ajanları ve geliştiriciler için **bağlayıcı** mimari, güvenlik ve süreç kurallarını içerir.  
**Aktif Aşama:** Faz 3 — **Core Implementation (`Milestone 1: Rust Workspace Foundation`, `feature/workspace-foundation`; Architecture Freeze `GO`)**

---

## 1. Kanonik Kaynak ve Mevcut Proje Durumu (Zorunlu)

1. **Tek aktif mimari kaynağı [`docs/`](./docs/README.md) dizinidir (Architecture V2).**
2. **[`audit/`](./audit/AUDIT_REPORT.md) tarihsel referanstır (salt-okunur).** Denetim raporlarındaki eski V1 tasarım kararlarını veya önerilerini aktif gereksinim olarak kullanma; `audit/` dosyalarını değiştirme.
3. **Eski V1 mimari kararlarını geçerli talimat olarak kullanma.** V1 dokümanları aktif repository'den kaldırılmış ve arşivlenmiştir.
4. **Phase 1 & 1B PoC doğrulaması tamamlanmıştır ([research/POC_SUMMARY.md](./research/POC_SUMMARY.md) — `13 PASS`, `4 PARTIAL`, `0 FAIL`).**
5. **Architecture Freeze tamamlanmıştır ([docs/ARCHITECTURE_FREEZE.md](./docs/ARCHITECTURE_FREEZE.md) — `GO`; `OQ-08` `MIT OR Apache-2.0` ve `G6` risk kabulü onaylandı; Production Release `NO-GO`).**
6. **Faz 3 üretim kodlaması aşamalı Milestone 1–8 planına uyar ([docs/DEVELOPMENT_ROADMAP.md](./docs/DEVELOPMENT_ROADMAP.md)).** Her milestone kendi `feature/<name>` branch'i üzerinde, belirlenen kapsamı aşmadan ve Alpha/Release zorunlu güvenlik kapılarını (`POC-07` / `TEST-V2-S02-VM`) kaldırmadan geliştirilir.
7. **MVP (`v0.1`) rootless, daemonless ve application-first olarak tasarlanmıştır** (`dpissoff-core` + `dpissoff-cli`, tek `dpissoff` ikilisi, oturum başına ephemeral loopback SOCKS5).
8. **Privileged helper, kalıcı daemon (`dpissoffd`), IPC (`dpissoff-ipc`), `nftables`, `Global Mode`, `UDP/NFQUEUE` ve GUI MVP kapsamı dışındadır** (Faz 7'ye ertelenmiştir).
9. **Deneyler yalnızca kontrollü ve izinli test ortamlarında gerçekleştirilmelidir** (localhost, mock servisler, sentetik trafik, izole `netns` veya VM; proje dışında geçici dizinde).
10. **Doğrulanmamış teknik varsayımlar doğrulanmış gibi sunulmamalıdır.** Yalnızca [docs/README.md](./docs/README.md#2-kanıt-standardı-zorunlu-etiket-sözlüğü) içindeki 7 standart kanıt etiketini kullan.

---

## 2. Önce Okunacak Dokümanlar

Herhangi bir göreve başlamadan önce şu sırayla incele:
1. [docs/README.md](./docs/README.md) — Architecture V2 giriş noktası ve kanıt standardı.
2. [docs/PROJECT_SPECIFICATION.md](./docs/PROJECT_SPECIFICATION.md) & [docs/MVP_SPECIFICATION.md](./docs/MVP_SPECIFICATION.md) — MVP kapsam sözleşmesi ve kanonik `REQ-V2-*` gereksinimleri.
3. [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) & [docs/REPOSITORY_STRUCTURE.md](./docs/REPOSITORY_STRUCTURE.md) — Daemonsuz 2-crate mimari ve kaynak modeli.
4. [docs/SECURITY.md](./docs/SECURITY.md) & [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) — Güvenlik sınırları ve SSRF/cross-UID modeli.
5. [docs/POC_PLAN.md](./docs/POC_PLAN.md) & [docs/ARCHITECTURE_FREEZE.md](./docs/ARCHITECTURE_FREEZE.md) — PoC deneyleri ve Freeze kapıları.
6. [docs/adr/README.md](./docs/adr/README.md) — V2 ADR kararları (`ADR-V2-001`..`009`).

---

## 3. Değişmez Proje İlkeleri (`ADR-V2-009`)

- **Application-first:** Seçilmeyen hiçbir uygulamanın ağ ayarlarına, DNS'ine veya trafiğine müdahale edilmez (`REQ-V2-I01`).
- **No MITM & Zero Telemetry:** TLS sertifikası üretme/değiştirme, şifreli içerik çözme ve dış sunucuya metrik/telemetri gönderme kesinlikle yasaktır (`REQ-V2-S04`).
- **Loopback-only & Local-only:** Dinleyiciler yalnızca `127.0.0.1` veya `::1` bağlar (`REQ-V2-S02`). Harici proxy/VPN bağımlılığı eklenmez.
- **Fail-open parser / Dürüst oturum semantiği (`ADR-V2-007`):** Parser hatası veya peek timeout'ta baytlar değiştirilmeden relay edilir; oturum çökmesi doğal fail-closed olarak açıkça belgelenir.

---

## 4. Mimari, Crate ve Güvenlik Kuralları (İhlal Edilemez)

1. **2-Crate Sınırı ([docs/REPOSITORY_STRUCTURE.md](./docs/REPOSITORY_STRUCTURE.md)):**
   - Hem `dpissoff-core` hem `dpissoff-cli` üzerinde `#![forbid(unsafe_code)]` korunur (`dpissoff-core` sıfır I/O, sıfır `tokio`, sıfır OS çağrısı içerir).
   - `crates/dpissoff-cli/src/sys/` altındaki Linux syscall adaptörleri (`NETLINK_SOCK_DIAG`, `pidfd_open`, `getrlimit`, opsiyonel `setsockopt`) proje kodunda doğrudan `unsafe` ihtiyacını ortadan kaldırmak için `rustix`'in güvenli Rust API'lerini tercih eder; bu yaklaşım bağımlılıkların kendi içlerinde `unsafe` içermediği garantisini vermez. `rustix` MSRV (`1.85.0`) veya `deny.toml` ile uyumsuz çıkarsa `libc` / `unsafe` seçeneğine otomatik geçiş yapılmaz (açık yeniden karar gerekir); tam MSRV ve `Cargo.lock` uyumluluğu M3 Part 2 bağımlılık eklemesinde doğrulanacaktır.
2. **Root Reddi (`REQ-V2-S01`):** `dpissoff` başlangıçta `euid == 0` kontrolü yapıp hemen çıkmalıdır; MVP'de capability, `sudo`, firewall veya sistem DNS değişikliği yasaktır.
3. **Shell Yasağı (`REQ-V2-S05`):** `sh -c`, `bash -c` veya shell string birleştirme kesinlikle yasaktır. Alt süreçler yalnızca `argv` dizisiyle ve mutlak yol doğrulanarak (`systemd-run --user --scope --slice=app.slice ... -- <exec>`) çalıştırılır.
4. **Ortam Değişkeni Sızıntısı Yasağı:** Hedef uygulamaya `ALL_PROXY` / `HTTPS_PROXY` gibi env değişkenleri enjekte etme.
5. **Yerel Proxy Güvenliği (`REQ-V2-S02`, `REQ-V2-S03`):**
   - Her bağlantıda `NETLINK_SOCK_DIAG` (`/proc/net/tcp{,6}` fallback) ile `idiag_uid == geteuid()` kontrolü yapılır; lookup başarısızlığında **fail-closed** kapatılır.
   - SSRF filtresi (loopback, link-local, RFC1918, CGNAT, ULA, `::ffff:0:0/96` unwrap, profil `ports` allowlist) ve tek-çözümlemeli DNS rebinding koruması zorunludur.
6. **Sınırlı Kaynaklar (`REQ-V2-S06`):** `16 KiB` peek tamponu (relay öncesi `drop()`), `max_connections` (`256`/`1024`), `RLIMIT_NOFILE` kontrolü, `max_blocking_threads(16)`, DNS `Semaphore(16)` ve 6 sabit timeout zorunludur.
7. **Hassas Veri Loglama Yasağı (`REQ-V2-S07`):** Parola, token, cookie, payload veya ham paket loglama; varsayılan `INFO` loglarında domain/IP basma.
8. **Kod Kopyalama Yasağı:** GoodbyeDPI, Zapret, ByeDPI veya SpoofDPI kaynak kodları kopyalanıp Rust'a çevrilemez.

---

## 5. Kod Kalitesi, Bağımlılık ve Doğrulama Kuralları (Faz 3+ Kodlama Başladığında)

- **Biçim ve Lint:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` ve `cargo deny check` hatasız geçmelidir.
- **Panic / `unwrap` Yasağı:** Üretim kodunda `.unwrap()` ve `.expect()` kullanılmaz (yalnız testlerde izin verilir).
- **Yasaklı MVP Bağımlılıkları:** MVP ikililerinde `rustls`, `openssl`, `native-tls`, `zbus`, `libnftables` bulunmaz.
- **Test Kapısı ([docs/TEST_STRATEGY.md](./docs/TEST_STRATEGY.md)):** MVP kabul kapısı tamamen rootless (`cargo test` + `cargo fuzz` + rootless `netns` lab) çalışmalıdır. Gerçek kullanıcı `pcap` dosyaları `tests/fixtures/` içine asla eklenmez.

---

## 6. Git Çalışma Kuralları (Zorunlu)

- **Branch Stratejisi (Hafifletilmiş Git Flow):** Kalıcı branch'ler `main` (kararlı sürümler) ve `develop` (aktif entegrasyon). Geçici branch'ler yalnız `research/<topic>`, `feature/<name>`, `fix/<name>`, `refactor/<component>`, `docs/<topic>`, `release/<version>`, `hotfix/<name>` biçiminde açılır; geliştirme branch'leri `develop` üzerinden açılıp `develop`'a birleştirilir.
- **Commit Standardı:** Conventional Commits 1.0.0 (`feat`, `fix`, `docs`, `refactor`, `test`, `perf`, `build`, `ci`, `chore`, `revert`), İngilizce ve imperative mood; her commit tek mantıksal atomik değişikliktir.
- **Merge ve İnceleme:** `develop`/`main` birleştirmeleri öncesi diff incelemesi ve ilgili test kapısı (`fmt`, `clippy`, `test`, `cargo deny check`) zorunludur. `release/*` ve `hotfix/*` değişiklikleri hem `main` hem `develop` üzerinde korunur.
- **Sürümleme ve Etiketler:** Semantic Versioning (`v0.1.0` vb.); ilk sürüm yayımlanmadan sürüm etiketi oluşturulmaz.
- **Gizlilik ve Geçmiş Koruması:** Commit öncesi staged diff'te gizli anahtar, token, `.env` veya `pcap` olmadığı doğrulanır. `main` ve `develop` üzerinde `--force` push ve ortak geçmişi yeniden yazma yasaktır.

---

## 7. Yapılmaması Gerekenler (Ajan Kısıtları)

- Faz 2 Architecture Freeze tamamlanmadan ve ilgili milestone onayı verilmeden kapsam dışı üretim kodu yazma.
- Geliştirme ortamında geliştiricinin izni olmadan `sudo` çalıştırma, sistem firewall kurallarını değiştirme, `/etc/` altına yazma veya kalıcı servis etkinleştirme.
- MVP (`v0.1`) tamamlanmadan Faz 7 (`dpissoff-helper`, `dpissoffd`, `nftables`, `Global Mode`, GUI, `eBPF`, `NFQUEUE`) kodu yazma.
- `audit/` altındaki tarihsel denetim dosyalarını değiştirme.
