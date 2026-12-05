# DPIssOff — Bağımsız Mimari, Güvenlik ve Uygulanabilirlik Denetim Raporu (`AUDIT_REPORT`)

**Denetim Tarihi:** 2026-12-05  
**Proje Durumu:** Planlama / Mimari Tasarım Aşaması (36 Markdown dosyası, toplam `3.244` satır; üretim kodu **yoktur**)  
**Nihai Karar:** **`CONDITIONAL GO`** — `P0` blokajları (`REM-001`..`REM-007`) çözülmeden ve `T0.1`/`T0.2` saha doğrulamaları yapılmadan `P1` kodlamasına başlanmamalıdır (bkz. [FINAL_VERDICT.md](./FINAL_VERDICT.md)).

---

## 1. Yönetici Özeti

DPIssOff'un mevcut tasarım dokümanları iyi organize edilmiş, dürüst risk/bilinmeyen etiketlemesi yapan (`[THEORETICAL]`, `[ASSUMPTION]`, `[UNKNOWN]`) ve `ADR-0011` (MITM yok / telemetri yok) ile sağlam gizlilik ilkeleri koyan bir mimari taslak sunmaktadır. Özellikle çalışan sürece sonradan `attach` yerine **launcher-first** (`ADR-0004`) seçimi, `ALL_PROXY` env değişkeninden kaçınılması ve `eBPF`/`TUN` yerine daha sade çözümlere yönelinmesi mühendislik açısından isabetlidir.

Bununla birlikte bağımsız teknik denetim, **mevcut tasarımın bu hâliyle implementasyona hazır olmadığını** ortaya koymuştur. **2 CRITICAL** ve **7 HIGH** önem seviyesinde mimari, güvenlik, lisans, uyumluluk ve matematiksel kaynak çelişkisi tespit edilmiştir:

1. **Çoklu Profil Politikası Kırık (`ARCH-001`, CRITICAL):** Tüm oturumların tek paylaşılan dinleyici portunu (`47010` / `47011` / `47012`) kullanması `REQ-F20` (çoklu profil) ve `REQ-F07` (profil başına `domains`/strateji) gereksinimlerini imkânsız kılar.
2. **`flags owner` Sistem Firewall'unu Kilitler (`COMPAT-001`, CRITICAL):** `table inet dpissoff { flags owner }` tasarımı, Arch Linux'un varsayılan `/etc/nftables.conf` (`flush ruleset`) yenilemesini ve `sudo nft delete table inet dpissoff` kurtarma komutunu **`EPERM`** ile bozar.
3. **MVP Loopback Proxy Kimliksiz ve SSRF'ye Açık (`SEC-001`, HIGH):** `NO AUTH` sabit port `47010` başka kullanıcıların/süreçlerin proxy'yi kullanmasına (`REQ-I03` ihlali) ve yerel servislere SSRF pivotuna açıktır; `EXP-01` ile doğrulanan unprivileged `NETLINK_SOCK_DIAG` çözümü MVP'de zorunlu kılınmalıdır.
4. **`libnftables` Lisans Çelişkisi (`ARCH-002`, HIGH):** `libnftables` **`GPL-2.0-only`**'dir; `ADR-0010`'un `GPL-3.0-or-later` ve `Apache-2.0` seçenekleriyle uyumsuzdur. Saf Rust netlink zorunludur.
5. **Matematiksel Kaynak Çelişkisi (`PERF-001`, HIGH):** `4096` bağlantı hedefi `≥ 8224` FD (`> LimitNOFILE=8192`) ve `~156–164 MiB` RAM (`> MemoryMax=128M`) gerektirir; Tokio blocking havuzu (`512`) `TasksMax=256`'yı aşar.
6. **Saha Gerçekliği & Discord UDP (`COMPAT-002`, HIGH):** Türkiye ISP engellemeleri (`T0.1`) ve Discord'un UDP ses/video trafiği ile Node.js updater davranışı (`T0.2`) hiç ölçülmemiştir; UDP engelliyse A1/A2 Discord sesli görüşmeyi çözemez.

### Puan Özeti (Ayrıntı: [FINAL_VERDICT.md](./FINAL_VERDICT.md))

| Tasarım | Puan (/100) | Değerlendirme |
| :--- | :---: | :--- |
| **Mevcut Claude Tasarımı** | **56 / 100** | Kritik port paylaşımı, `flags owner` EPERM, lisans ve FD/RAM çelişkileri nedeniyle kodlamaya hazır değil |
| **Düzeltilmiş Mevcut Tasarım** | **78 / 100** | `P0`–`P2` düzeltmeleri ve `T0.1`/`T0.2` kapısı geçilirse uygulanabilir |
| **Bağımsız Önerilen Tasarım (Daemonsuz MVP → Saf-Rust Helper)** | **82 / 100** | `v0.1`'de 2 crate ile en düşük karmaşıklık, sıfır IPC/daemon çökme yüzeyi ve doğal oturum izolasyonu |

---

## 2. Rapor Haritası

- **[FINDINGS.md](./FINDINGS.md):** Tüm 14 benzersiz bulgunun (`ARCH-001`..`DOC-001`) tam 17 alanlı kayıtları, kanıtları ve çözümleri.
- **[EVIDENCE.md](./EVIDENCE.md):** Teknik iddia doğrulama tablosu (`VERIFIED`..`CONTRADICTED`), lisans doğrulamaları, Discord uyumluluk matrisi, 20 bileşenli Linux ekosistem matrisi ve `OQ-01..OQ-15` denetimi.
- **[ARCHITECTURE_REVIEW.md](./ARCHITECTURE_REVIEW.md):** 15 teknoloji kıyası, uygulama izolasyonu derin analizi, SOCKS5 & `CAP_NET_ADMIN` yetki sınırı, Rust/supply chain analizi, 11 ADR kararı ve 3'lü mimari karşılaştırma.
- **[REMEDIATION_PLAN.md](./REMEDIATION_PLAN.md):** `P0`–`P3` sıralı 14 düzeltme görevi (`REM-001`..`REM-014`) ve bağımlılık grafiği.
- **[TEST_RESULTS.md](./TEST_RESULTS.md):** `TEST_STRATEGY.md` denetimi, `EXP-01..EXP-04` deney kayıtları/ham çıktıları, koşulamayan testler ve SHA-256 dosya bütünlüğü manifesti.
- **[FINAL_VERDICT.md](./FINAL_VERDICT.md):** 100 üzerinden detaylı puanlama, Bölüm 27'deki 15 kritik soruya kesin yanıtlar ve `CONDITIONAL GO` kararı.

---

## 3. Repository Envanteri (36/36 Dosya İncelendi)

Denetim kapsamında repository'deki **tüm 36 Markdown dosyası** eksiksiz incelenmiştir; incelenemeyen dosya yoktur.

| Dosya | Satır | Amaç ve İçerik Özeti | Temel Bağımlılıklar | Çelişki / Dikkat Noktası |
| :--- | :---: | :--- | :--- | :--- |
| [README.md](file:///home/tuncay/Projects/DPIssOff/README.md) | 82 | Proje özeti, CLI örneği, bilinen sınırlar | Tüm `docs/*` | A1'de "izole scope" ifadesi aşırı güven verir (`ISO-01`) |
| [AGENTS.md](file:///home/tuncay/Projects/DPIssOff/AGENTS.md) | 100 | Geliştirici/ajan güvenlik ve kod kuralları | `SECURITY`, `ROADMAP` | Standart kanıt etiketleri bazı dokümanlarda ihlal edilmiş (`DOC-001`) |
| [CONTRIBUTING.md](file:///home/tuncay/Projects/DPIssOff/CONTRIBUTING.md) | 57 | Araçlar, Conventional Commits, DCO | `AGENTS`, `ADR-0010` | Tutarlı |
| [docs/PROJECT_OVERVIEW.md](file:///home/tuncay/Projects/DPIssOff/docs/PROJECT_OVERVIEW.md) | 206 | Özet, A1/A2/A3 kıyası, kendi 68/100 puanı | Tüm `docs/*` | Önerilen `T0.1` öncesi kodlama yasağı iyi, ancak A1 izolasyonu iyimser |
| [docs/ARCHITECTURE.md](file:///home/tuncay/Projects/DPIssOff/docs/ARCHITECTURE.md) | 198 | A1/A2/A3, modlar, veri akışı, exec gate | `APP_ISOLATION`, `ADR-*` | Paylaşılan port `47011` (`ARCH-001`), Global `dpissoffd.service` (`REL-001`) |
| [docs/REQUIREMENTS.md](file:///home/tuncay/Projects/DPIssOff/docs/REQUIREMENTS.md) | 142 | `REQ-F*`, `REQ-S*`, `REQ-P*`, `REQ-U*`, `REQ-I*` | `TEST_STRATEGY`, `ADR-*` | `REQ-S05` `sock_diag`'ı Beta'ya bırakmış (`SEC-001`); `REQ-F06` `mss` MUST (`PROTO-001`) |
| [docs/APP_ISOLATION.md](file:///home/tuncay/Projects/DPIssOff/docs/APP_ISOLATION.md) | 162 | Scope/cgroup, exec gate, PID reuse, `nft` şablonu | `SECURITY`, `TEST_STRATEGY` | `flags owner` (`COMPAT-001`), `--slice=app.slice` eksik (`ISO-01`), `:47011` (`ARCH-001`) |
| [docs/MVP_SPECIFICATION.md](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md) | 172 | `v0.1` A1 kapsamı, CLI, TOML şeması, DoD | `REQUIREMENTS`, `TEST_STRATEGY` | `47010` tek port (`ARCH-001`), `NO AUTH` (`SEC-001`), VM testleri MVP kapısında (`TEST-001`) |
| [docs/SECURITY.md](file:///home/tuncay/Projects/DPIssOff/docs/SECURITY.md) | 120 | Yetki modeli, helper sandbox, sınırlar | `THREAT_MODEL`, `ADR-0003` | `PrivateTmp=yes` user unit'te hatalı (`SEC-003`), `LimitNOFILE=8192` / `128M` (`PERF-001`) |
| [docs/THREAT_MODEL.md](file:///home/tuncay/Projects/DPIssOff/docs/THREAT_MODEL.md) | 114 | STRIDE, 14 güvenlik problemi, güven sınırları | `SECURITY`, `ROADMAP` | `TB2` saldırganı A1'de loopback'e erişebilir (`SEC-001`); helper `CAP_NET_ADMIN` etki alanı dar yorumlanmış |
| [docs/TECHNICAL_RESEARCH.md](file:///home/tuncay/Projects/DPIssOff/docs/TECHNICAL_RESEARCH.md) | 157 | 15 teknoloji kıyası, eBPF analizi, referans projeler | `LICENSE_ANALYSIS` | Genel olarak yüksek kalite; `pasta` ve `attach` analizleri isabetli |
| [docs/PROTOCOL_ANALYSIS.md](file:///home/tuncay/Projects/DPIssOff/docs/PROTOCOL_ANALYSIS.md) | 100 | DPI türleri, TCP segment, TLS/SNI/ECH, QUIC | `ADR-0005` | `TCP_MAXSEG` dezavantajını bilmesine rağmen MVP MUST'ta; server-first eksik (`PROTO-001`) |
| [docs/DISCORD_COMPATIBILITY.md](file:///home/tuncay/Projects/DPIssOff/docs/DISCORD_COMPATIBILITY.md) | 86 | Discord özellikleri, Electron/Node/UDP/DNS | `PROTOCOL_ANALYSIS`, `OQ-*` | Kısıtlar dürüst ama `T0.1` UDP sonucuna göre ürün viability kapısı eksik (`COMPAT-002`) |
| [docs/LIFECYCLE.md](file:///home/tuncay/Projects/DPIssOff/docs/LIFECYCLE.md) | 98 | 17 yaşam döngüsü/kurtarma senaryosu, `sessions.json` | `ADR-0007` | A1 ephemeral restart & conntrack akış kesintisi eksik (`REL-001`) |
| [docs/COMPATIBILITY.md](file:///home/tuncay/Projects/DPIssOff/docs/COMPATIBILITY.md) | 57 | 21 Linux bileşeni, `flush ruleset` analizi | `TEST_STRATEGY` | `flush ruleset` `flags owner`'ı siler iddiası **yanlış** (`COMPAT-001`) |
| [docs/DEVELOPMENT_ROADMAP.md](file:///home/tuncay/Projects/DPIssOff/docs/DEVELOPMENT_ROADMAP.md) | 173 | `P0`–`P6`, izlenebilirlik, `R-01..R-20` | Tüm `docs/*` | P1–P3 MVP kapsamı tek geliştirici için ağır (`ARCH-003`) |
| [docs/PERFORMANCE.md](file:///home/tuncay/Projects/DPIssOff/docs/PERFORMANCE.md) | 64 | `REQ-P01..05` bütçeleri, benchmark metodu | `SECURITY`, `REQUIREMENTS` | `4096` bağlantı × 2 FD > `8192` çelişkisi (`PERF-001`) |
| [docs/TEST_STRATEGY.md](file:///home/tuncay/Projects/DPIssOff/docs/TEST_STRATEGY.md) | 133 | `netns` lab, `dpi-sim`, `TEST-*` kataloğu, kapılar | `REQUIREMENTS`, `ROADMAP` | MVP kapısında VM testi var (`TEST-001`); SSRF & `EPERM` testleri yok |
| [docs/TECHNOLOGY_DECISIONS.md](file:///home/tuncay/Projects/DPIssOff/docs/TECHNOLOGY_DECISIONS.md) | 109 | Dil, Tokio vs `mio`, aday crate'ler, GUI | `ADR-0001`, `ADR-0009` | `zbus` footprint & `tokio` blocking thread sınırları eksik |
| [docs/REPOSITORY_STRUCTURE.md](file:///home/tuncay/Projects/DPIssOff/docs/REPOSITORY_STRUCTURE.md) | 184 | 5 crate'li monorepo ağacı, bağımlılık yönü | `ARCHITECTURE` | Helper↔Core ayrımı çok iyi; MVP için 5 crate erken (`ARCH-003`) |
| [docs/LOGGING.md](file:///home/tuncay/Projects/DPIssOff/docs/LOGGING.md) | 74 | Log seviyeleri, redaksiyon, `journald` | `SECURITY`, `ADR-0011` | Genel olarak sağlam ve tutarlı |
| [docs/RELEASE_PROCESS.md](file:///home/tuncay/Projects/DPIssOff/docs/RELEASE_PROCESS.md) | 93 | `PKGBUILD`, AUR, `AmbientCapabilities`, SBOM | `LICENSE_ANALYSIS` | `doctor --cleanup` tutarsızlığı (`DOC-001`) ve `sudo nft delete` `EPERM` (`COMPAT-001`) |
| [docs/LICENSE_ANALYSIS.md](file:///home/tuncay/Projects/DPIssOff/docs/LICENSE_ANALYSIS.md) | 76 | Referans lisanslar, `libnftables` uyarısı | `ADR-0010` | `libnftables` `GPL-2.0-only` kesinliği netleştirilmeli (`ARCH-002`) |
| [docs/OPEN_QUESTIONS.md](file:///home/tuncay/Projects/DPIssOff/docs/OPEN_QUESTIONS.md) | 48 | `OQ-01..OQ-15` takip tablosu | `ROADMAP`, `ADR-*` | İyi disiplin; `OQ-04` ve `OQ-08` acil kapatılmalı |
| `docs/adr/README.md` + `0001..0011` (12 dosya) | 429 | 11 ADR ve statü kuralları | İlgili dokümanlar | `ADR-0002`, `0003`, `0007`, `0010` revizyon gerektirir |

---

## 4. Ön Denetimde Şüphelenilen Bulguların (`P01`–`P07`) Doğrulaması

| Ön Madde | Karar | İlgili Bulgu(lar) | Teknik Sonuç |
| :--- | :---: | :---: | :--- |
| **`P01` — SOCKS5 NO AUTH ve localhost dinleyicisi izolasyon sağlamaz** | **DOĞRULANDI** | `SEC-001`, `ARCH-001` | `EXP-02` ile `AF_INET` üzerinde `SO_PEERCRED` çalışmadığı (`pid=0, uid=-1`) doğrulandı. Chromium SOCKS5 auth desteklemediği için çözüm `NETLINK_SOCK_DIAG` (`EXP-01` doğruladı) + ephemeral port + SSRF filtresidir. |
| **`P02` — `systemd` scope ile trafik izolasyonu karıştırılıyor** | **DOĞRULANDI** | `ISO-01` | A1'de `systemd` scope yalnızca süreç grubu yönetir; ağ yönlendirmesini yalnız `--proxy-server` yapar (Node/updater/UDP kaçar). Gerçek çekirdek izolasyonu A2'de başlar. |
| **`P03` — UDP ertelenmesi Discord ses/görüntü hedefini bozabilir** | **DOĞRULANDI (Koşullu)** | `COMPAT-002` | Dokümanlar sınırı dürüstçe yazıyor; ancak `T0.1` ISP UDP ölçümü yapılmadan A1/A2'ye başlanması ürün viability riskidir. |
| **`P04` — `CAP_NET_ADMIN` ve helper yetki sınırı problemleri** | **DOĞRULANDI** | `SEC-002`, `COMPAT-001`, `ARCH-002` | Helper `init_net` içinde tam `CAP_NET_ADMIN` taşır; C `libnftables` (`GPL-2.0-only`), port TOCTOU ve `flags owner` `EPERM` (`flush ruleset` kırılması) kritik engellerdir. |
| **`P05` — Fail-open proxy, mevcut TCP ve conntrack açısından gerçekçi değil** | **DOĞRULANDI** | `REL-001` | A1 doğal fail-closed'dır ve ephemeral portta restart kurtarması çalışmaz; A2'de mevcut `conntrack` akışları kopar; Global Mode cgroup kontrolü eksiktir. |
| **`P06` — File descriptor limitleri eşzamanlı hedeflerle uyumsuz** | **DOĞRULANDI** | `PERF-001` | Matematiksel çelişki: `4096 × 2 + 32 = 8224 > LimitNOFILE=8192`, tepe RAM `~156–164 MiB > MemoryMax=128M`, Tokio blocking `512 > TasksMax=256`. |
| **`P07` — Doküman/bileşen kapsamı tek geliştirici için aşırı karmaşık** | **DOĞRULANDI** | `ARCH-003` | MVP (`v0.1`) için 5 crate + always-on daemon + IPC + `sessions.json` yerine 2 crate'li daemonsuz oturum modeli maliyeti yarıya indirir. |

---

## 5. Çapraz Doküman Çelişkileri Özeti

1. **Requirements ↔ Architecture:** `REQ-F20` (çoklu profil, [REQUIREMENTS.md:57](file:///home/tuncay/Projects/DPIssOff/docs/REQUIREMENTS.md#L57)) ↔ Tek port `:47010` / `:47011` ([MVP_SPECIFICATION.md:92](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L92), [APP_ISOLATION.md:97](file:///home/tuncay/Projects/DPIssOff/docs/APP_ISOLATION.md#L97)) → `ARCH-001`.
2. **Compatibility ↔ Security / App Isolation:** `systemctl reload nftables` (`flush ruleset`) `inet dpissoff`'u siler ([COMPATIBILITY.md:46-48](file:///home/tuncay/Projects/DPIssOff/docs/COMPATIBILITY.md#L46-L48)) & `sudo nft delete table` ([RELEASE_PROCESS.md:56](file:///home/tuncay/Projects/DPIssOff/docs/RELEASE_PROCESS.md#L56)) ↔ `flags owner` ([APP_ISOLATION.md:81](file:///home/tuncay/Projects/DPIssOff/docs/APP_ISOLATION.md#L81)) → `COMPAT-001`.
3. **ADR-0010 ↔ License Analysis / ADR-0003:** `GPL-3.0-or-later` `libnftables` ile uyumlu olabilir ([ADR-0010:10](file:///home/tuncay/Projects/DPIssOff/docs/adr/0010-license.md#L10)) ↔ `libnftables` `GPL-2.0-only` → `ARCH-002`.
4. **Performance ↔ Security:** `max_connections = 4096` ([PERFORMANCE.md:27](file:///home/tuncay/Projects/DPIssOff/docs/PERFORMANCE.md#L27)) ↔ `LimitNOFILE=8192`, `MemoryMax=128M`, `TasksMax=256` ([SECURITY.md:75](file:///home/tuncay/Projects/DPIssOff/docs/SECURITY.md#L75)) → `PERF-001`.
5. **MVP Spec ↔ Test Strategy ↔ Roadmap:** MVP kapısı `TEST-E-ISO-06`, `TEST-S-01`, `TEST-S-05` ([MVP_SPECIFICATION.md:157-158](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L157-L158)) ↔ Bu testler VM ister ([TEST_STRATEGY.md:107-111](file:///home/tuncay/Projects/DPIssOff/docs/TEST_STRATEGY.md#L107-L111)) ↔ VM paketi `P4`'te (`T4.8`) ([DEVELOPMENT_ROADMAP.md:104](file:///home/tuncay/Projects/DPIssOff/docs/DEVELOPMENT_ROADMAP.md#L104)) → `TEST-001`.
6. **Protocol Analysis ↔ Requirements:** `TCP_MAXSEG` bağlantı hızını bozar ([PROTOCOL_ANALYSIS.md:33](file:///home/tuncay/Projects/DPIssOff/docs/PROTOCOL_ANALYSIS.md#L33)) ↔ `mss` MVP MUST ([REQUIREMENTS.md:43](file:///home/tuncay/Projects/DPIssOff/docs/REQUIREMENTS.md#L43)) → `PROTO-001`.
7. **Release Process ↔ MVP Spec ↔ Security:** `dpissoff doctor --cleanup` ([RELEASE_PROCESS.md:46,56](file:///home/tuncay/Projects/DPIssOff/docs/RELEASE_PROCESS.md#L46)) ↔ CLI listesinde yok ([MVP_SPECIFICATION.md:64-72](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L64-L72)) ve root reddi (`REQ-S01`) → `DOC-001`.
