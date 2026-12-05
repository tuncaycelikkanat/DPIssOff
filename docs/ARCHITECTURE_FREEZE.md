# DPIssOff — Architecture Freeze Kapıları, Kararları ve Nihai Değerlendirme (`ARCHITECTURE_FREEZE`)

> [!IMPORTANT]
> **Architecture Freeze Statüsü — `CONDITIONAL GO` (Phase 2 Değerlendirmesi Tamamlandı; `OQ-08` Lisans Kararı Kesinleşti, `G6` Risk Kabulü Onayı Bekleniyor).**
>
> Gerçek Arch Linux host PoC doğrulamaları (`13 PASS`, `4 PARTIAL`, `0 FAIL`, `0 BLOCKED`, `0 NOT RUN`) tamamlanmış ([aggregated_poc_status.json](../research/results/aggregated_poc_status.json)) ve proje sahibi `OQ-08` için **`MIT OR Apache-2.0`** çift lisansını onaylamıştır ([LICENSE-MIT](../LICENSE-MIT), [LICENSE-APACHE](../LICENSE-APACHE)). Yalnızca `G6` kalan risk kabulü ve branch birleştirme onayı beklenmektedir; henüz üretim kodu yazılmamıştır.

---

## 1. Nihai PoC Kanıt Özeti ve `PARTIAL` PoC Disposition'ları

### 1.1 Dağılım Özeti (Gerçek Arch Linux Host)
- **`PASS` (13):** `POC-03`, `POC-04`, `POC-05`, `POC-06`, `POC-08`, `POC-10`, `POC-11`, `POC-12`, `POC-13`, `POC-14`, `POC-15`, `POC-16`, `POC-17`.
- **`PARTIAL` (4):** `POC-01`, `POC-02`, `POC-07`, `POC-09`.
- **`FAIL` / `BLOCKED` / `NOT RUN`:** `0` / `0` / `0` *(Runner: `Failed steps: 0`, `Blocked steps: 0`)*.
- **Kapsam Dürüstlüğü Notu:** `POC-17` kapsamında `userns+netns` (`lo`) üzerinde `4` sentetik loopback paketinin `tcpdump` ile yakalanması yalnızca izole laboratuvar içi gözlemlenebilirliği kanıtlar; gerçek fiziksel ağ davranışı, ISS altyapısı veya DPI etkinliği kanıtı değildir.

### 1.2 Kalan `PARTIAL` PoC Kararları (Disposition Tablosu)

> **Kural:** Bir deneyin ertelenmesi ilgili gereksinimin doğrulandığı anlamına gelmez; aşağıdaki 4 PoC asla `PASS` olarak etiketlenmemiştir.

| PoC ID | Disposition | Gerekçe | Risk | Etkilenen Gereksinim | Hedef Aşama | Zorunlu Kabul Kriteri | Release Blocking? |
| :--- | :---: | :--- | :--- | :--- | :---: | :--- | :---: |
| **`POC-01`** | **`DEFER TO APPLICATION INTEGRATION`** | `systemd-run --user --scope --slice=app.slice`, shell'siz `argv`, `ALL_PROXY` izolasyonu ve single-instance geçti; `/usr/bin/discord` hostta kurulu olmadığı için gerçek wrapper betiği incelenemedi. | Arch Discord wrapper betiği `--proxy-server` veya ek argümanları yutabilir / değiştirebilir. | `REQ-V2-F02`, `REQ-V2-F09` | **Milestone 7** (`T-V2-4.5` / `5.x`) | Gerçek `/usr/bin/discord` incelemesinde `--proxy-server` geçişinin ve `canonicalize`/`lockfile` tespitinin çalışması. | **Hayır** (Freeze/Core); **Evet** (Discord profili desteği ilanı için Release öncesi) |
| **`POC-02`** | **`DEFER TO APPLICATION INTEGRATION`** | Gerçek `Chromium 158` `--proxy-server=socks5://...` yerel HTTP'de geçti; kapalı kaynaklı Discord Node.js/updater ve UDP medya modülleri test edilmedi. | Discord updater veya alt süreçleri `--proxy-server`'ı yok sayıp doğrudan çıkabilir. | `REQ-V2-F02`, `REQ-V2-I01` | **Milestone 7** | İzinli canlı Discord oturumunda Chromium vs Node/UDP ağ yığınının gözlemlenip [DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md) güncellenmesi. | **Hayır** (Freeze/Core); **Evet** (v0.1 Discord belgesi doğruluğu için) |
| **`POC-07`** | **`MANDATORY SECURITY GATE BEFORE ALPHA`** | Aynı-UID süreci `/proc/net/tcp` ile portu bulup bağlanabildi (`0500`). Gerçek `UID 1001 vs UID 1000`, `/proc` fallback ve `hidepid=2` için çok kullanıcılı VM gerekir. | Farklı yerel kullanıcının fail-closed reddi veya `hidepid=2` altındaki netlink/proc davranışı gerçek VM'de kanıtlanmamıştır. | `REQ-V2-S02`, `REQ-V2-I02` | **Milestone 7 (`TEST-V2-S02-VM`)** | İzole VM'de `UID 1001` bağlantılarının %100 fail-closed düştüğünün ve `hidepid=2` davranışının kanıtlanması. | **Evet — Alpha ve Release için MUTLAK BLOKAJ** |
| **`POC-09`** | **`DEFER TO APPLICATION INTEGRATION`** | Mock DNS guardrails ve gerçek `Chromium 158` `ATYP 0x03` delegasyonu geçti; Electron/Discord istemcisinin kendi async DNS (`UDP/53`) davranışı test edilmedi. | Electron yerleşik DNS'i `UDP/53` sızdırabilir (`OQ-12`). | `REQ-V2-F08` | **Milestone 7** | Gerçek Electron/Discord testinde `tcpdump udp port 53` altında `0` yerel DNS sızıntısı (gerekirse `--host-resolver-rules` eklenir). | **Hayır** (Freeze/Core); **Evet** (`v0.1` Release öncesi) |

---

## 2. Architecture Freeze Kapıları (`G1`–`G6`)

Desteklenen kapı statüleri: `SATISFIED` · `SATISFIED WITH ACCEPTED LIMITATIONS` · `PARTIALLY SATISFIED` · `NOT SATISFIED` · `BLOCKED`.

| Kapı | Original Requirement | Existing Evidence | Missing Evidence | Accepted Limitations | Required Decisions | Current Status |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| **`G1`** | MVP kapsam belgeleri (`PROJECT_SPECIFICATION`, `MVP_SPECIFICATION`, `DEVELOPMENT_ROADMAP`, `TRACEABILITY_MATRIX`) tutarlı ve çelişkisiz olmalı. | Phase 2 çapraz tutarlılık güncellemesi; 22 `MUST` gereksiniminin tamamı görev ve testlere bağlı (`0` sahipsiz gereksinim). | Yok. | Discord/UDP ve A2 helper/daemon kapsam dışılığı açıkça belgeli. | Yok. | **`SATISFIED`** |
| **`G2`** | Güvenlik sınırları (`cross-UID vs same-UID`, SSRF, `euid=0`, no-MITM, `unsafe`) belgelenmiş ve mutabık kalınmış olmalı. | [SECURITY.md](./SECURITY.md) (10 maddelik MVP Security Contract) ve [THREAT_MODEL.md](./THREAT_MODEL.md) (5 saldırgan sınıfı matrisi). | Çok kullanıcılı VM yürütmesi (`G3` / Alpha kapısı). | Same-UID süreç izolasyonu garanti edilmez (`OUT OF SCOPE`); PoC ≠ üretim denetimi. | Yok. | **`SATISFIED`** |
| **`G3`** | `POC-01..17` çalıştırılıp doğrulanmalı (başarısız olanlarda ADR revizyonu). *(Orijinal "17/17 PASS" beklentisi 4 kısmi çevre bağımlı PoC için dürüst disposition ile kaydedildi; kriter yapay gevşetilmedi.)* | `13 PASS` (`POC-03..06`, `08`, `10..17`), `4 PARTIAL` (`POC-01`, `02`, `07`, `09`), `0 FAIL`, Tokio `1.54.1` Run 1 & Run 2 (`256/256`, `7.17–7.18 MiB`). | Multi-UID VM (`POC-07`), gerçek Discord/Electron (`POC-01`/`02`/`09`), `1024` bağlantı & `veth` `split` tam `dpissoff-cli` ölçümleri. | `POC-17` yalnızca sentetik `lo` yakalamasıdır; PoC benchmark ≠ üretim kabul eşiği. | `POC-07`'nin Alpha öncesi zorunlu kapı olarak onaylanması (ve `01`/`02`/`09` M7 ertelemesi). | **`SATISFIED WITH ACCEPTED LIMITATIONS`** |
| **`G4`** | Tüm `MUST` gereksinimleri rootless MVP test kapısına + `userns` CI runner gereksinimine bağlı olmalı; `TEST-V2-E01` fiziksel olarak tutarlı olmalı. | [TEST_STRATEGY.md](./TEST_STRATEGY.md) (`TEST-V2-E01` revize kaydı ve `TEST-V2-S02-VM` Alpha kapısı ayrımı). | Üretim test kodları (Faz 3+ kapsamı). | Kısıtlı sandbox runner'larda `netns` ayrı `unprivileged_userns_clone=1` CI runner'da koşulur. | Yok. | **`SATISFIED`** |
| **`G5`** | Tüm MVP-etkili açık sorular kapatılmalı ve `LICENSE` seçimi proje sahibi tarafından onaylanmalı. | `OQ-08` (`MIT OR Apache-2.0`), `OQ-09`, `OQ-11`, `OQ-15`, `OQ-V2-18` `RESOLVED`; `LICENSE-MIT` + `LICENSE-APACHE` eklendi; `Cargo.lock` (`tokio 1.54.1`) geçişli lisans uyumluluğu doğrulandı. | `OQ-V2-16` (Alpha öncesi zorunlu multi-UID VM blokajı); `OQ-01/02/12/13/17` (M4/M7). | `OQ-02`/`12`/`13` çekirdek implementasyonu bloklamaz. | Yok (`OQ-08` kullanıcı kararı alındı; `OQ-V2-16` M7 Alpha kapısıdır). | **`SATISFIED WITH ACCEPTED LIMITATIONS`** |
| **`G6`** | Kalan riskler (same-UID erişim, Node/updater kaçışı, UDP kapsam dışılığı, doğal fail-closed, PoC ≠ üretim) belgelenip onaylanmalı. | [SECURITY.md](./SECURITY.md) §6, [DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md), [ARCHITECTURE_FREEZE.md](./ARCHITECTURE_FREEZE.md). | Proje sahibinin Phase 2 risk kabulü (`sign-off`) ve `develop` birleştirme onayı. | Tüm bilinen MVP sınırlamaları dokümanlarda açıkça belirtilmiştir. | **Kullanıcı Kararı: Kalan MVP güvenlik/ürün risklerinin kabulü ve Milestone 1 başlangıç onayı.** | **`PARTIALLY SATISFIED`** |

---

## 3. Lisans Kararı (`OQ-08` — `RESOLVED`: `MIT OR Apache-2.0`)

- **Onaylanan Lisans Modeli:** **`MIT OR Apache-2.0`** *(kullanıcı tarafından `OQ-08` için onaylandı; çift lisanslı permissive Rust ekosistemi standardı)*.
- **Depo ve Workspace Sözleşmesi:**
  - Kök dizinde resmî, değiştirilmemiş [LICENSE-MIT](../LICENSE-MIT) (`Copyright (c) 2026 Tuncay Çelikkanat`) ve [LICENSE-APACHE](../LICENSE-APACHE) metinleri oluşturulmuştur (`ADR-V2-008` → **`ACCEPTED`**).
  - Gelecekte oluşturulacak Cargo workspace için `[workspace.package] license = "MIT OR Apache-2.0"` SPDX ifadesi tanımlanmıştır.
  - [CONTRIBUTING.md](../CONTRIBUTING.md) §4'te aksi açıkça belirtilmedikçe tüm katkıların aynı **`MIT OR Apache-2.0`** çift lisansı kapsamında sunulacağı kayıt altına alınmıştır.
- **Bağımlılık & Geçişli Lisans Analizi (`research/poc/rust_tokio_bench/Cargo.toml` & `Cargo.lock`):**
  - `tokio 1.54.1` (`MIT`), `bytes 1.12.2` (`MIT`), `libc 0.2.191`, `mio 1.2.5`, `socket2 0.6.5`, `signal-hook-registry 1.4.9`, `errno 0.3.15`, `pin-project-lite 0.2.19`, `proc-macro2 1.0.107`, `quote 1.0.47`, `syn 3.0.10` (`MIT OR Apache-2.0`), `unicode-ident 1.0.27` (`(MIT OR Apache-2.0) AND Unicode-3.0`), hedef platform dışı koşullu `wasi`/`windows-*` (`MIT`/`Apache-2.0`). Sıfır `GPL-2.0-only` veya copyleft çakışması vardır.

---

## 4. Nihai 3 Düzeyli Hazırlık Kararı

> **Kritik Ayrım:** Core Implementation için tüm teknik ön koşullar ve lisans kararı (`OQ-08`) tamamdır; Architecture Freeze son `G6` risk kabulünü beklerken Production Release ayrı güvenlik ve uygulama test kapılarına tabidir.

| Değerlendirme Düzeyi | Karar | Gerekçe ve Şart |
| :--- | :---: | :--- |
| **1. Architecture Freeze Readiness** | **`CONDITIONAL GO`** | Teknik mimari (`13 PASS`, `4 PARTIAL`, `0 FAIL`), `TEST-V2-E01` revizyonu, 10 maddelik güvenlik sözleşmesi, `ADR-V2-001..009` ve **`OQ-08` (`MIT OR Apache-2.0`)** tamamlandı. **Tek eksik: `G6` kalan risk kabulü onayı.** |
| **2. Core Implementation Readiness** | **`GO`** | `OQ-08` lisansı kesinleştiği ve `LICENSE-MIT` / `LICENSE-APACHE` hazır olduğu için kullanıcı `develop` birleştirmesini ve Faz 3 başlangıcını onayladığı anda Milestone 1 (`T-V2-3.1` — `feature/workspace-foundation`) başlatılmaya hazırdır. |
| **3. Production Release Readiness** | **`NO-GO`** | Henüz üretim kodu yoktur; Alpha/Release öncesi **zorunlu `POC-07` / `TEST-V2-S02-VM` multi-UID + `hidepid=2` güvenlik kapısı**, Milestone 1–8 testleri (`cargo fuzz`, `TEST-V2-P*`) ve Milestone 7 Discord/Electron kontrolleri tamamlanmadan yayın yapılamaz. |

### İlk İmplementasyon Aşaması (Onay Sonrası)
- **Hedef Branch:** `feature/workspace-foundation` (`develop` üzerinden)
- **İlk Görev:** `Milestone 1` (`T-V2-3.1a..d`: `Cargo.toml` `license = "MIT OR Apache-2.0"`, `crates/dpissoff-core`, `crates/dpissoff-cli`, `deny.toml`, `.github/workflows/ci.yml`) — [DEVELOPMENT_ROADMAP.md](./DEVELOPMENT_ROADMAP.md) §3.
