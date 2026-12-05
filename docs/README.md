# DPIssOff — Architecture V2 Dokümantasyonu

> **Mind your own packets.**  
> *Application-Selective DPI Circumvention for Linux.*

> [!IMPORTANT]
> **Aktif Mimari Tasarım — Phase 2 (`CONDITIONAL GO`):** Bu dizin (`docs/`), DPIssOff projesinin **tek aktif ve kanonik Architecture V2** dokümantasyonunu içerir. Eski Architecture V1 dokümanları aktif repository'den kaldırılıp arşivlenmiştir; [audit/](../audit/AUDIT_REPORT.md) ise tarihsel denetim referansı olarak salt-okunur korunmaktadır. Phase 1B PoC doğrulaması (`13 PASS`, `4 PARTIAL`, `0 FAIL`) ve `OQ-08` (`MIT OR Apache-2.0`) lisans seçimi tamamlanmıştır; Architecture Freeze son `G6` risk kabulünü beklemektedir ve henüz üretim kodu yazılmamıştır.

---

## 1. Architecture V2 Özeti

DPIssOff Architecture V2, V1 mimarisindeki karmaşıklığı ve bağımsız teknik denetimde (`audit/FINDINGS.md`) tespit edilen kritik çelişkileri gidermek üzere **rootless, daemonsuz, oturum tabanlı (session-based), CLI-first ve launcher-first** bir yaklaşımla yeniden tasarlanmıştır:

- **MVP (`v0.1`) Yapısı:** 2 crate (`dpissoff-core` + `dpissoff-cli`), tek `dpissoff` ikilisi; always-on daemon (`dpissoffd`), IPC crate (`dpissoff-ipc`), `dpissoff-helper`, `nftables` ve kalıcı sistem servisi **yoktur**.
- **Oturum Başına İzole Proxy:** Her `dpissoff run <application>` çağrısı kendi sürecinde ephemeral loopback SOCKS5 dinleyicisi (`127.0.0.1:0` / `[::1]:0`) açar, `systemd-run --user --scope --slice=app.slice` ile uygulamayı başlatır ve `NETLINK_SOCK_DIAG` peer-UID kontrolü + SSRF filtresi uygular.
- **Sert Doğrulama Sırası:** Faz 0 (Architecture V2) → Faz 1/1B (`13 PASS`, `4 PARTIAL`, `0 FAIL`, [POC_PLAN.md](./POC_PLAN.md)) → Faz 2 (`OQ-08` onaylandı; `G6` risk onayı bekler, [ARCHITECTURE_FREEZE.md](./ARCHITECTURE_FREEZE.md)) → Faz 3+ (`Milestone 1–8`, [DEVELOPMENT_ROADMAP.md](./DEVELOPMENT_ROADMAP.md)).

---

## 2. Kanıt Standardı (Zorunlu Etiket Sözlüğü)

`docs/` altındaki tüm teknik iddialar yalnızca aşağıdaki **7 standart statüden** birini taşır:

| Etiket | Tanım |
| :--- | :--- |
| **`VERIFIED BY SOURCE`** | Linux kernel kaynakları/dokümantasyonu, RFC, systemd man sayfaları, Chromium/Electron resmi belgeleri veya Netfilter `COPYING` gibi birincil kaynaklarla doğrulandı. |
| **`VERIFIED BY EXPERIMENT`** | İzinli/kontrollü yerel deneylerle (`EXP-01`..`EXP-04` veya ilerideki `POC-*`) gözlemlendi; kapsamı deney ortamıyla sınırlıdır. |
| **`PARTIALLY VERIFIED`** | Birincil kaynak veya deneyle kısmen doğrulandı; kritik bir alt koşul (örn. çoklu kullanıcı VM, gerçek ağ `tcpdump`) hâlâ eksiktir. |
| **`THEORETICAL`** | Bilinen protokol/kernel mekaniklerinden türetilen mühendislik beklentisi; henüz deneysel olarak ölçülmemiştir. |
| **`ASSUMPTION`** | Kapalı kaynak davranış, saha ISP koşulu veya ilk kaynak bütçesi gibi doğrulanmamış varsayım. |
| **`CONTRADICTED`** | Birincil kaynak veya deney tarafından çürütülen eski tasarım iddiası. |
| **`UNKNOWN`** | Mevcut bilgi ve kanıtlarla bilinmeyen durum (ör. canlı ISP DPI / UDP engeli, Arch Discord wrapper iç davranışı). |

---

## 3. Doküman Haritası ve Tekil Kaynak (Canonical Ownership) Kuralı

Tekrarı önlemek için her gereksinim, bulgu, risk ve karar **yalnızca tek bir kanonik belgede** tanımlanır; diğer belgeler yalnızca ID üzerinden atıf yapar.

| Doküman | Kanonik Sahiplik / Amaç | Bağlantı |
| :--- | :--- | :--- |
| **Giriş ve Kanıt Standardı** | V2 özet, okuma sırası, 7 kanıt etiketi | Bu dosya (`README.md`) |
| **Proje ve Gereksinim Spesifikasyonu** | Proje kimliği, MVP Kapsam Sözleşmesi (`MUST`..`OUT OF SCOPE`), kanonik `REQ-V2-*` tablosu | [PROJECT_SPECIFICATION.md](./PROJECT_SPECIFICATION.md) |
| **Denetim İyileştirme & Denetimin Denetimi** | `audit/` eleştirisi (§6.1–6.6), 14 bulgu + 14 `REM-*` kararı, 3'lü skorlama | [AUDIT_REMEDIATION.md](./AUDIT_REMEDIATION.md) |
| **Sistem Mimarisi & Performans Modeli** | Daemonsuz oturum mimarisi, TCP/TLS katman ayrımı, matematiksel FD/RAM/CPU bütçesi | [ARCHITECTURE.md](./ARCHITECTURE.md) |
| **MVP Spesifikasyonu (`v0.1`)** | CLI sözleşmesi, çıkış kodları, TOML/runtime şemaları, SOCKS5/desync kuralları, DoD | [MVP_SPECIFICATION.md](./MVP_SPECIFICATION.md) |
| **Uygulama İzolasyonu & Yaşam Döngüsü** | 5 güvenlik/izolasyon garantisi ayrımı, 15 yaşam döngüsü senaryosu, `single-instance` | [APP_ISOLATION.md](./APP_ISOLATION.md) |
| **Discord Uyumluluk Sözleşmesi** | 11 Discord özelliğinin dürüst uyumluluk statüsü (Chromium/Node/Native ayrımı) | [DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md) |
| **Repository Yapısı** | 2-crate workspace (`dpissoff-core`, `dpissoff-cli`), bağımlılık yönü, `unsafe` sınırı | [REPOSITORY_STRUCTURE.md](./REPOSITORY_STRUCTURE.md) |
| **Güvenlik Mimarisi** | Rootless güvenlik sınırları, `sock_diag`, SSRF/DNS rebinding, aynı-UID sınırı | [SECURITY.md](./SECURITY.md) |
| **Tehdit Modeli** | 9 güven sınırı, 14 tehdit vektörü (`STRIDE` + somut önlem/doğrulama) | [THREAT_MODEL.md](./THREAT_MODEL.md) |
| **Proof of Concept Planı** | Üretim kodu öncesi 17 kontrollü deney (`POC-01`..`POC-17`) | [POC_PLAN.md](./POC_PLAN.md) |
| **Test Stratejisi** | Rootless MVP kapısı vs VM kapısı, `dpi-sim`, `TEST-V2-*` kataloğu | [TEST_STRATEGY.md](./TEST_STRATEGY.md) |
| **Geliştirme Yol Haritası** | Faz 0–7 görev planı (`T-V2-*`), tek geliştirici efor ölçeği | [DEVELOPMENT_ROADMAP.md](./DEVELOPMENT_ROADMAP.md) |
| **Açık Sorular** | `OQ-01..15` + `OQ-V2-16..18` kategorizasyonu | [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md) |
| **İzlenebilirlik Matrisi** | `REQ-V2-*` ↔ Bulgu ↔ `ADR-V2-*` ↔ Görev ↔ PoC/Test tam eşlemesi | [TRACEABILITY_MATRIX.md](./TRACEABILITY_MATRIX.md) |
| **Architecture Freeze & Nihai Karar** | `G1`–`G6` kapıları, 15 nihai soru, 4 hazırlık kararı (`GO`/`CONDITIONAL GO`/`NO-GO`) | [ARCHITECTURE_FREEZE.md](./ARCHITECTURE_FREEZE.md) |
| **Mimari Karar Kayıtları (ADR)** | Eski 11 ADR kararı + `ADR-V2-001`..`ADR-V2-009` | [adr/README.md](./adr/README.md) |

---

## 4. Önerilen Okuma Sırası

1. [AUDIT_REMEDIATION.md](./AUDIT_REMEDIATION.md) — V1 denetim bulgularının ve denetim eleştirisinin nasıl ele alındığını anlamak için.
2. [PROJECT_SPECIFICATION.md](./PROJECT_SPECIFICATION.md) & [MVP_SPECIFICATION.md](./MVP_SPECIFICATION.md) — Kapsam sözleşmesi, `REQ-V2-*` ve CLI/konfigürasyon sözleşmesi için.
3. [ARCHITECTURE.md](./ARCHITECTURE.md) & [REPOSITORY_STRUCTURE.md](./REPOSITORY_STRUCTURE.md) — Daemonsuz 2-crate mimari ve matematiksel kaynak modeli için.
4. [APP_ISOLATION.md](./APP_ISOLATION.md), [DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md), [SECURITY.md](./SECURITY.md) & [THREAT_MODEL.md](./THREAT_MODEL.md) — Gerçekçi izolasyon sınırları ve güvenlik modeli için.
5. [POC_PLAN.md](./POC_PLAN.md), [TEST_STRATEGY.md](./TEST_STRATEGY.md), [DEVELOPMENT_ROADMAP.md](./DEVELOPMENT_ROADMAP.md), [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md), [TRACEABILITY_MATRIX.md](./TRACEABILITY_MATRIX.md) & [ARCHITECTURE_FREEZE.md](./ARCHITECTURE_FREEZE.md) — Doğrulama, yol haritası ve Freeze kapıları için.
6. [adr/README.md](./adr/README.md) — Mimari karar kayıtları için.
