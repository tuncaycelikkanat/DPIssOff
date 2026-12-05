# DPIssOff — Architecture Freeze Kapıları ve Nihai Karar (`ARCHITECTURE_FREEZE`)

> [!CAUTION]
> **Architecture Freeze Henüz TAMAMLANMAMIŞTIR.**  
> Faz 1 PoC deneyleri (`POC-01`..`POC-17`) henüz çalıştırılmadığı ve `OQ-08` ürün lisansı seçilmediği için bu doküman yalnızca **Faz 2 Freeze Kapılarını (`G1`–`G6`)** tanımlar; hiçbir mimari karar dondurulmuş gibi sunulmaz.

---

## 1. Architecture Freeze Karar Kapıları (`G1`–`G6`)

| Kapı | Kriter | Geçiş Kanıtı (Pass Evidence) | Mevcut Durum | Mevcut Blokajlar |
| :---: | :--- | :--- | :---: | :--- |
| **`G1`** | **MVP kapsamı tutarlı** | `PROJECT_SPECIFICATION.md` ↔ `MVP_SPECIFICATION.md` ↔ `DEVELOPMENT_ROADMAP.md` ↔ `TRACEABILITY_MATRIX.md` arasında sahipsiz/çelişkili `MUST` veya `TEST-001` hatası olmaması. | **`PASS`** | Yok (Faz 0'da sağlandı). |
| **`G2`** | **Güvenlik sınırları açık** | Cross-UID vs same-UID sınırı, SSRF/rebinding, `euid==0`, no-MITM ve `unsafe` kapsamının belgelenmesi ve mutabık kalınması. | **`PASS`** | Yok (Faz 0'da sağlandı; deney kanıtı `G3`'tedir). |
| **`G3`** | **Kritik mimari varsayımlar doğrulanmış** | `POC-01`..`POC-17` deneylerinin tamamının izole laboratuvarda çalıştırılıp `PASS` kriterlerini geçmesi (veya başarısız olanlar için `ADR-V2-*` revizyonunun yapılması). | **`PENDING POC`** | Tüm `POC-01`..`POC-17` henüz koşulmadı. |
| **`G4`** | **Kabul kriterleri test edilebilir** | Tüm `MUST` gereksinimlerinin rootless/VM'siz MVP test kapısına bağlı olması (`TEST-V2-*`) ve `userns` CI runner gereksiniminin tanımlanması. | **`PASS`** | Yok (Faz 0'da sağlandı). |
| **`G5`** | **MVP blokajları çözülmüş** | Tüm MVP-etkili açık soruların (`OQ-02`, `OQ-08`, `OQ-11`, `OQ-12`, `OQ-13`, `OQ-V2-16..18`) kapatılması ve `LICENSE` seçiminin onaylanması. | **`PENDING DECISION / POC`** | `OQ-08` (ürün lisansı kararı) + `POC` bağımlı sorular. |
| **`G6`** | **Kalan riskler belgelenmiş ve kabul edilmiş** | Aynı-UID loopback sınırı, Node/updater kaçışı, UDP ses/video kapsam dışılığı ve doğal proxy fail-closed davranışının belgelenip kullanıcıya dürüstçe duyurulmasının onaylanması. | **`PASS (Taslak)`** / **`PENDING FREEZE SIGN-OFF`** | Faz 2 sonunda proje sahibinin son onayı (`POC-02` sonrası). |

---

## 2. Nihai 15 Sorunun Kesin Cevapları (Bölüm 22)

1. **V2 hangi mimariyi kullanıyor?**
   Rootless, daemonsuz, oturum tabanlı, CLI-first & launcher-first mimari: 2 crate (`dpissoff-core` + `dpissoff-cli`), oturum başına ephemeral `:0` loopback SOCKS5 dinleyicisi, `NETLINK_SOCK_DIAG` UID kontrolü + SSRF filtresi ve `systemd-run --user --scope --slice=app.slice`.
2. **İlk tasarımdan hangi bileşenler çıkarıldı?**
   Always-on `dpissoffd` daemon'u, `dpissoff-ipc` (`control.sock`), `dpissoff-helper` (`CAP_NET_ADMIN`), `nftables` (`flags owner`), `sessions.json` crash reconciliation, sabit `47010/47011/47012` portları, `dpissoffd.service` user unit'i (`PrivateTmp`), `zbus` ve early `5`-crate bölünmesi.
3. **Hangi kararlar korundu?**
   Rust dili (`ADR-V2-001`), `dpissoff-core` içinde `#![forbid(unsafe_code)]` ve I/O yokluğu, launcher-first (`sk_cgrp_data` gerekçesi), `systemd` user scope süreç gruplandırması, stream-level desync önceliği (`tlsrec`/`split`), No-MITM / Zero-Telemetry (`ADR-V2-009`), GUI'nin ertelenmesi ve `cargo-deny` disiplini.
4. **Hangi denetim bulguları kabul edildi?**
   Doğrudan kabul (`ACCEPT`): `ARCH-001`, `PERF-001`, `ISO-001`, `REL-001`, `SEC-003`, `ARCH-003`, `PROTO-001`, `TEST-001`, `DOC-001`. Kısmi kabul (`PARTIALLY ACCEPT`): `COMPAT-001`, `SEC-001`, `SEC-002`, `ARCH-002`, `COMPAT-002`.
5. **Hangi denetim önerileri yetersiz bulundu?**
   (a) `NETLINK_SOCK_DIAG`'ın uygulama kimliği sanılması veya `EXP-01`'den cross-user/app garantisi çıkarılması; (b) `EXP-03` loopback `recv()` sonucunun wire TCP segment kanıtı gibi ele alınması; (c) `P0`'da saf Rust netlink dayatması (`ARCH-002`/`SEC-002`); (d) MVP'siz `T0.1` UDP engeli varsa erken `NFQUEUE` önerilmesi (`COMPAT-002`); (e) SSRF'te `::ffff:0:0/96` IPv4-mapped IPv6 unwrap ve tek-çözümleme DNS rebinding kuralının eksik kalması.
6. **MVP hangi özellikleri gerçekten hedefliyor?**
   Uygulama seçimi ve profil yönetimi, rootless launcher + `--proxy-server` enjeksiyonu, çoklu bağımsız oturum, ephemeral loopback IPv4/IPv6 SOCKS5 `CONNECT`, sistem remote DNS, TLS/HTTP parser, `tlsrec`/`split` desync + server-first `select!` + fail-open, half-close/idle timeout, single-instance tespiti, runtime meta veri temizliği ve rootless `netns` doğrulaması.
7. **MVP hangi güvenlik garantilerini sağlayabilir?**
   `euid == 0` reddi; sıfır capability/firewall/DNS müdahalesi; seçilmeyen uygulamaların ağ ayarlarının değiştirilmemesi; cross-user proxy reddi (`NETLINK_SOCK_DIAG` fail-closed + `0700`/`0600`, VM ile doğrulanacak); SSRF/DNS rebinding/port allowlist engellemesi; shell/argüman enjeksiyonu yokluğu; bellek/FD/timeout kotaları; sıfır MITM/telemetri ve gizli veri loglanmaması.
8. **Hangi garantileri sağlayamaz?**
   Aynı Linux UID altındaki diğer süreçlerin loopback proxy'ye erişimini engelleme; `--proxy-server`'ı yok sayan alt süreçleri (Node.js core modülleri, harici updater, native UDP) veya `systemd-resolved` DNS'ini yakalama; UDP ses/video/QUIC atlatma; canlı çalışan uygulamaya sonradan `attach`; proxy çökmesinde kesintisiz oturum devamlılığı.
9. **Hangi açık sorular PoC gerektiriyor?**
   `POC-01..17` kapsamındaki sorular: `OQ-01` (saha ISP/wire), `OQ-02` (Discord stack), `OQ-11` (`tokio` vs `mio` RSS), `OQ-12` (Electron async DNS), `OQ-13` (Arch `/usr/bin/discord` wrapper), `OQ-V2-16` (multi-UID/`hidepid` `sock_diag`), `OQ-V2-17` (`veth`+`tcpdump` `split` wire segmentleri), `OQ-V2-18` (`cgroup.events` `populated=0`).
10. **Daemon gerekli mi?**
    MVP (`v0.1`) için **hayır**. Yalnız ileride GUI/tray veya birden fazla uygulamayı tek kalıcı `helper.sock` oturumu altında toplama ihtiyacı doğarsa (`Faz 7`) anlamlı olur.
11. **Privileged helper gerekli mi?**
    MVP (`v0.1`) için **hayır**. Yalnız `POC-02` veya kullanıcı talebi proxy-flag'siz uygulamaların (Firefox, Node updater) transparent yakalanmasını gerektirirse **Faz 7 (`A2`)** kapsamında gerekir.
12. **UDP desteği hangi sürümde yeniden değerlendirilmeli?**
    **Faz 7 (`A3` / Future Architecture)** kapsamında — yalnızca `POC-02`/`POC-17` sonrasında stream/TCP-only kapsamının ötesine geçmek için yeterli saha kanıtı ve tek geliştirici kapasitesi varsa.
13. **Tek geliştirici için mimari sürdürülebilir mi?**
    **Evet.** Daemon, IPC, privileged helper, `nftables`, GUI ve `NFQUEUE` çıkarıldığı için V2 MVP 2-crate yapısıyla tek geliştirici için net, test edilebilir ve sürdürülebilir ölçektedir.
14. **Üretim kodundan önce tam olarak ne yapılmalı?**
    (1) Proje sahibi `OQ-08` lisans kararını (`MIT OR Apache-2.0` veya `GPL-3.0-or-later`) vermeli (`T-V2-0.3`); (2) Faz 1 `POC-01`..`POC-17` izole laboratuvarda çalıştırılıp raporlanmalı (`T-V2-1.1`..`1.4`); (3) Faz 2 Freeze Kapıları (`G1`–`G6`) kapatılmalı (`T-V2-2.2`).
15. **İlk implementasyon görevi ne olmalı?**
    Phase 2 Freeze geçildikten hemen sonra **`T-V2-3.1`**: 2-crate Cargo workspace (`dpissoff-core`, `dpissoff-cli`), `rust-toolchain.toml`, `deny.toml`, `LICENSE` ve CI (`fmt`, `clippy`, `cargo deny check`) iskeleti; ardından hemen `T-V2-3.2` (`dpissoff-core` TLS/HTTP parser'ları).

---

## 3. Hazırlık Kararları (4 Ayrı Hüküm)

| Değerlendirme Alanı | Karar | Gerekçe |
| :--- | :---: | :--- |
| **Architecture V2 Readiness** | **`GO`** | Tüm 14 denetim bulgusu ve denetim eleştirisi ele alınmış; gereksinimler, güvenlik sınırları, kaynak bütçesi ve sadeleştirilmiş 2-crate mimari tutarlı hale getirilmiştir. |
| **PoC Readiness** | **`GO`** | 17 bağımsız, güvenli ve ölçülebilir PoC (`POC-01`..`POC-17`) her kriteriyle tanımlanmıştır; Faz 1'e hemen başlanabilir. |
| **MVP Implementation Readiness** | **`CONDITIONAL GO`** | Faz 3 üretim kodlamasına ancak **Faz 1 PoC'ları (`POC-01`..`17`), `OQ-08` lisans seçimi ve Faz 2 Freeze (`G1`–`G6`)** tamamlandığında geçilebilir. |
| **Production Readiness** | **`NO-GO`** | Üretim kodu, PoC verisi, `cargo fuzz`/güvenlik testleri, performans ölçümleri ve çok kullanıcılı VM doğrulaması henüz mevcut değildir. |
