# DPIssOff — Nihai Denetim Puanlaması ve Go/No-Go Kararı (`FINAL_VERDICT`)

---

## 1. 100 Üzerinden Puanlama (Bölüm 24)

*Not:* Proje henüz üretim kodu içermediğinden hiçbir tasarıma çalışan ürün puanı verilmemiştir; önerilen mimarinin kendi doğrulanmamış varsayımları da puanlamaya dahil edilmiştir.

### Karşılaştırmalı Puan Tablosu

| Kategori | Maksimum | Mevcut Tasarım | Düzeltilmiş Mevcut Tasarım | Bağımsız Önerilen Tasarım |
| :--- | :---: | :---: | :---: | :---: |
| **Teknik doğruluk** | 15 | **8** | **12** | **13** |
| **Güvenlik** | 20 | **11** | **16** | **17** |
| **Uygulama izolasyonu** | 20 | **11** | **16** | **17** |
| **Protokol uyumluluğu** | 10 | **6** | **7** | **7** |
| **Reliability ve recovery** | 10 | **5** | **8** | **8** |
| **Performans tasarımı** | 5 | **2** | **4** | **4** |
| **Test edilebilirlik** | 10 | **7** | **8** | **8** |
| **Sürdürülebilirlik** | 10 | **6** | **7** | **8** |
| **TOPLAM** | **100** | **56 / 100** | **78 / 100** | **82 / 100** |

### Kategori Bazlı Gerekçeler (Mevcut Tasarım: 56 / 100)

1. **Teknik doğruluk (8/15, −7):** `ADR-0004` (`sk_cgrp_data`), `ADR-0011` ve `TPROXY`/`eBPF` kıyaslamaları doğrudur; ancak `flags owner` ↔ `flush ruleset` `EPERM` yanlışı (`COMPAT-001`), `libnftables` `GPL-2.0-only` hatası (`ARCH-002`), paylaşılan port (`ARCH-001`) ve `PrivateTmp=yes` (`SEC-003`) puanı düşürür. *Yükseltmek için:* `REM-002`, `REM-004`, `REM-005`, `REM-010`.
2. **Güvenlik (11/20, −9):** `euid == 0` reddi, `no-MITM`, `cargo-deny` ve `dpissoff-core` `#![forbid(unsafe_code)]` güçlüdür; ancak MVP loopback SOCKS5 `NO AUTH` + SSRF eksikliği (`SEC-001`) ve helper port TOCTOU / C FFI yüzeyi (`SEC-002`) ciddi açık bırakır. *Yükseltmek için:* `REM-003`, `REM-004`, `REM-011`.
3. **Uygulama izolasyonu (11/20, −9):** A2 `socket cgroupv2` + exec gate modeli sağlamdır; ancak A1'de `47010` çoklu profil politikasını bozar (`ARCH-001`), `systemd` scope ağ izolasyonu gibi sunulmuştur, `--slice=app.slice` eksiktir (`ISO-01`). *Yükseltmek için:* `REM-002`, `REM-006`.
4. **Protokol uyumluluğu (6/10, −4):** `RFC 8446` `tlsrec` ve TCP segment analizi iyidir; ancak UDP/voice eksikliği (`COMPAT-002`), `TCP_MAXSEG` yan etkisi ve server-speaks-first / half-close eksikliği (`PROTO-001`) ile `T0.1` ölçüm yokluğu puan kaybettirir. *(Önerilen tasarımda da `T0.1` henüz yapılmadığı ve UDP A1/A2 dışı olduğu için en fazla 7/10 verilir.)* *Yükseltmek için:* `REM-001`, `REM-008`.
5. **Reliability ve recovery (5/10, −5):** `flags owner` iyi niyetli ama `flush ruleset`'i bozar (`COMPAT-001`); A1'de fail-open yoktur, A2 mevcut TCP akışlarını koparır, Global Mode cgroup kontrolü kırılgandır (`REL-001`). *Yükseltmek için:* `REM-005`, `REM-012`.
6. **Performans tasarımı (2/5, −3):** Metodoloji iyi, ancak `4096` bağlantı × 2 FD > `8192`, `156+ MiB > 128M`, Tokio `512 > TasksMax=256` matematiksel olarak uyumsuzdur (`PERF-001`). *Yükseltmek için:* `REM-009`.
7. **Test edilebilirlik (7/10, −3):** `TEST-E-ISO-01..06` ve `dpi-sim` tasarımı güçlüdür; ancak MVP kapısında VM testi olması (`TEST-001`) ve SSRF/`EPERM` test eksikliği puan düşürür. *Yükseltmek için:* `REM-007`, `REM-013`.
8. **Sürdürülebilirlik (6/10, −4):** Tek geliştirici için 5 crate + always-on daemon + IPC + state reconciliation erken yük getirir (`ARCH-003`) ve `T0.1`/`T0.2` öncesi risklidir. *Yükseltmek için:* `REM-014` (veya `REM-001` sonrası dar MVP).

---

## 2. MVP ve Production Readiness Değerlendirmesi

- **MVP (`v0.1`) Hazırlık Durumu:** **HAZIR DEĞİL.** Kodlamaya başlanmadan önce `ARCH-001` (ephemeral port), `SEC-001` (MVP `sock_diag` + SSRF), `ISO-01` (`--slice=app.slice` + wrapper single-instance), `TEST-001` (MVP test kapısı düzeltmesi) ve `REM-001` (`T0.1`/`T0.2` doğrulaması) çözülmelidir.
- **Beta / Production (`v0.2` / `v1.0`) Hazırlık Durumu:** **HAZIR DEĞİL.** `COMPAT-001` (`flags owner` ↔ `flush ruleset` `EPERM`), `ARCH-002` (`libnftables` `GPL-2.0-only` yerine saf Rust netlink), `SEC-002` (`O_NOFOLLOW`, port `inode`), `REL-001` ve `PERF-001` çözülmeden ve Arch VM testleri (`TEST-C-02b`, `TEST-S-02/09`) geçilmeden üretime uygun değildir.

---

## 3. Nihai Karar: **`CONDITIONAL GO`**

Mevcut mimarinin çekirdek fikri (`Application-first` + `launcher-first` + `cgroup v2` / `nftables socket cgroupv2` + `no-MITM` + saf `dpissoff-core`) teknik olarak kurtarılabilir ve uygulanabilirdir; ancak **mevcut dokümanlardaki spesifik hatalarla kodlamaya başlanırsa CRITICAL ve HIGH hatalar üretilecektir**. Bu nedenle karar:

> **`CONDITIONAL GO` — Yalnızca aşağıdaki `P0` ön koşulları sağlandıktan sonra `P1` implementasyonuna başlanabilir; aksi durumda `NO-GO`.**

Zorunlu Ön Koşullar (`P0`):
1. `T0.1` (ISP DNS/SNI/UDP ses ölçümü) ve `T0.2` (Discord `--proxy-server` + wrapper + UDP analizi) tamamlanarak stream desync & UDP kapsamı netleştirilmelidir (`REM-001`).
2. Paylaşılan dinleyici portları (`47010` / `47011`) yerine **oturum başına ephemeral loopback portlar (`127.0.0.1:0` / `[::1]:0`)** benimsenmelidir (`REM-002`).
3. MVP (`v0.1`) SOCKS5 dinleyicisine **`NETLINK_SOCK_DIAG` peer UID doğrulaması (`EXP-01`) ve SSRF özel-IP/port filtresi** zorunlu eklenmelidir (`REM-003`).
4. `libnftables` (`GPL-2.0-only`) çıkarılıp **saf Rust `NETLINK_NETFILTER`** seçilmeli ve `ADR-0010` lisansı kapatılmalıdır (`REM-004`).
5. `nftables` `flags owner` ↔ `flush ruleset` (`EPERM`) çelişkisi `REM-005` ile çözülmelidir.
6. `--slice=app.slice`, wrapper/symlink single-instance (`REM-006`) ve rootless MVP test kapısı (`REM-007`) güncellenmelidir.

---

## 4. 15 Kritik Sorunun Kesin ve Gerekçeli Yanıtları (Bölüm 27)

1. **Mevcut mimari teknik olarak uygulanabilir mi?**
   **Mevcut hâliyle kısmen — kritik revizyon sonrası evet.** A1 tek portla çoklu profili (`ARCH-001`), A2 ise `flags owner` ile `systemctl reload nftables`'ı (`COMPAT-001`) kırar. Bu 5 `P0` teknik hata düzeltildiğinde TCP/TLS kapsamında tamamen uygulanabilir.
2. **Proje gerçekten uygulama bazlı çalışabilir mi?**
   **A2'de TCP 80/443 için evet; A1'de yalnız kısmen.** A2 `socket cgroupv2` + exec gate ile uygulamanın kendi TCP süreç ağacını seçebilir; ancak A1 yalnızca `--proxy-server` flag'ini dinleyen Chromium/Electron stack'ini yakalar (`ISO-01`).
3. **Seçilmeyen uygulamaların etkilenmemesi garanti edilebilir mi?**
   **A2'de ve düzeltilmiş A1'de (ephemeral port + `sock_diag` + SSRF filtresi ile) büyük ölçüde evet.** Mevcut A1 tasarımında ise `47010 NO AUTH` başka süreçlerin/kullanıcıların bağlanmasına izin verdiği için garanti edilemez (`SEC-001`). Ayrıca `xdg-open` ile aynı scope'ta sıfırdan tarayıcı doğması (`R-06`) bilinen bir kenar durumdur.
4. **Seçilen uygulamanın bütün ilgili trafiği kapsanabilir mi?**
   **Hayır — iki önemli istisna vardır:** (a) A1'de Node.js/updater kaçabilir; (b) hem A1 hem A2'de **UDP medya (Discord ses/görüntü) ve `systemd-resolved` (`nss-resolve`) DNS sorguları** cgroup/proxy kapsamı dışındadır.
5. **Root gerektirmeyen MVP gerçek kullanım için yeterli mi?**
   **Kanıtlanmamıştır (`[UNKNOWN]`) ve kısıtlıdır.** Yalnızca Discord'un tüm kritik TCP trafiği `--proxy-server`'a giriyorsa (`T0.2`), ISP stream desync ile aşılabiliyorsa (`T0.1`) ve ISP UDP sesi/DNS'i engellemiyorsa yeterlidir. Bu üçünden biri bile başarısız olursa root gerektirmeyen MVP tek başına yeterli değildir.
6. **Daemon (`dpissoffd`) gerçekten gerekli mi?**
   **MVP (`v0.1`) için hayır (`ARCH-003`).** Tek `dpissoff` ikilisi oturum başına ephemeral SOCKS5 açarak daemonsuz/IPC'siz çalışabilir. Daemon yalnız çoklu oturumu tek çatıdan yönetmek, kalıcı `helper.sock` oturumu tutmak veya ileride GUI/tray bağlamak için (`v0.2`+/GUI) anlamlı hâle gelir.
7. **Privileged helper tasarımı güvenli mi?**
   **Mevcut tasarımda hayır (`SEC-002`, `COMPAT-001`, `ARCH-002`).** C `libnftables` saldırı yüzeyi, `flags owner` `EPERM` DoS'u, port TOCTOU ve symlink kontrollerinin eksikliği giderilmelidir. Saf Rust netlink + `O_NOFOLLOW`/`fstat` + port `inode` takibi + `<1024` port reddi eklendiğinde dar ve kabul edilebilir bir yetki sınırına ulaşır.
8. **Discord uyumluluğu hedefleri gerçekçi mi?**
   **TCP (login, mesajlaşma, REST, Gateway WS, CDN) için gerçekçi; ses/görüntü/ekran paylaşımı için koşulludur (`COMPAT-002`).** Kapalı kaynaklı istemcinin updater ve async DNS davranışı `T0.2` ile ölçülmelidir.
9. **UDP desteğinin ertelenmesi doğru mu?**
   **Teknik karmaşıklık açısından evet, ancak ürün beklentisi açısından `T0.1`'e bağlıdır.** Eğer hedef ISP'ler Discord UDP sesini engelliyorsa UDP'yi `v1.0` sonrasına atmak kullanıcının sesli görüşme ihtiyacını çözümsüz bırakır. Önce `T0.1` ölçülmeli, sonra kesin karar verilmelidir.
10. **Rust ve önerilen teknoloji yığını uygun mu?**
    **Evet — sıkı sınırlarla.** `dpissoff-core`'da `#![forbid(unsafe_code)]`, `cargo-deny` ve `cargo-fuzz` uygundur. Ancak `libnftables` ve `zbus` yerine saf Rust netlink ve hafif `systemd-run` / `eventfd` tercih edilmeli, `tokio` `max_blocking_threads` kısıtlanmalıdır.
11. **Mevcut tasarım tek geliştirici tarafından sürdürülebilir mi?**
    **Mevcut 5-crate MVP planıyla yorucu (`ARCH-003`), daemonsuz 2-crate MVP + `T0.1` kapılı A2 ile evet.** A3 (`NFQUEUE` + UDP desync) ve GUI'nin ertelenmesi tek geliştirici sürdürülebilirliği için doğru bir karardır.
12. **Hangi ADR'ler değiştirilmelidir?**
    **`REVISE`:** `ADR-0002`, `ADR-0003`, `ADR-0007`, `ADR-0010`.  
    **`KEEP WITH CONDITIONS`:** `ADR-0001`, `ADR-0004`, `ADR-0005`.  
    **`DEFER` (daemonsuz MVP seçilirse):** `ADR-0006`.  
    **`KEEP`:** `ADR-0008`, `ADR-0009`, `ADR-0011`.
13. **Hangi varsayımlar PoC ile doğrulanmalıdır?**
    (1) `T0.1` ISP DNS/SNI/UDP ses ölçümü; (2) `T0.2` Discord `--proxy-server` + Node updater + async DNS + `/usr/bin/discord` wrapper analizi; (3) `T0.3`/`T0.4` Arch VM'de saf Rust `NETLINK_NETFILTER` + `socket cgroupv2` + `SO_ORIGINAL_DST`/`IP6T_SO_ORIGINAL_DST` + `ExecStopPost` + `systemctl reload nftables` testi; (4) `T0.5` `xdg-open`/Flatpak scope kalıtımı.
14. **Hangi problemler implementasyonu engellemektedir?**
    `ARCH-001` (paylaşılan port), `SEC-001` (MVP `sock_diag` + SSRF eksikliği), `ISO-01` (`--slice=app.slice` + wrapper single-instance), `TEST-001` (MVP test kapısındaki VM testleri) ve `REM-001` (`T0.1`/`T0.2` kapısı); ayrıca P1 lisans dosyası öncesi `ARCH-002` (`ADR-0010`).
15. **Mevcut tasarım üzerinden devam etmeli miyiz, revize mi etmeliyiz, yoksa alternatif mimari mi seçmeliyiz?**
    **Revize edilmiş + sadeleştirilmiş hibrit yolu seçmeliyiz:** `v0.1` MVP için **Bağımsız Önerilen Daemonsuz 2-Crate Mimari** (`dpissoff-core` + `dpissoff`, oturum başı ephemeral SOCKS5 + `sock_diag` + SSRF + `systemd-run --slice=app.slice`) ile hızlıca `T0.1`/`T0.2` sonrası hipotezi kanıtlayıp, Beta (`v0.2`)'da `COMPAT-001` ve `ARCH-002`'si düzeltilmiş **saf Rust netlink `dpissoff-helper` (A2)** katmanına geçmek en güvenli, en hızlı ve tek geliştirici için en sürdürülebilir yoldur.
