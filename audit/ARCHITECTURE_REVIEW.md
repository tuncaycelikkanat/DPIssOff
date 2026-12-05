# DPIssOff — Mimari, İzolasyon ve Alternatif Tasarım İncelemesi (`ARCHITECTURE_REVIEW`)

---

## 1. 15 Teknolojinin Bağımsız Değerlendirmesi (Bölüm 7)

| Teknoloji | Uygulanabilirlik | Yetki | Güvenlik Sınırı | İzolasyon (Hedef Dışı / İçi) | TCP/UDP & v4/v6 | DNS & Lifecycle | Performans & Bakım | Karmaşıklık & UX |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. SOCKS5 Proxy** | Yüksek | Yok | Zayıf (`NO AUTH` ise, `SEC-001`) | Hedef dışı temiz; içi flag'e bağlı | TCP iyi; UDP pratik yok / v4+v6 | Remote DNS / daemon ömrü | Orta (+1 hop) / Düşük bakım | Düşük / Flag şart |
| **2. HTTP CONNECT** | Yüksek | Yok | Orta (HTTP auth mümkün) | Flag'e bağlı | Yalnız TCP / v4+v6 | Remote DNS | Orta / Düşük bakım | Düşük |
| **3. App Proxy Config** | Kısmi | Yok | Yüksek (env sızmazsa) | Yalnız destekleyen app | Yalnız TCP (QUIC kapanır) | App stack'e bağlı | Sıfır ek yük / Orta bakım | Düşük / Kırılgan (`R-01`) |
| **4. App Launcher** | Yüksek | Yok | Yüksek (`argv`, shell yok) | Başlatılan süreç ağacı | N/A | Ortamı korur; `attach` yok | ~ms başlangıç / Düşük bakım | Orta / Kullanıcı `run` demeli |
| **5. cgroups v2** | Yüksek | User subtree | Yüksek (kernel primitive) | Süreç ağacı tam, ama tek başına trafik yönlendirmez | `sk_cgrp_data` TCP+UDP / v4+v6 | `resolved` hariç / `populated=0` | Sıfır veri yolu maliyeti | Düşük (kernel ≥ 4.5) |
| **6. systemd scopes** | Yüksek | Yok (`--user`) | Yüksek (UID izole) | Yalnız yaşam döngüsü grubu (`ISO-001`) | Cgroup üzerinden | `resolved` hariç / D-Bus/CLI | Düşük / Düşük bakım | Düşük-Orta / `systemd` şart |
| **7. Network namespaces** | Düşük-Orta | Root (`veth`/NAT) | Çok yüksek (tam ağ yalıtımı) | Kusursuz | Tam TCP+UDP / v4+v6 | Netns içi `/etc/resolv.conf` | Ek bridge/veth / Yüksek bakım | Yüksek / X11 & LAN kırılır |
| **8. User namespaces (`pasta`)** | Düşük (`DPI` için) | Yok (`userns` açık) | Orta (`userns` yüzeyi) | Kusursuz | `pasta` TCP segmentini bozar! | Netns içi çözülür | `splice` hızlı ama DPI'ı bozar | Çok yüksek / `kernel` sysctl |
| **9. Netfilter / `nftables` (`socket cgroupv2`)** | Yüksek (Beta) | `CAP_NET_ADMIN` | Orta (`SEC-002`, `COMPAT-001`) | İki yön de yüksek (exec gate ile) | TCP `redirect`, UDP `reject` / `inet` v4+v6 | `resolved` cgroup'u kaçar | Çok düşük (yalnız SYN) / Orta bakım | Orta (kernel ≥ 5.13) |
| **10. TPROXY** | Orta-Düşük | `CAP_NET_ADMIN` | Orta | Yüksek (`fwmark`) | TCP+UDP / v4+v6 | `fwmark` gerekir | Yüksek / Yüksek bakım | Yüksek (VPN `fwmark` çakışır) |
| **11. NFQUEUE** | Orta (A3) | `CAP_NET_ADMIN`+`RAW` | Zayıf-Orta (tüm paket userspace) | `cgroup` eşleşmesiyle yüksek | Tam TCP+UDP / paket düzeyi | UDP/53 yakalanabilir | Düşük-Orta (yüksek gecikme) / Çok yüksek bakım | Çok yüksek / Arızada akış donar |
| **12. eBPF (`cgroup/sock_addr`)** | Orta-Yüksek | `CAP_BPF`+`NET_ADMIN` | Orta (verifier/JIT) | Kusursuz | TCP+UDP (`connect`/`sendmsg`) | Hook ile mümkün | En yüksek / Yüksek bakım | Çok yüksek (CO-RE/BTF) |
| **13. TUN/TAP** | Düşük | `CAP_NET_ADMIN` | Düşük-Orta | Routing/cgroup ile | Emüle TCP/IP yığını gerekir | Tüm DNS yakalanır | Düşük-Orta / Aşırı bakım | Aşırı (kendi TCP yığını!) |
| **14. Policy Routing** | Düşük | `CAP_NET_ADMIN` | Orta | `uidrange`/`fwmark` | TCP+UDP / `ip -6 rule` | Tabloya bağlı | Yüksek / Yüksek bakım | Yüksek (VPN çakışması) |

**En Basit Mimarinin Yeterliliği ve Gereksiz Soyutlama Değerlendirmesi:**
- Mevcut A1 (SOCKS5 + Launcher) tasarımı `v0.1` için gereksiz yere 5 crate'e, always-on `dpissoffd` daemon'una, `dpissoff-ipc` katmanına ve `sessions.json` mutabakatına bölünmüştür (`ARCH-003`). Tek oturumda çalışan bir `dpissoff` CLI/launcher süreci kendi içinde ephemeral `127.0.0.1:0` SOCKS5 dinleyicisi açıp `systemd-run --user --scope` ile uygulamayı başlatabilir; bu sayede `ARCH-001` (paylaşılan port) ve `REL-001` (daemon restart stale port) sorunları `v0.1`'de tamamen yok olur.
- A2 (`nftables socket cgroupv2` + helper) ise proxy flag'ini yok sayan süreçler için teknik olarak **en dar yetkili şeffaf yakalama çözümüdür**, ancak `libnftables` ve `flags owner` tercihleri düzeltilmelidir (`ARCH-002`, `COMPAT-001`).

---

## 2. Uygulama Bazlı İzolasyon — Derinlemesine Denetim (Bölüm 8)

İki gereksinim birbirinden kesinlikle ayrılmalıdır:
1. **Seçilmeyen uygulamaların trafiğinin değişmemesi (`REQ-I01`):** A1'de yüksek oranda gerçek, A2'de `socket cgroupv2` + exec gate ile güçlüdür.
2. **Seçilen uygulamanın kapsam dahilindeki trafiğinin eksiksiz işlenmesi (`REQ-I02`):** A1'de **koşullu ve eksiktir** (Node.js/updater/UDP kaçar); A2'de TCP 80/443 için yüksektir ama D-Bus/`systemd-resolved`/Flatpak/UDP istisnaları sürer.

### Kritik Soruların Kesin Cevapları

1. **`systemd` scope oluşturulması ağ izolasyonu sağlar mı?**
   **Hayır.** `systemd` scope yalnızca bir süreç/cgroup grubudur; çekirdek düzeyinde ağ yönlendirmesi veya filtrelemesi yapmaz (`ISO-001`). A1'de trafik yönlendirmesini yalnız `--proxy-server` flag'i yapar. Gerçek cgroup tabanlı ağ seçiciliği ancak A2'deki `nftables socket cgroupv2` kuralıyla başlar.
2. **Bir uygulamaya proxy ayarı verilmesi bütün bağlantılarının proxy'den geçmesini garanti eder mi?**
   **Hayır.** Chromium/Electron dokümantasyonuna göre `--proxy-server` yalnız Chromium ağ yığınını yönlendirir; Node.js çekirdek modülleri (`http`, `https`, `net`), harici native ikililer (Discord updater veya C++ UDP ses modülü) ve farklı kütüphaneler bunu yok sayar (`EVIDENCE.md` #15).
3. **Alt süreçler her zaman beklenen scope içerisinde kalır mı?**
   **Hayır.** Klasik `fork`/`clone`/`execve` alt süreçleri cgroup'u miras alır, ancak: (a) Flatpak kendi transient `app-flatpak-*` scope'unu başlatabilir; (b) `xdg-open` veya `xdg-desktop-portal` D-Bus aktivasyonuyla çağrılan harici uygulamalar `systemd --user` altında kendi ayrı birimlerinde doğar; (c) tersine D-Bus aktivasyonu yoksa `xdg-open` ile başlatılan tarayıcı Discord'un scope'unu devralarak istenmeyen trafiği DPIssOff'a sokar (`R-06`).
4. **Önceden açılmış bağlantılar daha sonra oluşturulan profile dahil edilebilir mi?**
   **Hayır.** Linux çekirdeğinde `sk_cgrp_data` `socket()` çağrısı anında atanır; `cgroup.procs` taşıması mevcut soketleri taşımaz ve `nftables nat output redirect` yalnızca `NEW` (ilk SYN) bağlantılarda tetiklenir. Bu yüzden launcher-first (`ADR-0004`) doğrudur.
5. **Seçilmeyen uygulamalar aynı yerel proxy'yi kullanabilir mi?**
   **Evet — mevcut MVP (A1) tasarımında bu mümkündür!** `MVP_SPECIFICATION.md:92,132` sabit `47010` portu ve `NO AUTH` kullanır; MVP'de `sock_diag` UID kontrolü yoktur (`SEC-001`). Seçilmeyen bir uygulama veya başka bir kullanıcı `127.0.0.1:47010`'a bağlanabilir.
6. **Aynı hedef IP'ye bağlanan iki farklı uygulama güvenilir biçimde ayırt edilebilir mi?**
   **Mevcut tasarımda hayır (`ARCH-001`)!** İki profil de aynı `47010` (A1) veya `47011` (A2) dinleyicisine düştüğü için daemon bağlantı anında profili ayırt edemez. Oturum başına ephemeral port (`127.0.0.1:0`) kullanıldığında bu sorun kesin olarak çözülür.
7. **Başka kullanıcıya ait süreçler yanlışlıkla etkilenebilir mi?**
   **Evet (MVP A1'de).** A1'de `sock_diag` doğrulaması olmadığı için `UID 1001` süreçleri `UID 1000`'in SOCKS5 portunu kullanabilir (`SEC-001`). A2'de ise `socket cgroupv2` yalnızca `UID 1000`'in scope yolunu hedefler, `helper` `SO_PEERCRED` + `stat()` ile `UID 1001`'i korur (ancak `COMPAT-001` nedeniyle `UID 1000` helper üzerinden `flags owner` kullanarak `nft flush ruleset`'i engelleyebilir).

### Garanti Durumu Özeti
- **Gerçek:** A2'de seçilmeyen süreçlerin (`firefox.desktop.scope` vb.) paket düzeyinde etkilenmemesi (exec gate + `socket cgroupv2` ile); PID reuse dayanıklılığı (`sk_cgrp_data` + `pidfd` + `cgroup.events`).
- **Koşullu:** A1'de seçili uygulamanın HTTPS/WSS trafiğinin yakalanması (`--proxy-server` onurlandırılırsa ve single-instance `/proc/*/exe` eşleşirse); A2'de `--slice=app.slice` zorunlu geçilirse `level 5` eşleşmesi.
- **Karşılanmamış:** A1'de Node/updater/UDP kapsamı; MVP'de `REQ-I03` (multi-user loopback erişim izolasyonu); çoklu profil ayrımı (`ARCH-001`); UDP voice/video (`COMPAT-002`); `systemd-resolved` per-app DNS yakalama.

---

## 3. SOCKS5, Localhost Proxy Güvenliği ve Privileged Helper (Bölüm 9 & 10)

- **"127.0.0.1 üzerinde dinlemek güvenli uygulama izolasyonu sağlar" varsayımı YANLIŞTIR:** `EXP-02` ile doğrulandığı üzere `AF_INET` üzerinde `SO_PEERCRED` çalışmaz (`pid=0, uid=-1`). Chromium SOCKS5 user/pass desteklemediğinden gerçek MVP koruması: (1) oturum başına ephemeral `127.0.0.1:0`, (2) `NETLINK_SOCK_DIAG` ile her bağlantıda `idiag_uid == geteuid()` (`EXP-01`), (3) SSRF hedef filtresi (`127.0.0.0/8`, `::1`, `169.254.0.0/16`, RFC1918/ULA reddi + profil `ports` kısıtı) ile sağlanmalıdır.
- **`dpissoff-helper` Yetki Analizi:** `CAP_NET_ADMIN` init network namespace'inde verildiğinde sadece `inet dpissoff` ile sınırlı bir yetki değildir; helper'daki herhangi bir RCE veya parser hatası tüm sistem routing/firewall/XFRM kurallarını değiştirebilir. Bu yüzden:
  - C `libnftables` tamamen çıkarılıp saf Rust `NETLINK_NETFILTER` kullanılmalıdır (`ARCH-002`).
  - Helper ihtiyaç duyduğu tek yetki `CAP_NET_ADMIN`'dir; `CAP_NET_RAW`, `CAP_BPF`, `CAP_SYS_ADMIN` gerekmez ve yasaklı kalmalıdır.
  - `dpissoff-helper.service` içindeki `ProtectSystem=strict`, `NoNewPrivileges=yes`, `IPAddressDeny=any`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK` uygundur; ancak `ProtectControlGroups=yes` altında `/sys/fs/cgroup` erişimi ve `SystemCallFilter=@system-service` altında `NETLINK_SOCK_DIAG` çağrıları VM'de test edilmelidir.
  - `AddScopeRule` sırasında cgroup dizini `O_NOFOLLOW` + `fstat()` ile doğrulanmalı, hedef port `< 1024` reddedilmeli ve dinleyici soket inode'u takip edilmelidir (`SEC-002`).

---

## 4. Rust, Yazılım Mimarisi, Supply Chain ve Dağıtım (Bölüm 17 & 19)

- **Rust Seçimi:** Bellek güvenliği (`dpissoff-core` içinde `#![forbid(unsafe_code)]`) ve FFI/netlink kontrolü açısından uygundur; ancak üretim kodu henüz yoktur, dolayısıyla bellek/hız avantajları şimdilik beklenen özelliklerdir.
- **Tokio ve Crate Ayak İzi:** `tokio` (`current_thread`) makul olsa da varsayılan `max_blocking_threads = 512` değeri `TasksMax=256` ile çakışır (`PERF-001`). Beta'da `zbus` eklenmesi onlarca D-Bus alt crate'i çeker; `systemd-run --user --scope` + eventfd/pipe exec gate ile `zbus` gereksiz kalabilir.
- **Supply Chain & Dağıtım:** `cargo-deny`, `Cargo.lock` (`--locked`/`--frozen`), imzalı release ve `PKGBUILD` içindeki "servis etkinleştirme yok (`REQ-S14`)" ilkesi mükemmeldir. Ancak `v0.1` MVP için `cargo-auditable` / `cargo-cyclonedx` / çift ortam reproducible build CI boru hattı (`RELEASE_PROCESS.md`) erken karmaşıklıktır ve `v0.3` RC'de kalması doğrudur.
- **Kritik Lisans Düzeltmesi (`ARCH-002`):** `libnftables` **`GPL-2.0-only`** olduğu için `ADR-0010` ile çelişir. Saf Rust netlink kullanıldığında `MIT OR Apache-2.0` veya `GPL-3.0-or-later` sorunsuz seçilebilir.

---

## 5. Tüm ADR'lerin (`ADR-0001..ADR-0011`) Denetimi (Bölüm 22)

*Not:* İyi bir uygulama olarak dokümanlarda yalnızca `ADR-0011` (`Accepted (principle)`) kabul edilmiş, `ADR-0001..0010` `Proposed` bırakılmıştır. Ancak `ADR-0002`, `ADR-0003` ve `ADR-0010` içinde doğrulanmamış/çelişkili teknik öncüller düzeltilmelidir:

| ADR | Başlık | Mevcut Statü | Denetim Kararı | Gerekçe ve İstenen Değişiklik |
| :--- | :--- | :---: | :---: | :--- |
| `ADR-0001` | Rust Seçimi | Proposed | **KEEP WITH CONDITIONS** | `tokio` `max_blocking_threads` sınırı (`PERF-001`) ve `P1`'de `cargo-deny` kapısı eklenmeli. |
| `ADR-0002` | Yakalama Mekanizması | Proposed | **REVISE** | Paylaşılan port yerine oturum başına ephemeral port (`ARCH-001`), `--slice=app.slice` (`ISO-001`), MVP'de `sock_diag` + SSRF (`SEC-001`) eklenmeli. |
| `ADR-0003` | Privileged Helper & nft | Proposed | **REVISE** | `libnftables` elenip saf Rust netlink zorunlu kılınmalı (`ARCH-002`), `flags owner` ↔ `flush ruleset` `EPERM` çelişkisi çözülmeli (`COMPAT-001`), port TOCTOU kapatılmalı (`SEC-002`). |
| `ADR-0004` | Launcher & Scope | Proposed | **KEEP WITH CONDITIONS** | `--slice=app.slice` zorunlu eklenmeli; wrapper/symlink single-instance (`ISO-001`) düzeltilmeli; Beta exec gate'te `zbus` şart koşulmamalı. |
| `ADR-0005` | Stream Desync Önceliği | Proposed | **KEEP WITH CONDITIONS** | `T0.1` UDP/ISP ölçümü sert Go/No-Go kapısı yapılmalı (`COMPAT-002`); `mss` stratejisi MVP `MUST`'tan düşürülmeli (`PROTO-001`). |
| `ADR-0006` | IPC Protokolü | Proposed | **DEFER** (veya **KEEP WITH CONDITIONS**) | Önerilen daemonsuz MVP seçilirse `v0.2`'ye ertelenir (`ARCH-003`); mevcut tasarım korunursa `MAX_FRAME` + authz sınırları yeterlidir. |
| `ADR-0007` | Varsayılan Fail-Open | Proposed | **REVISE** | A1'de fail-open mümkün olmadığı (ephemeral port restart dahil), A2'de mevcut TCP bağlantılarının koptuğu ve Global Mode `dpissoffd.service` cgroup riskinin (`REL-001`) açıkça yansıtılması gerekir. |
| `ADR-0008` | DNS Stratejisi | Proposed | **KEEP** | Gizlilik/telemetri yasağına uygun temiz karar; `T0.1`/`T0.2` sonuçları Beta DoH aciliyetini belirler. |
| `ADR-0009` | GUI'nin Ertelenmesi | Proposed | **KEEP** | Tek geliştirici sürdürülebilirliği için çok doğru karar. |
| `ADR-0010` | Açık Kaynak Lisansı | Proposed | **REVISE** | `libnftables`'ın `GPL-2.0-only` olduğu düzeltilmeli; saf Rust netlink seçilerek `P1` öncesi kesin karar (`MIT OR Apache-2.0` veya `GPL-3.0-or-later`) verilmelidir (`ARCH-002`). |
| `ADR-0011` | No MITM / Zero Telemetry | Accepted (principle) | **KEEP** | Değişmez temel ilke olarak tutarlı ve doğru. |

---

## 6. Bağımsız Alternatif Mimari ve 3'lü Karşılaştırma (Bölüm 23)

Mevcut gereksinimler ilk kez verilseydi, tek geliştiricinin `T0.1`/`T0.2` belirsizliklerini sıfır atıkla doğrulayıp hızlıca gerçek ürüne ulaşması için **Daemonsuz Oturum-Başına Launcher-Proxy (`v0.1`) → Minimal Saf-Rust Helper (`v0.2`)** mimarisi tasarlanırdı:

- **`v0.1` (2 Crate: `dpissoff-core` + `dpissoff`):** Always-on `dpissoffd` servisi, `dpissoff-ipc`, `control.sock`, `sessions.json` ve sabit `47010` portu **yok**. `dpissoff run discord` çalıştığında kendi sürecinde rastgele ephemeral `127.0.0.1:0` / `[::1]:0` SOCKS5 dinleyicisi açar (`sock_diag` UID kontrolü + SSRF filtresi ile), `systemd-run --user --scope --slice=app.slice` içinde uygulamayı `--proxy-server` ile başlatır ve `pidfd`/`cgroup.events` ile yaşam döngüsünü izler. Çoklu oturum (`REQ-F20`) her `dpissoff run` örneğinin kendi izole ephemeral portuna sahip olmasıyla **sıfır çakışmayla** doğal olarak sağlanır.
- **`v0.2` (Beta):** `T0.1`/`T0.2` A2 ihtiyacını kanıtlarsa `+1` crate olarak `dpissoff-helper` (`CAP_NET_ADMIN`, saf Rust `NETLINK_NETFILTER`, `ExecStopPost` temizliği) eklenir. Kalıcı arka plan daemon'u (`dpissoffd`) yalnız gerçekten tray/GUI veya tekil kontrol düzlemi gerektiğinde (`v1.0` / GUI öncesi) devreye alınır.

| Boyut | 1. Mevcut Claude Mimarisi | 2. Düzeltilmiş Mevcut Mimari | 3. Bağımsız Önerilen Mimari |
| :--- | :--- | :--- | :--- |
| **Bileşenler (MVP / Beta)** | 5 crate (`core`, `ipc`, `cli`, `dpissoffd`, `helper`) | 4–5 crate (A1'de `helper` yok; A2'de saf Rust netlink `helper`) | **2 crate MVP** (`core`, `dpissoff`), **3 crate Beta** (+`helper`) |
| **Yetki Modeli** | A1 root yok; A2 `libnftables` helper (`CAP_NET_ADMIN`) | A1 root yok + `sock_diag`; A2 saf Rust netlink helper | A1 root yok + `sock_diag`; A2 saf Rust netlink helper |
| **Uygulama İzolasyonu** | A1 `47010` paylaşımlı (kırık); A2 `flags owner` `EPERM` riski | Oturum başı ephemeral port + `--slice=app.slice` + `sock_diag` | **Doğal oturum-başına izole port** + `--slice=app.slice` + `sock_diag` |
| **Güvenlik Sınırları** | `SEC-001`, `SEC-002`, `SEC-003` açıkları mevcut | `sock_diag` + SSRF + saf Rust netlink + `O_NOFOLLOW` | IPC/daemon saldırı yüzeyi MVP'de hiç yok; Beta'da en dar TCB |
| **Protokol Kapsamı** | TCP 80/443 stream desync; UDP `v1.0` dışı | Aynı + `server-speaks-first` & half-close fix (`T0.1` kapılı) | Aynı + `T0.1` sonrası UDP/A3 kararı erken verilir |
| **MVP Uygulanabilirliği** | Düşük-Orta (`ARCH-001`, `SEC-001`, `TEST-001` engelli) | Yüksek (P0 düzeltmeleri sonrası) | **Çok Yüksek** (IPC/daemon/reconciliation maliyeti sıfır) |
| **Performans Beklentisi** | `4096` hedefte FD/RAM taşması (`PERF-001`) | Düzeltilmiş bütçelerle ulaşılabilir | En düşük idle RSS (çalışan boş daemon yok, 0 MiB idle!) |
| **Geliştirme Eforu (MVP)** | Yüksek (`24–34` tam gün / `2–3x` takvim) | Orta-Yüksek (`25–35` gün) | **Düşük-Orta (`12–18` gün)** |
| **Bakım Maliyeti** | Orta-Yüksek | Orta | **Düşük** (tek geliştirici için ideal) |
| **Ana Riskler** | Paylaşılan port, `flags owner`, `libnftables` lisansı, UDP | Tek geliştiricide `dpissoffd`+IPC ek kodu | İleride GUI/tray istenirse `dpissoff` içinden kontrol soketi açmak gerekir |
