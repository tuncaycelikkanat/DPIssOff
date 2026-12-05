# DPIssOff — Teknik Doğrulama Kanıtları ve Uygunluk Matrisleri (`EVIDENCE`)

Bu belge; tasarım dokümanlarındaki temel teknik iddiaların birincil kaynaklar ve yerel deneylerle (`EXP-01`..`EXP-04`) doğrulanmasını, referans proje lisanslarını, Discord özellik bazlı uyumluluk matrisini, Linux ekosistem analizini ve `OPEN_QUESTIONS.md` içindeki tüm açık soruların (`OQ-01`..`OQ-15`) tekil değerlendirmesini içerir.

---

## 1. Teknik İddia Doğrulama Tablosu

Sınıflandırma standardı: `VERIFIED` | `PARTIALLY VERIFIED` | `THEORETICAL` | `ASSUMPTION` | `CONTRADICTED` | `UNKNOWN`

| # | Doküman İddiası ve Kaynak Yeri | Durum | Birincil Kaynak / Deneysel Kanıt | Not |
| :-: | :--- | :---: | :--- | :--- |
| 1 | `nft` `table inet dpissoff { flags owner }` yalnız çökmede temizlenir; harici `flush ruleset` tabloyu silebilir (`COMPATIBILITY.md:46-48`, `RELEASE_PROCESS.md:56`) | **CONTRADICTED** | Linux `nf_tables_api.c` + `nft(8)`: `NFT_TABLE_F_OWNER` başka süreçlerin (root dahil) tablo silmesini veya `flush ruleset` yapmasını **`EPERM`** ile reddeder | `COMPAT-001` kritik bulgusunun kökü |
| 2 | `libnftables` GPLv2+ olabilir (`ADR-0010:10`, `LICENSE_ANALYSIS.md:37`) | **CONTRADICTED** | Netfilter `nftables` `COPYING` / SPDX: **`GPL-2.0-only`** ("or later" yok) | `GPL-3.0-or-later` ve `Apache-2.0` ile uyumsuz (`ARCH-002`) |
| 3 | `libnftables` (`nft_ctx`) kalıcı netlink soketini açık tutar (`ADR-0003:12`, `OQ-04`) | **PARTIALLY VERIFIED** / **CONTRADICTED** | `libnftables` dokümantasyonu (`nft_ctx_new`): `nft_ctx` cache tutar ama kalıcı `flags owner` soketi sözleşmesi garanti değildir; `T0.4` halen açık | Saf Rust netlink zorunlu |
| 4 | Loopback `127.0.0.1` `NO AUTH` dinleyicisi güvenli uygulama izolasyonu sağlar (`MVP_SPECIFICATION.md:132`) | **CONTRADICTED** | `EXP-02`: `AF_INET` sokette `SO_PEERCRED` `pid=0, uid=-1` döner; başka yerel süreç/kullanıcı kimliksiz bağlanır | `SEC-001` |
| 5 | `NETLINK_SOCK_DIAG` (`sock_diag`) root olmadan loopback peer UID verir (`SECURITY.md:83`) | **VERIFIED** | `EXP-01`: Kernel `7.3.6-zen1-2-zen`'de `UID=1000` iken `SOCK_DIAG_BY_FAMILY` exact 4-tuple sorgusu `idiag_uid=1000` döndü | MVP'de kullanılabilir! |
| 6 | Chromium `--proxy-server=socks5://user:pass@...` kimlik doğrulamayı destekler mi? | **CONTRADICTED** (Desteklemez) | Chromium `net/docs/proxy.md` / istemci davranışı: `--proxy-server` SOCKS5 username/password desteklemez (`ERR_NO_SUPPORTED_PROXIES`) | Bu yüzden MVP güvenliği `sock_diag` + ephemeral portla sağlanmalı |
| 7 | `systemd --user` içinde `PrivateTmp=yes` tüm sistemlerde çalışır (`SECURITY.md:75`) | **CONTRADICTED** | `systemd.exec(5)`: User unit'lerde `PrivateTmp=yes` unprivileged mount/user namespace gerektirir; kapalıysa `226/NAMESPACE` verir | `SEC-003` |
| 8 | `systemd-run --user --scope` Arch'ta `user.slice/.../app.slice/<unit>` (level 5) altına düşer (`APP_ISOLATION.md:45-47`) | **PARTIALLY VERIFIED** | `EXP-04`: `/proc/self/cgroup` çıktısı `0::/user.slice/user-1000.slice/user@1000.service/app.slice/...scope` (5 seviye) doğruladı; ancak `--slice=app.slice` açıkça geçilmelidir | `ISO-01` |
| 9 | Linux socket cgroup bağlamı (`sk_cgrp_data`) yaratılışta atanır; `attach` mevcut soketleri kapsamaz (`TECHNICAL_RESEARCH.md:97`) | **VERIFIED** | Linux Kernel `cgroup-v2.html` & `net/core/sock.c`: `sock_cgroup_data` `sk_alloc()` sırasında set edilir; `cgroup.procs` taşıması mevcut soketi taşımaz | Launcher-first gerekçesi sağlam |
| 10 | `fork`/`clone` alt süreçleri `cgroup v2`'yi miras alır (`APP_ISOLATION.md:48`) | **VERIFIED** | Linux Kernel `cgroup-v2.html` | Ancak `xdg-open`/D-Bus/Flatpak alt süreçleri scope dışına veya içine taşıyabilir |
| 11 | `pidfd_open(2)` PID reuse'a karşı dayanıklıdır (`APP_ISOLATION.md:58`) | **VERIFIED** | Linux `pidfd_open(2)` man page | Ancak daemon sadece ana PID'i değil `cgroup.events` (`populated=0`) de izlemelidir |
| 12 | `write()` bölmek mutlaka iki ayrı TCP segmenti üretmez (`PROTOCOL_ANALYSIS.md:28`) | **VERIFIED** | Linux `tcp(7)`, `tcp_write_xmit()` tail coalescing ve `EXP-03` (gecikmeli okumada `TCP_NODELAY=1` + `5ms` gap tek `recv()` birleşimi gözlendi) | Wire segment testi yalnız `veth` + `tcpdump` ile doğrulanabilir |
| 13 | TLS `ClientHello` birden fazla `TLSPlaintext` (0x16) kaydına bölünebilir (`PROTOCOL_ANALYSIS.md:49`) | **VERIFIED** | `RFC 8446` §5.1 (Handshake protokol mesajları birden fazla record'a parçalanabilir) | Eski middlebox reddi riski `[ASSUMPTION]` |
| 14 | Chromium `--proxy-server` HTTP/HTTPS/WS'i SOCKS5'e yönlendirir, remote DNS kullanır ve QUIC'i kapatır (`DISCORD_COMPATIBILITY.md:37`) | **VERIFIED** (Chromium stack için) | Chromium `net/docs/proxy.md` | Electron içindeki Node.js `http/https` veya native modülleri **kapsamaz** |
| 15 | Electron'da Node.js core modülleri (`http`/`https`/`net`) `--proxy-server` flag'ini yok sayar (`DISCORD_COMPATIBILITY.md:39`) | **VERIFIED** | Electron resmi `net` modülü dokümantasyonu | A1 MVP'de Discord updater kaçışı riski (`R-01`) |
| 16 | `nftables` `socket cgroupv2` (`level N`) ve `output nat redirect` + `SO_ORIGINAL_DST` çalışır (`APP_ISOLATION.md:97`) | **THEORETICAL** | `nft(8)` sözdizimi ve kernel ≥ 5.13 belgeli; ancak IPv4/IPv6 `redirect` + `SO_ORIGINAL_DST` + `IP6T_SO_ORIGINAL_DST` PoC'u (`T0.3`) henüz çalıştırılmadı | `EXP-04`'te sandbox `unshare` engellendi |
| 17 | `4096` bağlantı `LimitNOFILE=8192` ve `MemoryMax=128M` içine sığar (`SECURITY.md:75`, `PERFORMANCE.md:27`) | **CONTRADICTED** | Matematiksel hesap: `4096 × 2 + 32 = 8224 > 8192`; tamponlar dahil `~156–164 MiB > 128M` | `PERF-001` |
| 18 | Türkiye ISP'lerinde stream düzeyi desync Discord için yeterlidir (`PROJECT_OVERVIEW.md:77`) | **UNKNOWN** | Hiçbir saha ölçümü (`T0.1`) yapılmamıştır; ISP'lerin stateful DPI ve UDP voice engelleme durumu ölçülmemiştir | `COMPAT-002` |
| 19 | `unshare --user --map-root-user --net` ile rootless `netns` lab her ortamda çalışır (`TEST_STRATEGY.md:21`) | **PARTIALLY VERIFIED** | `user_namespaces(7)` standart Linux çekirdeğinde destekler; ancak `EXP-04`'te mevcut sandbox ortamında `Function not implemented` ile reddedildi | CI runner'larda `userns` ön koşulu şart |

---

## 2. Referans Proje ve Bağımlılık Lisans Doğrulaması

| Proje / Kütüphane | Kaynak Repo / Proje | Doğrulanan Lisans | DPIssOff İçin Etkisi |
| :--- | :--- | :--- | :--- |
| **GoodbyeDPI** | `ValdikSS/GoodbyeDPI` | **Apache-2.0** (sürücü `WinDivert`: LGPLv3 / GPLv2) | Yalnız teknik fikir referansı; kod kopyalanmaz |
| **Zapret** | `bol-van/zapret` | **MIT** (`libnetfilter_queue`: GPLv2) | `tpws` / `nfqws` mimari ayrımı referansı |
| **ByeDPI** | `hufrea/byedpi` | **MIT** | Unprivileged `setsockopt` desync motivasyonu |
| **SpoofDPI** | `xvzc/SpoofDPI` | **Apache-2.0** | Basit proxy ergonomisi referansı |
| **`libnftables`** | Netfilter (`nftables`) | **`GPL-2.0-only`** (`COPYING`) | **`ADR-0010` ile çelişir (`ARCH-002`)** — helper'da kullanılmamalı, saf Rust netlink seçilmeli |

---

## 3. Discord Özellik Bazlı Uyumluluk Matrisi (Bölüm 11)

*Not:* Discord masaüstü istemcisi kapalı kaynaklıdır. Aşağıdaki değerlendirme Chromium/Electron resmî dokümantasyonuna (`VERIFIED`) ve Discord ağ mimarisi hakkındaki doğrulanmamış varsayımlara (`ASSUMPTION`/`UNKNOWN`) dayanır; kesin dağılım `T0.2` ile ölçülmelidir.

| Discord Özelliği | Kullanılan Protokol / Yığın | A1 (MVP — SOCKS5) | A2 (Beta — `nft` Transparent) | A3 (Future — `NFQUEUE`) | Teknik Risk / Not |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Login** | HTTPS (TLS + HTTP/1.1–2), Chromium network | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | Captcha/turnstile webview Chromium yığınını kullanır |
| **REST API** | HTTPS (`discord.com`), Chromium `net` | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | `--proxy-server` HTTP/3 QUIC'i devre dışı bırakır |
| **Gateway / WebSocket** | WSS (`gateway.discord.gg:443`), Chromium | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | Uzun ömürlü WS bağlantısı; `dpissoffd` çökerse kopar (`REL-001`) |
| **Text messaging** | REST + Gateway WSS (TCP 443) | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | TCP desync ISP'de yeterliyse çalışır (`T0.1` bağımlı) |
| **File uploads** | HTTPS POST/PUT (`discord.com`, CDN) | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | `TCP_MAXSEG` stratejisi aktifse upload hızı ciddi düşer (`PROTO-001`) |
| **File downloads / CDN** | HTTPS (`cdn.discordapp.com`, `media.discordapp.net`) | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | Büyük dosyalarda userspace relay CPU bütçesi izlenmeli |
| **Notifications** | Gateway WSS + Electron OS D-Bus (`libnotify`) | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | Yerel bildirimler D-Bus üzerinden gider (ağ dışı) |
| **Application updater** | HTTPS (Electron `autoUpdater` / Node `https`?) | **Riskli / Kaçabilir** `[UNKNOWN]` | **Çalışır** `[THEORETICAL]` | **Çalışır** `[THEORETICAL]` | Node `https` `--proxy-server`'ı yok sayar (`R-01`, `T0.2` ile ölçülür) |
| **Voice calls** | Voice WS (TCP 443) + STUN/RTP/DTLS-SRTP (UDP) | **Kısmi (UDP engelli değilse)** `[ASSUMPTION]` | **Kısmi (UDP engelli değilse)** `[ASSUMPTION]` | **Çalışır (UDP desync ile)** `[THEORETICAL]` | ISP UDP/STUN engelliyorsa A1/A2 ses kuramaz (`COMPAT-002`) |
| **Video calls** | UDP (SRTP/RTP) + kontrol WS | **Kısmi (UDP engelli değilse)** | **Kısmi (UDP engelli değilse)** | **Çalışır** `[THEORETICAL]` | Native C++ medya modülü `--force-webrtc-ip-handling-policy`'yi dinlemez |
| **Screen sharing** | UDP (yüksek bant genişliği) + kontrol WS | **Kısmi (UDP engelli değilse)** | **Kısmi (UDP engelli değilse)** | **Çalışır** `[THEORETICAL]` | Yüksek UDP throughput A1/A2'de doğrudan kernelden gider |

**Protokol Etkisi Özeti:**
- **QUIC / HTTP/3:** Chromium `--proxy-server` ile kapanır (A1). A2'de `UDP/443 reject` ile TCP'ye düşer (`REQ-F09`).
- **DNS:** Chromium built-in async DNS (`OQ-12`) veya sistem `systemd-resolved` (`nss-resolve`) zehirli IP dönerse ne A1 (eğer built-in DoH kapalıysa) ne A2 tek başına DNS zehirlenmesini aşar; ISP DNS engeli varsa `T0.1` sonrası Beta DoH (`ADR-0008`) acil hâle gelir.
- **Uygulama Bazlı İzolasyon ile Sesli Görüşme:** A2'de native C++ ses modülü aynı `dpissoff-*.scope` cgroup'unda doğduğu için teorik olarak A3'te `socket cgroupv2` + `NFQUEUE` ile uygulama bazlı UDP desync uygulanabilir; ancak bu A1/A2 kapsamı dışındadır ve yüksek gecikme/CPU riski taşır.

---

## 4. Linux Ekosistemi Uyumluluk Matrisi (Bölüm 16)

| Bileşen | Desteklenen / Desteklenmeyen / Bilinmeyen Durum | Güvenlik Riski | Sistem Çakışması | Gerekli Doğrulama Testi | MVP Önemi |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **NetworkManager** | Pasif uyumlu (A1 & A2) | Yok | Yok (rota/DNS değiştirmez) | `TEST-C-05` (ağ geçişi) | Düşük (Pasif) |
| **systemd-networkd** | Pasif uyumlu (A1 & A2) | Yok | Yok | `TEST-C-05` | Düşük (Pasif) |
| **systemd-resolved** | Kısmi (A1 SOCKS hostname iletir; A2 `nss-resolve` kendi cgroup'undan çıkar — per-app DNS yakalanmaz) | DNS zehirlenmesi (`R-03`) | Yok, ancak ISP DNS engeli varsa bypass başarısız olur | `TEST-I-05` (`doctor`), `T0.1` | **Yüksek** |
| **nftables** | A1'de kullanılmaz; A2'de birincil motor | `flags owner` `EPERM` DoS (`COMPAT-001`) | **`systemctl reload nftables` (`flush ruleset`) `EPERM` hatası verir (`COMPAT-001`)** | `TEST-C-02b` (VM) | MVP'de Yok (Beta Kritik) |
| **iptables (`-nft`/`-legacy`)** | `iptables-nft` ile uyumlu; `iptables-legacy` + `nft` NAT öncelik davranışı `[UNKNOWN]` | Yok | `legacy` NAT hook çakışması ve çift conntrack yan etkisi | `TEST-C-02` (VM) | MVP'de Yok |
| **UFW** | Uyumlu (Beta doğrulamalı) | UFW `default deny outgoing` varsa yönlendirilen proxy çıkışı engellenebilir | Düşük (ayrı tablo) | `TEST-C-02` (VM) | MVP'de Yok |
| **firewalld** | Uyumlu (Beta doğrulamalı); `NftablesTableOwner=yes` ile ek etkileşim `[UNKNOWN]` | `flags owner` çakışması | `firewall-cmd --reload` kendi tablosunu yeniler, `inet dpissoff`'a dokunmaz | `TEST-C-02` (VM) | MVP'de Yok |
| **WireGuard** | Pasif uyumlu | Yok | Çakışma yok (`fwmark` kullanılmaz); A2 `excluded_v4` dış çıkışta | `TEST-C-06` | Düşük (Pasif) |
| **OpenVPN** | Pasif uyumlu | Yok | `tun0` default route alırsa proxy upstream tünelden çıkar | `TEST-C-06` | Düşük (Pasif) |
| **Tailscale** | Pasif uyumlu (`100.64.0.0/10` `excluded_v4`'te; ancak Tailscale IPv6 `fd7a:115c:a1e0::/48` zaten `fc00::/7` içindedir) | Yok | CGNAT dışı Tailscale DNS (`100.100.100.100`) zaten hariç tutulur | `TEST-C-06` | Düşük (Pasif) |
| **Docker** | Pasif uyumlu | Yok | Docker `FORWARD`/`POSTROUTING` kullanır, `dpissoff` scope dışı | `TEST-C-07` | MVP'de Yok |
| **Podman** | Pasif uyumlu | Yok | Rootless Podman `userns` içinde bağımsız | `TEST-C-07` | MVP'de Yok |
| **Flatpak** | **Desteklenmiyor (MVP/Beta kapsam dışı)**; kendi `app-flatpak-*` scope'unu yaratır `[ASSUMPTION]` | Yanlış güven hissi (trafik kaçışı) | `cgroup` eşleşmesini bozabilir; `flatpak-spawn` portal kaçışı | `T0.5` | Düşük (Açıkça Dışarıda) |
| **AppImage** | Kısmi destekli (mutlak yol + Electron `--proxy-server`); geçici `/tmp/.mount_*` yolu single-instance `/proc/*/exe` eşleşmesini kırabilir! | Yok | `/proc/<pid>/exe` squashfs/FUSE mount yolu nedeniyle eşleşmeyebilir | `TEST-I-04` (AppImage varyantı) | Orta |
| **Steam** | Pasif izolasyon (etkilenmemesi hedeflenir); Steam içi bypass kapsam dışı | A1 `47010` portu varsa Steam'in etkilenmemesi lazım | Multi-arch 32-bit, CEF + UDP oyun trafiği | `TEST-E-ISO-01` | **Yüksek** (Hedef Dışı Test) |
| **Proton / Wine** | Pasif izolasyon; seçme kapsam dışı | Yok | Çoklu Wine/wineserver süreçleri, DRM/anti-cheat | `TEST-E-ISO-01` | Düşük |
| **Electron** | Birincil hedef (A1 Chromium stack; A2 tam TCP) | Node.js `https` kaçışı (`R-01`) | Wrapper script (`/usr/bin/discord`) & `--proxy-server` | `T0.2`, `TEST-E-04` | **Kritik** |
| **Wayland** | Desteklenir (`WAYLAND_DISPLAY` + `XDG_RUNTIME_DIR` korunur) | Yok | Yok (`netns` seçilmediği için soket kırılmaz) | `TEST-I-04` | Yüksek |
| **X11** | Desteklenir (`DISPLAY` + abstract Unix socket korunur) | Yok | Yok (`netns` seçilmediği için X11 kırılmaz) | `TEST-I-04` | Yüksek |

---

## 5. Açık Sorular (`OQ-01..OQ-15`) Tekil Denetimi (Bölüm 22)

| ID | Mevcut Durum | Teknik Önem | MVP Etkisi | Elde Edilen Kanıtlar | Çözülebilir mi? | Gerekli PoC | Önerilen Karar |
| :--- | :--- | :---: | :---: | :--- | :---: | :--- | :--- |
| `OQ-01` | Açık (`P0`) | **Kritik** | Doğrudan `ADR-0005` & MVP geçerliliği | Saha ölçümü yok `[UNKNOWN]` | Evet | `T0.1` kontrollü DNS/SNI/RST ölçümü | **P1 öncesi sert Go/No-Go kapısı yap** |
| `OQ-02` | Açık (`P0`) | **Kritik** | A1 Discord açılış başarısı | Electron `net` vs Node `https` belgeli `[VERIFIED]`; Discord dağılımı `[UNKNOWN]` | Evet | `T0.2` test SOCKS5 + `ss -tunp` | **P1 öncesi zorunlu PoC** |
| `OQ-03` | Açık (`P0`) | **Yüksek** | Ürün Discord ses viability | UDP proxy dışı; ISP engeli `[UNKNOWN]` | Evet | `T0.1`/`T0.2` STUN/UDP kayıp testi | **`COMPAT-002` kapısına bağla** |
| `OQ-04` | Açık (`P0`) | **Kritik** | Beta A2 `flags owner` + lisans | `libnftables` `GPL-2.0-only` + `nft_ctx` ömür sorunu bulundu (`ARCH-002`, `COMPAT-001`) | Evet | `T0.4` saf Rust netlink PoC | **`libnftables`'ı ele, saf Rust netlink seç** |
| `OQ-05` | Açık (`P0`) | **Yüksek** | A2 rootless CI testleri | `EXP-04` sandbox'ta `unshare` kapalı; gerçek Arch'ta `userns` gerektirir | Evet | `T0.3` Arch VM + `unshare` PoC | **P4 öncesi VM veya userns runner doğrula** |
| `OQ-06` | Açık (`P4`) | Orta | Yok (Beta) | `dpissoff` grubu riski (`SEC-002`) | Evet | Beta grup vs `polkit` karşılaştırması | **Tek kullanıcı için polkit veya dar grup politikası** |
| `OQ-07` | Açık (`P0`) | Orta | Düşük (Flatpak MVP dışı) | Flatpak transient scope yaratır `[ASSUMPTION]` | Evet | `T0.5` `systemd-cgls` testi | **MVP'de dışarıda tut, `T0.5` ile belgele** |
| `OQ-08` | Açık (`P0`) | **Kritik** | `P1` `Cargo.toml`/`LICENSE` engeli | `libnftables` `GPL-2.0-only` (`ARCH-002`) | Evet | `T0.6` (`cargo-deny` + netlink kararı) | **Saf Rust netlink + `MIT OR Apache-2.0` (veya `GPL-3.0-or-later`) seç** |
| `OQ-09` | Açık (`Future`) | Düşük | Yok | `pasta` TCP splice segmentleri bozar `[VERIFIED]` | Evet | Kaynak incelemesi | **Reddedildi/Future olarak bırak** |
| `OQ-10` | Açık (`P3`) | Düşük | IPC formatı | JSON basit/debuggable; helper için minimal şema | Evet | `T3.1` binary boyut testi | **MVP'de daemonsuz mimari seçilirse ertelenir** |
| `OQ-11` | Açık (`P1/P2`) | Orta | Daemon RSS / `TasksMax` | Tokio blocking pool `TasksMax=256` ile çakışır (`PERF-001`) | Evet | `T1.1`/`T2.1` minimal Tokio vs `mio` RSS | **`tokio` `current_thread` + `max_blocking_threads(32)`** |
| `OQ-12` | Açık (`P0`) | Yüksek | A1 DNS sızıntısı | Electron sürümüne göre async DNS değişir `[UNKNOWN]` | Evet | `T0.2` UDP/53 izleme | **`T0.2` ile kapat** |
| `OQ-13` | Açık (`P0`) | Yüksek | Launcher `exec` & single-instance | Arch `discord` wrapper riski (`ISO-01`) | Evet | `T0.2`/`T0.5` `/usr/bin/discord` inceleme | **`T0.2` içinde kontrol et** |
| `OQ-14` | Açık (`P6`) | Düşük | Yok (`v1.0` `COULD`) | Kernel 7.x `IP_TTL` davranışı test edilmedi | Evet | `T6.*` `netns` lab testi | **`v1.0`'da bırak** |
| `OQ-15` | Açık (Sürekli) | Düşük | Sorumluluk uyarısı | Teknik dışı hukuki konu | Kısmen | — | **Kullanıcı sorumluluk uyarısını koru** |
