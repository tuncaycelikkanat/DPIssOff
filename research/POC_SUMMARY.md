# DPIssOff — Phase 1 PoC Sonuç Özeti ve Freeze Değerlendirmesi (`POC_SUMMARY`)

Bu belge `docs/POC_PLAN.md` içindeki 17 PoC deneyinin (`POC-01`..`POC-17`) gerçek çalıştırma sonuçlarını, doğrulanan teknik bulguları, plan tutarsızlıklarını ve `docs/ARCHITECTURE_FREEZE.md` kapılarının mevcut hazırlık durumunu özetler.

**Toplam Durum (17 PoC):** **`9 PASS`**, **`7 PARTIAL`**, **`0 FAIL`**, **`1 BLOCKED`**, **`0 NOT RUN`**.

---

## 1. Merkezi PoC Sonuç Tablosu

| PoC ID | Requirement | Result | Evidence | Limitations | Architecture Impact |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **`POC-01`** | `REQ-V2-F02`, `F09`, `S05` | **`PARTIAL`** | [launcher_lifecycle.json](./results/launcher_lifecycle.json): Shell metakarakterli `argv` bozulmadı; `ALL_PROXY` sızmadı; `canonicalize`+`lockfile` tek-örnek `exit 6` verdi. | `systemd-run --user` user bus yok (`rc=1`); `/usr/bin/discord` kurulu değil. | `systemd-run --slice=app.slice` ve Arch Discord wrapper host ortamında tekrar çalıştırılmalıdır. |
| **`POC-02`** | `REQ-V2-F02`, `I01` | **`PARTIAL`** | [proxy_isolation.json](./results/proxy_isolation.json): Sentetik Chromium TCP SOCKS5'e girdi (`SNI=gateway.discord.gg`); Node/UDP mock'ları doğrudan çıktı. | Gerçek Discord masaüstü istemcisi çalıştırılmadı. | MVP'nin Node/UDP dışı yalnız Chromium TCP yığınını kapsadığı deneysel olarak teyit edildi. |
| **`POC-03`** | `REQ-V2-F09`, `I03` | **`PARTIAL`** | [launcher_lifecycle.json](./results/launcher_lifecycle.json): `os.pidfd_open` ebeveyn/alt süreç çıkışını yakaladı; alt süreç ebeveynden sonra yaşadı; `start_time` okundu. | `systemd` user scope `cgroup.events` (`populated=0`) user D-Bus yokluğu nedeniyle test edilemedi. | `cgroup.events` takibi user-session açık hostta doğrulanmalıdır. |
| **`POC-04`** | `REQ-V2-F03`, `F04` | **`PASS`** | [proxy_isolation.json](./results/proxy_isolation.json): İki oturum ayrı `:0` portlar açtı; profil bağlamı karışmadı; `max_connections` kotası uygulandı; `BIND`/`UDP ASSOCIATE` `0x07` döndü; A kapanınca C çalıştı. | Python `asyncio` test proxy'si kullanıldı. | Daemonsuz oturum başına ephemeral port modeli `ARCH-001`'i çözdüğünü doğruladı. |
| **`POC-05`** | `REQ-V2-I01` | **`PARTIAL`** | [proxy_isolation.json](./results/proxy_isolation.json): Seçilmeyen App B doğrudan bağlandı ve App A kapanışından etkilenmedi; `ALL_PROXY` yok. | `unshare --user --net` seccomp engelli (`Function not implemented`); `tcpdump` `pcap` yapılamadı. | Seçilmeyen uygulama izolasyonu mantıken doğrulandı; wire `pcap` testi `userns` açık host gerektirir. |
| **`POC-06`** | `REQ-V2-S03` | **`PASS`** | [security_access.json](./results/security_access.json): `127.0.0.1`, `::1`, `::ffff:127.0.0.1`, `169.254/16`, RFC1918, CGNAT, ULA, link-local, port `22` ve private IP'li DNS yanıtları `0x02` aldı; `flip-rebind` resolver'ı yalnız `1` kez çağrıldı; bozuk SOCKS5 çökertmedi. | Mock resolver ve localhost hedefleri kullanıldı. | `::ffff:0:0/96` unwrap + tek-çözümleme DNS rebinding koruması sağlamdır. |
| **`POC-07`** | `REQ-V2-S02`, `I02` | **`PARTIAL`** | [security_access.json](./results/security_access.json): Gerçek `NETLINK_SOCK_DIAG` (`127.0.0.1` ve `::1` için `uid=1000`) ve `/proc/net/tcp{,6}` çalıştı; lookup hatası fail-closed düştü; **aynı-UID süreci `/proc/net/tcp` ile portu bulup bağlandı (`0500`)**. | Tek `UID=1000` ortamı; `UID 1001 -> UID 1000` ve `hidepid=2` VM gerektirir. | **Kritik ABI Bulgusu:** Linux `inet_diag` `idiag_cookie = INET_DIAG_NOCOOKIE (0xFFFFFFFFFFFFFFFF)` ister (`0` ile `-ENOENT` döner). Aynı-UID süreçlerin engellenemediği deneysel kanıtlandı. |
| **`POC-08`** | `REQ-V2-F05` | **`PASS`** | [ipv4_ipv6_dns.json](./results/ipv4_ipv6_dns.json): `127.0.0.1:0` ve `[::1]:0` dual-stack (`v4->v4`, `v4->v6`, `v6->v6`, `v6->v4`, `ATYP 0x03/04`) ve `::ffff:` kanonikleştirme geçti. | Loopback arayüzü ile sınırlı. | IPv4 ve IPv6 eşdeğer mimari desteklendi; ancak gerçek ağda iki ailenin davranışı ayrıca izlenmelidir. |
| **`POC-09`** | `REQ-V2-F08` | **`PARTIAL`** | [ipv4_ipv6_dns.json](./results/ipv4_ipv6_dns.json): Mock DNS başarı, NXDOMAIN (`0x04`), timeout (`0x04`), çoklu IP'de zehirli IP reddi (`0x02`) ve geçersiz non-ASCII hostname reddi geçti; sistem DNS'i değişmedi. | Gerçek Electron/Chromium async DNS (`OQ-12`) test edilmedi. | Mock DNS yolları sağlam; `OQ-12` Electron üzerinde ayrıca doğrulanmalıdır. |
| **`POC-10`** | `REQ-V2-F07`, `S06` | **`PASS`** | [tcp_protocol.json](./results/tcp_protocol.json): İstemci `write_eof()` sonrası `4096B` yanıt kayıpsız geldi; askıda half-close `351.9 ms`'de temizlendi; `0` FD sızıntısı (`11 -> 11`). | Ölçeklenmiş test timeout (`0.35s`) kullanıldı. | `half_close_timeout` ve `done2` task toplama hatası olmaması gerekliliği doğrulandı. |
| **`POC-11`** | `REQ-V2-F07` | **`PASS`** | [tcp_protocol.json](./results/tcp_protocol.json): Server-speaks-first banner `0.06 ms`'de istemciye ulaştı (`2000 ms` beklenmedi), çift yönlü akış sürdü. | Loopback mock sunucu. | `tokio::select!` tabanlı ilk okuma tasarımı `PROTO-001` donmasını çözdü. |
| **`POC-12`** | `REQ-V2-S06`, `F07` | **`PASS`** | [tcp_protocol.json](./results/tcp_protocol.json): Handshake/idle timeout, upstream refused (`0x05`), partial R/W, `256 KiB` backpressure, `SO_LINGER` `RST` ve `0` FD sızıntısı (`11 -> 11`) doğrulandı. | Ölçeklenmiş kısa timeout değerleri kullanıldı. | `tokio::wait` bekleyen task'larının istisna sızıntısına karşı dikkatli toplanması gerektiği görüldü. |
| **`POC-13`** | `REQ-V2-S06` | **`PARTIAL`** | [performance_limits.json](./results/performance_limits.json): `256` bağlantıda FD ölçeklemesi birebir `7 + 2×256 = 519`, temizlik sonrası `7` FD, idle CPU `0`, connect p95 `0.421 ms` (+`0.26 ms`), `+4.78 MiB` artış (`25.15 -> 29.93 MiB`). | `rustc`/`cargo` kurulu değil; Python `asyncio` değerleri Rust/Tokio (`OQ-11`) performansını temsil etmez. | FD/bağlantı formülü ($FD_{base}+2C$) ve düşük gecikme modeli doğrulandı; Rust RSS ölçümü `rustc` ortamı bekler. |
| **`POC-14`** | `REQ-V2-F10`, `I03` | **`PASS`** | [launcher_lifecycle.json](./results/launcher_lifecycle.json): `SIGINT` ve `SIGTERM` `~15 ms`'de dinleyiciyi kapattı, `0700`/`0600` izinleri ve runtime JSON silinmesi doğrulandı. | `systemd-run` yerine doğrudan alt süreçle test edildi. | Düzenli kapatma yaşam döngüsü sağlamdır. |
| **`POC-15`** | `REQ-V2-F10`, `I03` | **`PASS`** | [launcher_lifecycle.json](./results/launcher_lifecycle.json): `SIGKILL` sonrası dinleyici kapandı (fail-closed), diğer oturum B etkilenmedi, stale + PID-reuse JSON sahte sinyal atmadan budandı. | Yapay PID-reuse JSON kullanıldı. | `start_time` doğrulamalı stale budama ve oturumlar arası hata yalıtımı doğrulandı. |
| **`POC-16`** | `REQ-V2-F06`, `F07` | **`PASS`** | [tcp_protocol.json](./results/tcp_protocol.json): Sentetik TLS SNI/HTTP Host ayrıştırma, `> 16 KiB` sınırı, 200 bozuk girdide `0` istisna, SHA-256 özdeş fail-open relay doğrulandı. | Sentetik girdiler; gerçek ISP DPI etkinliği kanıtlamaz. | Sınırlı `16 KiB` parser + fail-open semantiği doğrulandı. |
| **`POC-17`** | `REQ-V2-F07`, `I01` | **`BLOCKED`** | [tcp_protocol.json](./results/tcp_protocol.json): `unshare --user --map-root-user --net true` → `Function not implemented` (`rc=1`). | Sandbox `userns` seccomp kısıtı. | Wire segmentasyonu (`veth` + `tcpdump`) ve `dpi-sim` doğrulaması `userns` açık host ortamında yapılmalıdır. |

---

## 2. PoC Planındaki Bilinen Tutarsızlıkların Değerlendirmesi

1. **Freeze kapısı vs VM gerektiren deneyler:** `docs/ARCHITECTURE_FREEZE.md` `G3` kapısı tüm `POC-01..17` geçişini isterken, `POC-07` gerçek `UID 1001 vs 1000` için çok kullanıcılı VM gerektirir. *Öneri:* Freeze `G3` için rootless host PoC'ları zorunlu tutulup çok kullanıcılı VM testi ya ek VM koşusu ya da bilinen risk kabulü olarak net ayrılmalıdır.
2. **Rootless test stratejisi vs multi-UID VM:** Tek kullanıcı ortamında cross-UID yalnızca birim/VM ayrımıyla tam kanıtlanabilir.
3. **%100 byte/paket özdeşliği kriteri (`TEST-V2-E01` / `POC-05`):** Farklı bağlantılarda TCP sequence numaraları, ephemeral kaynak portları ve paket zamanlaması doğal olarak değişir. *Öneri:* Kabul kriteri "bağlantı yolu, hedef, yapılandırma, ClientHello byte içeriği ve segment bölünmesinin olmaması" şeklinde güncellenmelidir.
4. **`NETLINK_SOCK_DIAG` vs uygulama kimliği (`POC-07`):** Aynı UID altındaki başka sürecin `/proc/net/tcp` üzerinden ephemeral portu bulup bağlanabildiği deneysel kanıtlandı (`same_uid_port_discovered_in_proc_and_accepted = true`). Bu bir bug değil, Linux UID sınırının beklenen sonucudur ve dokümanlarda korunmalıdır.
5. **Discord uyumluluğu:** Mock testler gerçek kapalı kaynaklı Discord istemcisinin ağ yığını dağılımını kanıtlamaz (`VERIFIED SUPPORTED` hiçbir özellik yoktur).
6. **Lab başarısı vs gerçek internet DPI'ı:** Localhost/mock testler gerçek ISP stateful DPI karşısında bypass garantisi vermez.

---

## 3. Architecture Freeze Kapıları (`G1`–`G6`) Değerlendirmesi

| Kapı | Statü | Gerekçe ve Mevcut Kanıt |
| :---: | :---: | :--- |
| **`G1`** (MVP kapsam tutarlılığı) | **`SATISFIED`** | Kapsam belgeleri tutarlı (`TEST-V2-E01` paket-özdeşliği kriteri için küçük revizyon önerisi var). |
| **`G2`** (Güvenlik sınırları açıklığı) | **`SATISFIED`** | `POC-06` (SSRF/rebinding) ve `POC-07` (cross-UID vs same-UID sınırı) belgelenen modelle birebir örtüştü. |
| **`G3`** (Kritik mimari varsayımlar) | **`PARTIALLY SATISFIED`** | `9` PoC `PASS`, ancak Rust/Tokio (`POC-13`), `systemd-run`/`cgroup.events` (`POC-01/03`), `unshare` (`POC-05/17`), multi-UID VM (`POC-07`) ve Discord/Electron (`POC-02/09`) tamamlanmadı. |
| **`G4`** (Test edilebilirlik) | **`PARTIALLY SATISFIED`** | Otomatik PoC runner çalıştı; ancak `TEST-V2-E01` kriteri düzeltilmeli ve `userns` gereksinimi CI runner'a göre netleştirilmelidir. |
| **`G5`** (MVP blokajları & ürün kararları) | **`NOT SATISFIED`** | **Deneysel olmayan ürün kararı:** `OQ-08` (lisans: `MIT OR Apache-2.0` vs `GPL-3.0-or-later`) hâlâ açık; ayrıca `OQ-02`, `OQ-11`, `OQ-12`, `OQ-13`, `OQ-V2-16..18` açık. |
| **`G6`** (Kalan risklerin kabulü) | **`PARTIALLY SATISFIED`** | Riskler deneysel olarak teyit edildi; final Freeze sign-off'u `G3` ve `G5` sonrası yapılmalıdır. |

### Freeze Readiness Kararı: **`NO-GO`**
Mevcut kanıtlarla **Architecture Freeze aşamasına henüz geçilemez**:
1. Bu sandbox içinde `rustc`/`cargo`, `systemd --user` bus, `unshare userns` ve çok kullanıcılı VM eksikliği nedeniyle `POC-01`, `02`, `03`, `05`, `07`, `09`, `13`, `17` kısmi veya blokeli kalmıştır.
2. `OQ-08` açık kaynak lisansı proje sahibi tarafından henüz seçilmemiştir.
3. Önerilen sonraki adım: `rustc`/`systemd --user`/`userns` aktif gerçek Arch Linux hostunda (ve multi-UID VM'de) kalan PoC doğrulamalarını ve `OQ-08` kararını tamamlamaktır.
