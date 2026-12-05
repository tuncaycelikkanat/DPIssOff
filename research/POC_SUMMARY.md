# DPIssOff — Phase 1 & 1B PoC Sonuç Özeti ve Freeze Değerlendirmesi (`POC_SUMMARY`)

Bu belge `docs/POC_PLAN.md` içindeki 17 PoC deneyinin (`POC-01`..`POC-17`) Faz 1 + Faz 1B çalıştırma sonuçlarını, Rust `std` benchmark ölçümlerini, gerçek Arch host çalıştırıcısı durumunu ve `docs/ARCHITECTURE_FREEZE.md` kapılarının hazırlık durumunu özetler.

**Mevcut Sandbox İçi Toplam Durum (17 PoC):** **`9 PASS`**, **`7 PARTIAL`**, **`0 FAIL`**, **`1 BLOCKED`**, **`0 NOT RUN`**.  
*(Ayrıntılı Faz 1B analizi ve gerçek host komutları için bkz. [PHASE_1B_RESULTS.md](./PHASE_1B_RESULTS.md).)*

---

## 1. Merkezi PoC Sonuç Tablosu (Faz 1 + Faz 1B Sandbox)

| PoC ID | Requirement | Result | Evidence | Limitations | Architecture Impact |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **`POC-01`** | `REQ-V2-F02`, `F09`, `S05` | **`PARTIAL`** | [launcher_lifecycle.json](./results/launcher_lifecycle.json) & [systemd_scope_poc.json](./results/systemd_scope_poc.json): Shell metakarakterli `argv` bozulmadı; `ALL_PROXY` sızmadı; `canonicalize`+`lockfile` tek-örnek `exit 6` verdi. | Sandbox'ta user D-Bus yok (`systemd-run` `rc=1`); `/usr/bin/discord` kurulu değil. Host script'i hazır (`systemd_scope_poc.py`). | Gerçek hostta `./research/run_phase1b.sh` ile `systemd-run --slice=app.slice` doğrulanmalıdır. |
| **`POC-02`** | `REQ-V2-F02`, `I01` | **`PARTIAL`** | [proxy_isolation.json](./results/proxy_isolation.json) & [chromium_proxy_poc.json](./results/chromium_proxy_poc.json): Sentetik Chromium TCP SOCKS5'e girdi (`SNI=gateway.discord.gg`); Node/UDP mock'ları doğrudan çıktı. | Sandbox'ta gerçek Chromium (`rc=-5`, userns sandbox kısıtı) açılamadı; Discord/Electron kurulu değil. | Gerçek hostta `chromium_proxy_poc.py` ile Chromium `--proxy-server` doğrulanacaktır. |
| **`POC-03`** | `REQ-V2-F09`, `I03` | **`PARTIAL`** | [launcher_lifecycle.json](./results/launcher_lifecycle.json): `os.pidfd_open` ebeveyn/alt süreç çıkışını yakaladı; alt süreç ebeveynden sonra yaşadı; `start_time` okundu. | Sandbox'ta `systemd` user `cgroup.events` (`populated=0`) `BLOCKED`. | Host üzerinde `systemd_scope_poc.py` ile doğrulanacaktır. |
| **`POC-04`** | `REQ-V2-F03`, `F04` | **`PASS`** | [proxy_isolation.json](./results/proxy_isolation.json): İki oturum ayrı `:0` portlar açtı; profil bağlamı karışmadı; `max_connections` kotası uygulandı; `BIND`/`UDP ASSOCIATE` `0x07` döndü; A kapanınca C çalıştı. | Python `asyncio` test proxy'si kullanıldı. | Daemonsuz oturum başına ephemeral port modeli `ARCH-001`'i çözdüğünü doğruladı. |
| **`POC-05`** | `REQ-V2-I01` | **`PARTIAL`** | [proxy_isolation.json](./results/proxy_isolation.json) & [netns_lab_poc.json](./results/netns_lab_poc.json): Seçilmeyen App B doğrudan bağlandı ve App A kapanışından etkilenmedi. | Sandbox `unshare` seccomp engelli (`Function not implemented`). | Gerçek hostta `netns_lab_poc.py` ile izole `netns` doğrulaması yapılacaktır. |
| **`POC-06`** | `REQ-V2-S03` | **`PASS`** | [security_access.json](./results/security_access.json): Tüm özel/loopback/`::ffff:`/izin-dışı port ve DNS rebinding hedefleri `0x02` aldı; `flip-rebind` resolver'ı yalnız `1` kez çağrıldı; bozuk SOCKS5 çökertmedi. | Mock resolver ve localhost hedefleri kullanıldı. | `::ffff:0:0/96` unwrap + tek-çözümleme DNS rebinding koruması sağlamdır. |
| **`POC-07`** | `REQ-V2-S02`, `I02` | **`PARTIAL`** | [security_access.json](./results/security_access.json): Gerçek `NETLINK_SOCK_DIAG` (`127.0.0.1` ve `::1` için `uid=1000`) ve `/proc/net/tcp{,6}` çalıştı; lookup hatası fail-closed düştü; **aynı-UID süreci `/proc/net/tcp` ile portu bulup bağlandı (`0500`)**. | Tek `UID=1000` ortamı; `UID 1001 -> UID 1000` ve `hidepid=2` VM gerektirir. | `inet_diag` `INET_DIAG_NOCOOKIE (0xFFFFFFFFFFFFFFFF)` ister. Aynı-UID sınırının devam ettiği deneysel kanıtlandı. |
| **`POC-08`** | `REQ-V2-F05` | **`PASS`** | [ipv4_ipv6_dns.json](./results/ipv4_ipv6_dns.json): `127.0.0.1:0` ve `[::1]:0` dual-stack (`v4->v4`, `v4->v6`, `v6->v6`, `v6->v4`, `ATYP 0x03/04`) ve `::ffff:` kanonikleştirme geçti. | Loopback arayüzü ile sınırlı. | IPv4 ve IPv6 eşdeğer mimari desteklendi. |
| **`POC-09`** | `REQ-V2-F08` | **`PARTIAL`** | [ipv4_ipv6_dns.json](./results/ipv4_ipv6_dns.json) & [chromium_proxy_poc.json](./results/chromium_proxy_poc.json): Mock DNS başarı, `0x04` hata/timeout, multi-IP zehirli IP reddi (`0x02`) geçti. | Sandbox'ta gerçek Chromium başlatılamadı (`rc=-5`); Electron kurulu değil. | Hostta `chromium_proxy_poc.py` ile Chromium `ATYP 0x03` delegasyonu doğrulanacaktır. |
| **`POC-10`** | `REQ-V2-F07`, `S06` | **`PASS`** | [tcp_protocol.json](./results/tcp_protocol.json): İstemci `write_eof()` sonrası `4096B` yanıt kayıpsız geldi; askıda half-close `351.9 ms`'de temizlendi; `0` FD sızıntısı (`11 -> 11`). | Ölçeklenmiş test timeout (`0.35s`) kullanıldı. | `half_close_timeout` ve task toplama tasarımı doğrulandı. |
| **`POC-11`** | `REQ-V2-F07` | **`PASS`** | [tcp_protocol.json](./results/tcp_protocol.json): Server-speaks-first banner `0.06 ms`'de ulaştı (`2000 ms` beklenmedi). | Loopback mock sunucu. | `tokio::select!` ilk okuma tasarımı `PROTO-001` donmasını çözdü. |
| **`POC-12`** | `REQ-V2-S06`, `F07` | **`PASS`** | [tcp_protocol.json](./results/tcp_protocol.json): Handshake/idle timeout, upstream refused (`0x05`), partial R/W, `256 KiB` backpressure, `RST` ve `0` FD sızıntısı doğrulandı. | Ölçeklenmiş kısa timeout değerleri kullanıldı. | Async bekleme task'larının temiz toplanması doğrulandı. |
| **`POC-13`** | `REQ-V2-S06` | **`PARTIAL`** | [performance_limits.json](./results/performance_limits.json) & [rust_std_bench.json](./results/rust_std_bench.json): **Rust `std`** (`1.100.1`): `2.44 MiB` idle RSS, `1.49 ms` startup, `0.135 ms` p95 gecikme, `6180.2 Mbps`, ancak thread-per-conn'da `256` bağlantıda `769` thread ve `1542` FD; Python `asyncio`'da birebir `7 + 2×256 = 519` FD. | Çevrimdışı sandbox'ta `tokio` crates.io'dan indirilemedi (`rust_tokio_bench` hostta koşulacak). | `thread-per-connection` modelinin `TasksMax`/`FD` açısından kötü olduğu **deneysel kanıtlandı**; `tokio current_thread` + `max_blocking_threads(16)` gerekliliği pekişti (`OQ-11`). |
| **`POC-14`** | `REQ-V2-F10`, `I03` | **`PASS`** | [launcher_lifecycle.json](./results/launcher_lifecycle.json): `SIGINT` ve `SIGTERM` `~15 ms`'de dinleyiciyi kapattı, `0700`/`0600` ve JSON silinmesi doğrulandı. | `systemd-run` yerine doğrudan alt süreçle test edildi. | Düzenli kapatma yaşam döngüsü sağlamdır. |
| **`POC-15`** | `REQ-V2-F10`, `I03` | **`PASS`** | [launcher_lifecycle.json](./results/launcher_lifecycle.json): `SIGKILL` fail-closed, diğer oturum B sağlıklı, stale/PID-reuse JSON sahte sinyal atmadan budandı. | Yapay PID-reuse JSON kullanıldı. | `start_time` doğrulamalı stale budama doğrulandı. |
| **`POC-16`** | `REQ-V2-F06`, `F07` | **`PASS`** | [tcp_protocol.json](./results/tcp_protocol.json): Sentetik TLS SNI/HTTP Host, `> 16 KiB` sınırı, 200 bozuk girdide `0` istisna, SHA-256 özdeş fail-open relay doğrulandı. | Sentetik girdiler; gerçek ISP DPI kanıtı değil. | Sınırlı `16 KiB` parser + fail-open semantiği doğrulandı. |
| **`POC-17`** | `REQ-V2-F07`, `I01` | **`BLOCKED`** | [tcp_protocol.json](./results/tcp_protocol.json) & [netns_lab_poc.json](./results/netns_lab_poc.json): `unshare --user --map-root-user --net true` → `Function not implemented` (`rc=1`). | Sandbox `userns` seccomp kısıtı. | Host üzerinde `netns_lab_poc.py` ile doğrulanacaktır. |

---

## 2. PoC Planındaki Bilinen Tutarsızlıkların Değerlendirmesi (Revizyon Önerileri)

1. **`TEST-V2-E01` / `POC-05` "%100 byte özdeşliği" kriteri:** TCP sequence numaraları, ephemeral portlar ve zamanlama her çalıştırmada doğal olarak değişir; bu kriter "bağlantı yolu, hedef IP:port, yapılandırma, TLS ClientHello bayt içeriği ve segment bölünmesinin olmaması" şeklinde revize edilmelidir.
2. **Freeze `G3` vs çok kullanıcılı VM (`POC-07`):** `UID 1001 vs UID 1000` + `hidepid=2` tek-kullanıcılı hostta koşulamaz; Freeze kapısında bu madde ayrı VM doğrulama koşulu veya kabul edilmiş test boşluğu olarak ayrılmalıdır.
3. **`NETLINK_SOCK_DIAG` yanlış yorumu:** `POC-07` aynı-UID sürecinin portu bulabildiğini deneysel doğrulamıştır; UID kontrolü kesinlikle uygulama kimliği değildir.

---

## 3. Architecture Freeze Kapıları (`G1`–`G6`) Değerlendirmesi

| Kapı | Statü | Gerekçe |
| :---: | :---: | :--- |
| **`G1`** (MVP kapsam tutarlılığı) | **`SATISFIED`** | Kapsam belgeleri tutarlı (`TEST-V2-E01` kriter revizyon notu kayıtlı). |
| **`G2`** (Güvenlik sınırları açıklığı) | **`SATISFIED`** | `POC-06` ve `POC-07` güvenlik sınırlarını deneysel olarak doğruladı. |
| **`G3`** (Kritik mimari varsayımlar) | **`PARTIALLY SATISFIED`** | `9` `PASS` + Rust `std` benchmark (`2.44 MiB` idle, `0.135 ms` p95); ancak `rust_tokio_bench`, `systemd_scope_poc`, `chromium_proxy_poc` ve `netns_lab_poc` henüz gerçek hostta çalıştırılmadı. |
| **`G4`** (Test edilebilirlik) | **`PARTIALLY SATISFIED`** | Host runner (`run_phase1b.sh`) hazır; `TEST-V2-E01` %100 byte-özdeşlik kriteri güncellenmeli. |
| **`G5`** (MVP blokajları & ürün kararları) | **`NOT SATISFIED`** | **`OQ-08` (MIT lisansı onayı)** ve host PoC'a bağlı `OQ-11`/`OQ-12` açık. |
| **`G6`** (Kalan risklerin kabulü) | **`PARTIALLY SATISFIED`** | Riskler belgeli; son onay `G3` ve `G5` sonrası. |

### Freeze Readiness Kararı: **`NO-GO`**
Mevcut anda Architecture Freeze için **`NO-GO`**: kullanıcı gerçek Arch Linux ortamında `./research/run_phase1b.sh` çalıştırıp sonuçları doğrulamalı ve `OQ-08` (`MIT` önerisi) kararını onaylamalıdır.
