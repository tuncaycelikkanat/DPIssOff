# DPIssOff — Denetim İyileştirme ve Denetimin Denetimi (`AUDIT_REMEDIATION`)

Bu belge; `audit/` altındaki bağımsız teknik denetim raporunu (`FINDINGS.md`, `REMEDIATION_PLAN.md`, `FINAL_VERDICT.md`), bu denetimin kendi teknik boşluklarını (§1) ve tüm 14 bulgu ile 14 `REM-*` görevinin Architecture V2 içindeki kesin kararlarını kayıt altına alır.

> [!IMPORTANT]
> Bu aşamada hiçbir düzeltme henüz kodla uygulanmamıştır. Bu nedenle **hiçbir bulgu `RESOLVED` olarak işaretlenmemiştir**. Mevcut statüler `SPECIFIED IN V2`, `PENDING POC` veya `DEFERRED TO PHASE 7` olarak tutulur.

---

## 1. Denetimin Denetimi (Bağımsız Teknik Sorgulama)

Önceki denetim raporu (`audit/`) birçok gerçek çelişkiyi yakalamış olsa da, bazı önerileri aşırı kesin veya kapsamı aşan genellemeler içermektedir. Aşağıda 6 kritik alan yeniden değerlendirilmiştir.

### 1.1 UID Doğrulaması Uygulama Kimliği Değildir

Antigravity denetimi, loopback SOCKS5 dinleyicisinde `NETLINK_SOCK_DIAG` ile peer UID doğrulaması (`idiag_uid == geteuid()`) önermiştir (`SEC-001`, `EXP-01`). Bu önerinin teknik sınırları V2'de kesin biçimde ayrıştırılmıştır:

- **`NETLINK_SOCK_DIAG` yalnızca kullanıcı düzeyi (UID) kontrolüdür (`VERIFIED BY SOURCE` — `net/ipv4/inet_diag.c`, `sk_uid(sk)`).** Aynı Linux kullanıcısı (`UID 1000`) altında çalışan Discord, Firefox, Steam, `curl` veya yetkisiz bir tarayıcı eklentisi aynı `UID` değerini taşır.
- **`EXP-01` deneyi (`audit/TEST_RESULTS.md`) yalnızca aynı süreç ve aynı `UID=1000` içindeki bir TCP bağlantısında `idiag_uid=1000` okunduğunu göstermiştir (`PARTIALLY VERIFIED`).** Bu deneyden ne cross-user (`UID 1001 -> UID 1000`) ne de aynı kullanıcı içi uygulama kimliği doğrulaması garantisi çıkarılamaz.
- **Ephemeral port (`127.0.0.1:0`) kimlik doğrulama mekanizması değildir:** Aynı kullanıcı altındaki herhangi bir süreç `/proc/net/tcp`, `ss`, `NETLINK_SOCK_DIAG` veya `/proc/<pid>/cmdline` üzerinden açık loopback portu keşfedip bağlanabilir.
- **Loopback üzerinde dinlemek tek başına güvenlik sınırı değildir:** Yerel servislere pivot (SSRF) riski nedeniyle destination IP ve port politikası (`REQ-V2-S03`) zorunludur.

**MVP (`v0.1`) Garanti Ayrımı (5 Garanti):**

| # | Garanti İfadesi | MVP V2 Durumu | Kanıt / Gerekçe |
| :-: | :--- | :--- | :--- |
| 1 | **Seçilmeyen uygulamaların ağ ayarlarının değiştirilmemesi** | **SAĞLANIR** (`REQ-V2-I01`) | Sistem proxy/DNS/firewall değiştirilmez; `ALL_PROXY`/`HTTPS_PROXY` env enjekte edilmez. |
| 2 | **Seçilen uygulamanın desteklenen bağlantılarının işlenmesi** | **KOŞULLU SAĞLANIR** (`REQ-V2-F02`, `REQ-V2-F07`) | Yalnızca `--proxy-server` flag'ini onurlandıran Chromium/Electron TCP akışları kapsanır; gerçek kapsam `POC-02` ile doğrulanacaktır. |
| 3 | **Diğer kullanıcıların proxy erişiminin engellenmesi** | **TASARIMDA SAĞLANIR, VM DOĞRULAMASI BEKLER** (`REQ-V2-S02`, `REQ-V2-I02`) | `NETLINK_SOCK_DIAG` (`idiag_uid == geteuid()`) + fail-closed politikası (`PARTIALLY VERIFIED`, çok kullanıcılı `POC-07` gerekir). |
| 4 | **Aynı kullanıcıya ait diğer süreçlerin proxy erişiminin engellenmesi** | **SAĞLANAMAZ (KAPSAM DIŞI)** | Linux UID güven sınırı içinde aynı UID süreçleri loopback portu görüp bağlanabilir; `sock_diag` bunu engellemez. |
| 5 | **Seçilen uygulamanın bütün ağ trafiğinin kapsanması** | **SAĞLANAMAZ (MVP SINIRI)** | Node.js core modülleri, harici updater'lar, UDP medya ve sistem DNS (`nss-resolve`) `--proxy-server` dışında kalabilir (`THEORETICAL`, `POC-02`/`POC-09`). |

### 1.2 TCP Stream ve Paket Sınırları

Denetimdeki `EXP-03` deneyi, `TCP_NODELAY=1` açıkken bile iki ayrı `write()` çağrısının (`"HELLO"`, `"WORLD"`) loopback `recv()` tarafında tek çağrıda (`'HELLOWORLD'`) okunabildiğini göstermiştir (`VERIFIED BY EXPERIMENT` — yalnızca alıcı/stream birleşimi için). Ancak bu deney **ağ üzerinde kaç TCP segmenti gönderildiğinin kanıtı değildir**:

- **Application write boundaries:** Uygulamanın `write()` / `send()` çağrıları yalnızca kernel soket gönderme tamponuna veri kopyalar (`VERIFIED BY SOURCE` — `tcp(7)`).
- **TCP stream semantics:** TCP mesaj sınırı taşımayan bayt akışıdır; alıcı `recv()` tek `write()`'ı bölebilir veya birden fazla segmenti birleştirebilir.
- **TCP segment boundaries (wire-level):** Ağ arayüzünden çıkan gerçek TCP segmentleri `tcp_write_xmit()`, Nagle, tail coalescing, MSS/PMTU ve zamanlamaya bağlıdır; yalnızca `veth`/`NIC` üzerinde `tcpdump` yakalamasıyla (`POC-17`) gözlemlenebilir.
- **TLS record boundaries (`RFC 8446` §5.1):** `tlsrec` tekniği bayt akışı içine birden fazla `TLSPlaintext` (`0x16`) başlığı yerleştirir; bu uygulama düzeyi bayt çerçevelemesi olduğundan kernel segmentleri birleştirse bile korunur (`VERIFIED BY SOURCE`).
- **Receiver buffering:** Alıcı soketin `recv()` zamanlaması (ör. `EXP-03`'teki `20 ms` bekleme) ayrı gelen segmentleri tek userspace okumada birleştirir; bu nedenle alıcı `recv()` sayısı wire segment sayısını ölçemez.
- **Kernel offload (TSO/GSO/GRO):** NIC donanım/yazılım offload katmanı küçük segmentleri birleştirebilir veya büyük yazmaları MSS parçalarına bölebilir (`VERIFIED BY SOURCE`).

*V2 Kararı:* `split` stratejisi wire segmentasyonu kesinliği garanti etmeyen ikincil/tamamlayıcı bir stream adımı olarak belgelenir; gerçek wire davranışı `POC-17` (`veth` + `tcpdump`) ile ölçülmeden başarılı kabul edilmez. `TCP_MAXSEG` (`mss`) kalıcı hız düşüşü nedeniyle `MUST` olmaktan çıkarılıp `COULD` seviyesine indirilmiştir.

### 1.3 Saf Rust Netlink Zorunlu Değildir

Denetim, `libnftables` C FFI yerine saf Rust netlink (`NETLINK_NETFILTER`) kullanımını P0 zorunluluğu ilan etmiştir (`ARCH-002`, `REM-004`). V2'nin bağımsız değerlendirmesi:

- **Lisans tespiti doğrudur (`VERIFIED BY SOURCE`):** Netfilter `COPYING` dosyası `nftables` / `libnftables` için açıkça **`GPL-2.0-only`** ("or any later version" yok) belirtir; `GPL-3.0-or-later` ve `Apache-2.0` ile uyumsuzdur.
- **Ancak "saf Rust netlink otomatik olarak daha güvenli ve sürdürülebilirdir" çıkarımı abartılıdır:**
  - `NETLINK_NETFILTER` / `nfnetlink` batch + `nft_expr` (özellikle `socket cgroupv2`, `nat redirect`, `reject`, `set` interval elemanları) netlink attribute ikili kodlaması karmaşıktır ve kernel ABI'siyle birebir uyumlu bakım ister.
  - Rust ekosistemindeki saf Rust `nftables` crate'lerinin (`rustables` vb.) olgunluğu ve bakım sürekliliği sınırlıdır (`ASSUMPTION`); ham `AF_NETLINK` attribute parser/serializer yazmak da ciddi geliştirme ve test maliyeti doğurur.
  - Buna karşın helper süreci ayrı bir TCB olduğu için `nft` C FFI (`GPL-2.0-only` uyumlu bir dağıtım sınırı veya ayrı süreç sınırı) vs saf Rust netlink kıyası **Faz 7'de (A2 helper aşamasında)** yapılmalıdır.
- **MVP Ön Koşulu Değildir:** Architecture V2 MVP'de (`v0.1`) `dpissoff-helper`, `nftables` ve netfilter kural yönetimi **bulunmaz**. Dolayısıyla netlink kütüphanesi seçimi Faz 0/MVP blokajı değildir (`ADR-V2-002`, `ADR-V2-008`).

### 1.4 Firewall `flags owner` Problemi (`COMPAT-001`)

Denetim, `table inet dpissoff { flags owner }` kullanımının `nft flush ruleset` ve `sudo nft delete table` komutlarını `EPERM` ile kırdığını belirtmiştir:

- **Kernel/nftables mekanizması birincil kaynakla doğrulanmıştır (`VERIFIED BY SOURCE`):** Linux `net/netfilter/nf_tables_api.c` (`NFT_TABLE_F_OWNER`, `nlportid` kontrolü) ve `firewalld` `NftablesTableOwner` belgeleri, `owner` bayraklı tabloların sahip netlink soketi dışında (root dahil) değiştirilmesini/silinmesini `EPERM` ile reddettiğini doğrular.
- **Deneysel doğrulama eksiktir (`NOT VERIFIED BY EXPERIMENT`):** `EXP-04` ortamında `CAP_NET_ADMIN` ve `unshare` kapalı olduğu için bu davranış VM üzerinde henüz çalıştırılarak test edilmemiştir.
- **V2 Kararı:** `COMPAT-001` teknik bulgusu geçerlidir, ancak MVP'de hiçbir firewall/nftables değişikliği yapılmayacağı için bu konunun çözümü (`flags owner` kaldırma + `ExecStopPost` veya izole tablo yaşam döngüsü) **Faz 7 (Future Architecture)** tasarımına ertelenmiştir.

### 1.5 UDP ve Discord Uyumluluğu (`COMPAT-002`)

- TCP/SOCKS5 proxy desteği ile tam Discord uyumluluğu **eş anlamlı değildir**.
- Discord'un sesli görüşme, görüntülü görüşme ve ekran paylaşımı bileşenlerinin UDP (`STUN`/`DTLS-SRTP`/`RTP`) davranışı ve hedef ISP'nin UDP engelleme durumu henüz ölçülmemiştir (`UNKNOWN`).
- Stream düzeyi TCP proxy (`v0.1`) UDP medya akışlarını yakalayamaz ve değiştiremez.
- V2'de UDP/NFQUEUE (`A3`) erken MVP'ye zorla sokulmaz; bunun yerine [DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md) içinde her özellik ayrı statüyle (hiçbiri `VERIFIED SUPPORTED` olmadan) dürüstçe tanımlanır ve README/pazarlama dilinde "tam Discord desteği" iddiası **yasaklanır**.

### 1.6 P0 Kapsamının Daraltılması (Daemonsuz MVP Kararı)

İlk denetimin `REMEDIATION_PLAN.md` belgesi `REM-014` (daemonsuz MVP değerlendirmesi) görevini `P3` sonrasına koyarken, `P0` içine `REM-004` (`libnftables` vs saf Rust netlink) ve `REM-005` (`flags owner` vs `flush ruleset`) gibi A2 helper konularını sokmuştur. Bu sıralama tutarsızdır:

- Eğer `v0.1` MVP **rootless, daemonsuz ve oturum tabanlı** olacaksa `dpissoff-helper`, `nftables`, `flags owner`, `Global Mode`, `eBPF`, `NFQUEUE`, `dpissoffd.service` ve sistem geneli crash reconciliation MVP'den tamamen çıkarılır.
- Bu nedenle `REM-014` V2'de **Faz 0 erken mimari kararı** yapılmıştır; `REM-004`, `REM-005`, `REM-011`, `REM-012`, `REM-013` ise Faz 7'ye taşınmıştır.

---

## 2. Bütün Denetim Bulgularının Değerlendirilmesi (`ARCH-001`..`DOC-001`)

| Finding ID | Karar | Kısa Gerekçe | Hedef Sürüm |
| :--- | :---: | :--- | :--- |
| `ARCH-001` | **ACCEPT** | Paylaşılan port çoklu profili kırar; oturum başına ephemeral port ile çözülür | `v0.1` (MVP) |
| `COMPAT-001` | **PARTIALLY ACCEPT** | Kernel `EPERM` riski `VERIFIED BY SOURCE`, ancak henüz deneysel ölçülmedi; MVP'de `nft` yok | Faz 7 (`A2`) |
| `SEC-001` | **PARTIALLY ACCEPT** | Loopback `NO AUTH` + SSRF açığı geçerli; ancak `sock_diag` yalnızca cross-UID sınırıdır, app kimliği değildir | `v0.1` (MVP) |
| `SEC-002` | **PARTIALLY ACCEPT** | Helper `CAP_NET_ADMIN` ve TOCTOU riskleri geçerli; saf Rust netlink zorlaması abartılı; helper MVP'de yok | Faz 7 (`A2`) |
| `ARCH-002` | **PARTIALLY ACCEPT** | `libnftables` `GPL-2.0-only` çelişkisi `VERIFIED BY SOURCE`; P0 saf Rust netlink zorunluluğu MVP'de gereksiz | Faz 0 (`ADR-V2-008`) / Faz 7 |
| `PERF-001` | **ACCEPT** | `4096` bağlantı × 2 FD / RAM / Tokio `512` thread çelişkisi matematiksel olarak doğru | `v0.1` (MVP) |
| `ISO-001` | **ACCEPT** | `systemd` scope ağ izolasyonu değildir; `--slice=app.slice` ve wrapper single-instance eksikti | `v0.1` (MVP) |
| `COMPAT-002` | **PARTIALLY ACCEPT** | Ürün beklentisi riski gerçek; çözüm erken `NFQUEUE` değil dürüst kapsam sözleşmesi + `POC-02`/`POC-17` | `v0.1` (MVP kapsam) / Faz 7 (`UDP`) |
| `REL-001` | **ACCEPT** | A1 doğal fail-closed, daemon restart ephemeral portta bozulur; daemonsuz oturum bunu sadeleştirir | `v0.1` (MVP) / Faz 7 (`A2`) |
| `SEC-003` | **ACCEPT** | `PrivateTmp=yes` user unit'te `226/NAMESPACE` verir; MVP'de daemon unit yok, kural Faz 7'de korunur | `v0.1` (kaldırıldı) / Faz 7 |
| `ARCH-003` | **ACCEPT** | 5 crate + always-on daemon + IPC MVP için aşırı mühendislik; 2 crate daemonsuz V2 seçildi | `v0.1` (MVP) |
| `PROTO-001` | **ACCEPT** | `TCP_MAXSEG` kalıcı hız düşüşü, `2s` server-speaks-first donması ve eksik half-close/idle timeout gerçek | `v0.1` (MVP) |
| `TEST-001` | **ACCEPT** | MVP kabul kapısında VM gerektiren testlerin olması tutarsız; MVP kapısı %100 rootless ayrıldı | `v0.1` (MVP) |
| `DOC-001` | **ACCEPT** | Çapraz doküman port/CLI/etiket tutarsızlıkları; V2 tekil kaynak disipliniyle temizlendi | `v0.1` (Faz 0) |

### Detaylı Bulgu Kayıtları

#### `ARCH-001` — Tek Paylaşılan Dinleyici Portu Çoklu Profili Kırar
- **Karar:** `ACCEPT`
- **Teknik Gerekçe:** Statik tek port (`47010`) eşzamanlı oturumlarda hangi profilin `domains` ve `strategies` kurallarının uygulanacağını deterministik ayırt edemez.
- **Mevcut Kanıt:** `CONTRADICTED` (V1 tasarımı içinde `MVP_SPECIFICATION.md:92` vs `REQUIREMENTS.md:57`).
- **Denetim Önerisinin Yeterliliği:** Yeterli — oturum başına ephemeral loopback port (`127.0.0.1:0` / `[::1]:0`) sorunu kökten çözer.
- **V2 Çözümü:** Daemonsuz oturum modeli ile her `dpissoff run` kendi sürecinde izole ephemeral port çifti açar ve profil bağlamını doğrudan bu dinleyiciye bağlar.
- **Etkilenen Gereksinimler & ADR'ler:** `REQ-V2-F03`, `REQ-V2-F04`; `ADR-V2-002`, `ADR-V2-004`.
- **Doğrulama Yöntemi:** `POC-04`, `TEST-V2-E02` — Statü: `SPECIFIED IN V2 / PENDING POC` — **Hedef Sürüm:** `v0.1` (MVP).

#### `COMPAT-001` — `nftables` `flags owner` vs `flush ruleset` (`EPERM`)
- **Karar:** `PARTIALLY ACCEPT`
- **Teknik Gerekçe:** `NFT_TABLE_F_OWNER` tablosuna sahip soket dışında (root dahil) `flush ruleset` veya `delete table` çağrılarının `EPERM` ile reddedildiği doğrudur; ancak MVP'de `nftables` yoktur.
- **Mevcut Kanıt:** `VERIFIED BY SOURCE` (`nf_tables_api.c`, `nft(8)`, `firewalld` `NftablesTableOwner`); VM'de henüz `NOT VERIFIED BY EXPERIMENT`.
- **Denetim Önerisinin Yeterliliği:** `ExecStopPost` + standart tablo önerisi makul ancak P0 olarak sınıflandırılması MVP kapsamı açısından gereksizdir.
- **V2 Çözümü:** MVP'den tüm `nftables`/helper bileşenleri çıkarıldı; `flags owner` vs `ExecStopPost` kararı Faz 7 VM spike'ına ertelendi.
- **Etkilenen Gereksinimler & ADR'ler:** `REQ-V2-S01` (MVP'de firewall değişmez); `ADR-V2-002`.
- **Doğrulama Yöntemi:** Faz 7 VM testi (`systemd reload nftables` + `SIGKILL` kurtarma) — Statü: `DEFERRED TO PHASE 7` — **Hedef Sürüm:** Faz 7 (`A2`).

#### `SEC-001` — Kimliksiz Loopback SOCKS5 ve SSRF Eksikliği
- **Karar:** `PARTIALLY ACCEPT`
- **Teknik Gerekçe:** `NO AUTH` loopback dinleyicisinin başka kullanıcılar tarafından kullanımı ve özel IP'lere (SSRF) açık olması geçerli bir HIGH açıktır. Ancak denetim `NETLINK_SOCK_DIAG`'ı yanlışlıkla uygulama izolasyonu/kimliği gibi konumlandırmaya yaklaşmıştır (§1.1).
- **Mevcut Kanıt:** `VERIFIED BY EXPERIMENT` (`EXP-02`: `AF_INET` `SO_PEERCRED` `pid=0, uid=-1` döner; `EXP-01`: aynı süreçte `idiag_uid=1000` okundu); çoklu kullanıcı reddi `PARTIALLY VERIFIED` (VM/multi-user test yok).
- **Denetim Önerisinin Yeterliliği:** Kısmen yeterli (`NETLINK_SOCK_DIAG` + ephemeral port + SSRF filtresi doğru, ancak `::ffff:0:0/96` IPv4-mapped IPv6 bypass'ı ve DNS rebinding tek-çözümleme şartı denetimde eksikti).
- **V2 Çözümü:** Her bağlantıda `NETLINK_SOCK_DIAG` (`/proc/net/tcp{,6}` fallback, fail-closed) ile `idiag_uid == geteuid()` zorunluluğu + pre/post-DNS tek-çözümleme SSRF & port allowlist filtresi (`REQ-V2-S02`, `REQ-V2-S03`); aynı-UID süreçlerin kapsam dışı olduğunun açık belgelendirilmesi.
- **Etkilenen Gereksinimler & ADR'ler:** `REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-I02`; `ADR-V2-005`.
- **Doğrulama Yöntemi:** `POC-06`, `POC-07`, `TEST-V2-S02`, `TEST-V2-S03` — Statü: `SPECIFIED IN V2 / PENDING POC` — **Hedef Sürüm:** `v0.1` (MVP).

#### `SEC-002` — `dpissoff-helper` `CAP_NET_ADMIN` Etki Alanı ve Port TOCTOU
- **Karar:** `PARTIALLY ACCEPT`
- **Teknik Gerekçe:** `init_net` içinde `CAP_NET_ADMIN` yetkisi tüm routing/netfilter/XFRM alanına dokunabilir; `O_NOFOLLOW` + `fstat` ve port inode takibi gereklidir. Ancak MVP'de helper bulunmadığı için ve saf Rust netlink zorlaması mutlak olmadığından kısmen kabul edilir.
- **Mevcut Kanıt:** `VERIFIED BY SOURCE` (`capabilities(7)`, `openat(2)`).
- **Denetim Önerisinin Yeterliliği:** `O_NOFOLLOW`, `<1024` port reddi ve inode takibi yerinde; C `libnftables` yasağı abartılı.
- **V2 Çözümü:** Helper Faz 7'ye ertelendi; `O_NOFOLLOW` + inode takibi Faz 7 güvenlik ön şartlarına işlendi.
- **Etkilenen Gereksinimler & ADR'ler:** Faz 7 gereksinimleri; `ADR-V2-002`.
- **Doğrulama Yöntemi:** Faz 7 VM güvenlik testleri — Statü: `DEFERRED TO PHASE 7` — **Hedef Sürüm:** Faz 7 (`A2`).

#### `ARCH-002` — `libnftables` `GPL-2.0-only` Lisans Çelişkisi
- **Karar:** `PARTIALLY ACCEPT`
- **Teknik Gerekçe:** `libnftables` gerçekten `GPL-2.0-only`'dir ve `GPL-3.0-or-later` / `Apache-2.0` ile çelişir. Ancak bunun çözümü "MVP öncesinde saf Rust netlink yazmayı zorunlu kılmak" değildir; MVP'de `libnftables` zaten yoktur ve `ADR-V2-008` lisansı bu gerçeği bilerek seçer.
- **Mevcut Kanıt:** `VERIFIED BY SOURCE` (Netfilter `COPYING`, SPDX `GPL-2.0-only`).
- **Denetim Önerisinin Yeterliliği:** Lisans tespiti doğru, P0 saf Rust netlink zorlaması gereksiz derecede katı.
- **V2 Çözümü:** MVP'de `libnftables` bağımlılığı yok; `ADR-V2-008` içinde `MIT OR Apache-2.0` veya `GPL-3.0-or-later` seçilirken Faz 7 helper'ı için `GPL-2.0-only` çelişkisi açık kısıt olarak kaydedilir (Faz 7'de ya saf Rust netlink kullanılır ya da helper uyumlu süreç/lisans modeli değerlendirilir).
- **Etkilenen Gereksinimler & ADR'ler:** `REQ-V2-S08`; `ADR-V2-008`.
- **Doğrulama Yöntemi:** `T-V2-0.3` (`OQ-08` kapanışı) + `T-V2-3.1` (`cargo deny check licenses`) — Statü: `SPECIFIED IN V2 / PENDING DECISION` — **Hedef Sürüm:** Faz 0/2 (`ADR-V2-008`), netlink kararı Faz 7.

#### `PERF-001` — FD, `MemoryMax` ve `TasksMax` Matematiksel Çelişkisi
- **Karar:** `ACCEPT`
- **Teknik Gerekçe:** `4096` bağlantı `≥ 8224` FD (> `8192`) ve `~156–164 MiB` RAM (> `128M`), Tokio varsayılan `512` blocking thread de `256` sınırını aşar. Ayrıca tek uygulama oturumu için `4096` bağlantı hedefi gerçekçi değildir.
- **Mevcut Kanıt:** `CONTRADICTED` (Matematiksel hesap + `VERIFIED BY SOURCE` Tokio `max_blocking_threads=512` ve `copy_bidirectional` 2×8 KiB tampon).
- **Denetim Önerisinin Yeterliliği:** Yeterli — ek olarak handshake tamponu havuzu sınırı (`max_handshakes`) ve `RLIMIT_NOFILE` başlangıç kontrolü de eklenmelidir.
- **V2 Çözümü:** Oturum başına varsayılan `max_connections = 256` (üst sınır `1024`), `max_blocking_threads(16)`, DNS `Semaphore(16)`, handshake tamponunun (`16 KiB`) relay öncesi `drop()` edilmesi, `RLIMIT_NOFILE` uyumluluk denetimi ([ARCHITECTURE.md](./ARCHITECTURE.md)).
- **Etkilenen Gereksinimler & ADR'ler:** `REQ-V2-S06`; `ADR-V2-001`.
- **Doğrulama Yöntemi:** `POC-13`, `TEST-V2-P01..P05`, `TEST-V2-S07` — Statü: `SPECIFIED IN V2 / PENDING POC` — **Hedef Sürüm:** `v0.1` (MVP).

#### `ISO-001` — A1 `systemd` Scope Yanılsaması ve Wrapper/Symlink Kaçışları
- **Karar:** `ACCEPT`
- **Teknik Gerekçe:** `systemd` scope yalnızca süreç grubudur, ağ trafiğini yönlendirmez; `--slice=app.slice` zorunlu geçilmelidir; `/usr/bin/discord` wrapper/symlink olabileceği için salt `/proc/*/exe` taraması çalışan örneği kaçırabilir.
- **Mevcut Kanıt:** `PARTIALLY VERIFIED` (`EXP-04`: 5 seviyeli `app.slice` cgroup doğrulandı; Discord wrapper `UNKNOWN`).
- **Denetim Önerisinin Yeterliliği:** Yeterli.
- **V2 Çözümü:** Dokümanlarda "ağ izolasyonu" yerine "süreç grubu + `--proxy-server` bayrağı" ayrımı netleştirildi; `--slice=app.slice` zorunlu kılındı; single-instance taramasına `canonicalize()`, `cmdline[0]` / wrapper hedefi ve opsiyonel `lockfile` kontrolü eklendi (`REQ-V2-F09`).
- **Etkilenen Gereksinimler & ADR'ler:** `REQ-V2-F09`, `REQ-V2-I01`; `ADR-V2-003`, `ADR-V2-006`.
- **Doğrulama Yöntemi:** `POC-01`, `POC-03`, `POC-05`, `TEST-V2-I05`, `TEST-V2-E03` — Statü: `SPECIFIED IN V2 / PENDING POC` — **Hedef Sürüm:** `v0.1` (MVP).

#### `COMPAT-002` — UDP/Ses Desteğinin Eksikliğinin Discord Ana Senaryosuna Etkisi
- **Karar:** `PARTIALLY ACCEPT`
- **Teknik Gerekçe:** UDP engelliyse TCP proxy ses/görüntüyü çözemez — bu ürün riski gerçektir. Ancak denetimin önerdiği "T0.1 UDP engeli bulursa erken A3 NFQUEUE'ya geç" seçeneği tek geliştirici MVP sürdürülebilirliğini bozar.
- **Mevcut Kanıt:** `UNKNOWN` (Canlı ISP UDP ve Discord stack ölçümü yok).
- **Denetim Önerisinin Yeterliliği:** Risk tespiti doğru; çözüm ürün konumlandırmasını dürüst tutmak olmalıdır.
- **V2 Çözümü:** DPIssOff MVP (`v0.1`) açıkça **TCP/TLS (`HTTP/HTTPS/WSS`) stream desync** aracı olarak konumlandırılır; Discord ses/görüntü/ekran paylaşımı MVP teslim kriterinden ayrılır ve "tam Discord desteği" iddiası yapılmaz ([DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md)). UDP desteği Faz 7 (`A3`) değerlendirmesine bırakılır.
- **Etkilenen Gereksinimler & ADR'ler:** `REQ-V2-F07`; `ADR-V2-004`.
- **Doğrulama Yöntemi:** `POC-02`, `POC-17` — Statü: `SPECIFIED IN V2 / PENDING POC` — **Hedef Sürüm:** `v0.1` (kapsam netliği) / Faz 7 (UDP).

#### `REL-001` — Fail-Open İddiası ile A1 Fail-Closed & Conntrack Gerçeği
- **Karar:** `ACCEPT`
- **Teknik Gerekçe:** A1'de proxy çökerse uygulama bağlantıları kesilir (doğal fail-closed) ve ephemeral portta yeniden başlatma çalışan uygulamayı kurtaramaz; mevcut TCP/conntrack soketleri yeni mekanizmaya taşınamaz.
- **Mevcut Kanıt:** `VERIFIED BY SOURCE` (`cgroup-v2.html`, `sk_cgrp_data`).
- **Denetim Önerisinin Yeterliliği:** Yeterli — daemonsuz oturum modeli (`REM-014`) bu çelişkiyi temizler.
- **V2 Çözümü:** Parser/timeout katmanı **fail-open** (`REQ-V2-F07`), oturum süreci çökmesi ise **doğal fail-closed** olarak dürüstçe tanımlanır; `dpissoff` oturumu sonlandığında yeni başlatılan uygulamalar doğrudan normale döner (`ADR-V2-007`). Global Mode routing loop riski Faz 7'ye ertelendi.
- **Etkilenen Gereksinimler & ADR'ler:** `REQ-V2-F07`, `REQ-V2-F10`, `REQ-V2-I03`; `ADR-V2-007`.
- **Doğrulama Yöntemi:** `POC-14`, `POC-15`, `POC-16`, `TEST-V2-R01..R05` — Statü: `SPECIFIED IN V2 / PENDING POC` — **Hedef Sürüm:** `v0.1` (MVP).

#### `SEC-003` — User Unit'te `PrivateTmp=yes` (`226/NAMESPACE`) Hatası
- **Karar:** `ACCEPT`
- **Teknik Gerekçe:** `systemd --user` birimlerinde `PrivateTmp=yes` mount/user namespace gerektirir ve `unprivileged_userns_clone=0` çekirdeklerde `226/NAMESPACE` ile başarısız olur.
- **Mevcut Kanıt:** `VERIFIED BY SOURCE` (`systemd.exec(5)`).
- **Denetim Önerisinin Yeterliliği:** Yeterli.
- **V2 Çözümü:** V2 MVP'de `dpissoffd.service` user unit'i tamamen kaldırılmıştır; Faz 7'de daemon unit'i eklenirse `PrivateTmp=yes` kesinlikle konulmayacaktır.
- **Etkilenen Gereksinimler & ADR'ler:** `REQ-V2-S01`; `ADR-V2-002`.
- **Doğrulama Yöntemi:** Faz 7'de daemon unit testleri (`kernel.unprivileged_userns_clone=0`) — Statü: `SPECIFIED IN V2 (ELIMINATED IN MVP)` — **Hedef Sürüm:** `v0.1` (elimine) / Faz 7.

#### `ARCH-003` — Erken 5 Crate + Always-On Daemon + IPC Aşırı Mühendisliği
- **Karar:** `ACCEPT`
- **Teknik Gerekçe:** `v0.1` MVP için always-on daemon, `dpissoff-ipc`, `control.sock`, `sessions.json` reconciliation ve 5 crate erken soyutlamadır; tek geliştiricide teslim süresini ve hata yüzeyini büyütür.
- **Mevcut Kanıt:** `ASSUMPTION` (Mimarlık efor/karmaşıklık analizi, V1 `DEVELOPMENT_ROADMAP.md` 24–34 tam gün tahmini).
- **Denetim Önerisinin Yeterliliği:** Çok yerinde — V2 doğrudan 2 crate (`dpissoff-core` + `dpissoff-cli`) daemonsuz modele geçti.
- **V2 Çözümü:** `dpissoffd`, `dpissoff-ipc`, `dpissoff-helper`, `sessions.json` MVP'den çıkarıldı; her `dpissoff run` kendi oturum dinleyicisi ve yaşam döngüsünü yönetir ([ARCHITECTURE.md](./ARCHITECTURE.md), [REPOSITORY_STRUCTURE.md](./REPOSITORY_STRUCTURE.md)).
- **Etkilenen Gereksinimler & ADR'ler:** `REQ-V2-F03`, `REQ-V2-F04`, `REQ-V2-F09`; `ADR-V2-002`.
- **Doğrulama Yöntemi:** `POC-03`, `POC-04`, `TEST-V2-I04` — Statü: `SPECIFIED IN V2` — **Hedef Sürüm:** `v0.1` (MVP).

#### `PROTO-001` — `TCP_MAXSEG`, `2s` Server-Speaks-First Donması ve Half-Close
- **Karar:** `ACCEPT`
- **Teknik Gerekçe:** `TCP_MAXSEG` kalıcı throughput düşürür; yalnızca istemci okuması beklemek server-speaks-first protokolleri `2 s` dondurur; `half_close_timeout` ve `idle_timeout` olmadan FD sızıntısı oluşur.
- **Mevcut Kanıt:** `VERIFIED BY SOURCE` (`tcp(7)`), `PARTIALLY VERIFIED` (`EXP-03` yalnızca loopback birleşimi; wire kanıtı `POC-17`'de).
- **Denetim Önerisinin Yeterliliği:** Yeterli.
- **V2 Çözümü:** `mss` `MUST` -> `COULD` indirildi; ilk okumada `tokio::select!` ile istemci + upstream eşzamanlı dinleme eklendi; `half_close_timeout = 30 s` ve `idle_timeout = 300 s` zorunlu kılındı (`REQ-V2-F07`, `REQ-V2-S06`).
- **Etkilenen Gereksinimler & ADR'ler:** `REQ-V2-F07`, `REQ-V2-S06`; `ADR-V2-004`.
- **Doğrulama Yöntemi:** `POC-10`, `POC-11`, `POC-12`, `POC-17`, `TEST-V2-I02..I03` — Statü: `SPECIFIED IN V2 / PENDING POC` — **Hedef Sürüm:** `v0.1` (MVP).

#### `TEST-001` — MVP Kapısında VM Testleri ve Eksik Güvenlik Testleri
- **Karar:** `ACCEPT`
- **Teknik Gerekçe:** MVP kapısında P4'e ait VM testlerinin bulunması (`TEST-E-ISO-06`, `TEST-S-01`, `TEST-S-05`) ve SSRF testlerinin eksikliği teslim kapısını kilitlemekteydi.
- **Mevcut Kanıt:** `CONTRADICTED` (V1 `MVP_SPECIFICATION.md` vs `TEST_STRATEGY.md` vs `EXP-04` sandbox `unshare` hatası).
- **Denetim Önerisinin Yeterliliği:** Yeterli.
- **V2 Çözümü:** MVP test kapısı tamamen rootless (VM'siz) çalışacak biçimde yeniden yapılandırıldı; `TEST-V2-S03` (SSRF + DNS rebinding), `TEST-V2-F04` (`socks5_request` fuzzing) eklendi; çok kullanıcılı VM testleri ayrı ek kapı ve Faz 7 kapsamına alındı ([TEST_STRATEGY.md](./TEST_STRATEGY.md)).
- **Etkilenen Gereksinimler & ADR'ler:** `REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-I02`, `REQ-V2-I03`.
- **Doğrulama Yöntemi:** `TEST_STRATEGY.md` kapı denetimi + CI koşusu — Statü: `SPECIFIED IN V2` — **Hedef Sürüm:** `v0.1` (MVP).

#### `DOC-001` — Çapraz Doküman Tutarsızlıkları
- **Karar:** `ACCEPT`
- **Teknik Gerekçe:** `listen_v4` çelişkisi, var olmayan `doctor --cleanup` komutu, standart dışı kanıt etiketleri ve `zbus` gereksizliği doküman bütünlüğünü bozuyordu.
- **Mevcut Kanıt:** `CONTRADICTED` (V1 dokümanları arası tutarsızlık).
- **Denetim Önerisinin Yeterliliği:** Yeterli.
- **V2 Çözümü:** `docs/` içinde her kavram tek kanonik dosyada tutuldu; `zbus` çıkarıldı; 7 kanıt etiketi sıkılaştırıldı; CLI komutları ve port modeli senkronize edildi.
- **Etkilenen Gereksinimler & ADR'ler:** `REQ-V2-F11`, `REQ-V2-S07`; tüm V2 dokümanları.
- **Doğrulama Yöntemi:** Çapraz link ve tutarlılık kontrolü — Statü: `SPECIFIED IN V2` — **Hedef Sürüm:** Faz 0.

---

## 3. Tüm `REM-001..REM-014` Düzeltme Görevlerinin Değerlendirmesi

| Eski Görev | İlgili Bulgu(lar) | V2 Kararı | V2 Karşılığı / Gerekçe |
| :--- | :--- | :--- | :--- |
| `REM-001` | `COMPAT-002`, `ISO-01` | **MODIFIED** | Canlı ISP ölçümü zorunlu P0 blokajı olmaktan çıkarıldı; yerine kontrollü yerel/opsiyonel saha PoC'ları (`POC-02`, `POC-17`) ve dürüst TCP-only Discord sözleşmesi konuldu. |
| `REM-002` | `ARCH-001`, `DOC-001` | **ADOPTED** | Oturum başına ephemeral port (`127.0.0.1:0` / `[::1]:0`) V2 oturum modelinin temeli oldu (`T-V2-3.5`). |
| `REM-003` | `SEC-001` | **ADOPTED & STRENGTHENED** | `NETLINK_SOCK_DIAG` + pre/post-DNS tek çözümleme + `::ffff:0:0/96` unwrap + port allowlist eklendi; `sock_diag` sınırının yalnız cross-UID olduğu netleştirildi (`T-V2-3.5`, `T-V2-3.6`). |
| `REM-004` | `ARCH-002`, `SEC-002` | **DEFERRED (Kısmen)** | `libnftables` `GPL-2.0-only` bilgisi `ADR-V2-008`'e işlendi; P0 saf Rust netlink şartı kaldırılıp Faz 7'ye (`T-V2-7.1`) ertelendi. |
| `REM-005` | `COMPAT-001`, `SEC-002` | **DEFERRED** | MVP'de `nftables` yok; `flags owner` vs `ExecStopPost` kararı Faz 7'ye (`T-V2-7.1`) ertelendi. |
| `REM-006` | `ISO-001` | **ADOPTED** | `--slice=app.slice`, wrapper/symlink `canonicalize()` single-instance ve dürüst A1 scope tanımı eklendi (`T-V2-4.1`, `T-V2-4.2`). |
| `REM-007` | `TEST-001` | **ADOPTED** | MVP test kapısı tamamen rootless yapıldı; `TEST-V2-S03` (SSRF) ve `TEST-V2-F04` (`socks5`) eklendi (`T-V2-5.1..5.4`). |
| `REM-008` | `PROTO-001` | **ADOPTED** | `mss` `COULD` oldu; `tokio::select!` server-speaks-first, `half_close_timeout=30s`, `idle_timeout=300s` eklendi (`T-V2-3.6`). |
| `REM-009` | `PERF-001` | **ADOPTED & SCALED** | Gerçekçi oturum kotası (`256` varsayılan / `1024` tavan), `RLIMIT_NOFILE` guard, `max_blocking_threads(16)`, DNS `Semaphore(16)` tanımlandı (`T-V2-3.5`, `T-V2-5.5`). |
| `REM-010` | `SEC-003`, `DOC-001` | **ADOPTED** | Daemon user unit kaldırıldı (`SEC-003` elimine); doküman tutarsızlıkları V2'de giderildi. |
| `REM-011` | `SEC-002` | **DEFERRED** | Helper `O_NOFOLLOW`/inode koruması Faz 7'ye (`T-V2-7.2`) taşındı. |
| `REM-012` | `REL-001` | **SPLIT** | Fail-open/fail-closed netliği V2 MVP'ye alındı (`ADR-V2-007`); helper IPC timeout & Global Mode loop koruması Faz 7'ye (`T-V2-7.3`) taşındı. |
| `REM-013` | `COMPAT-001`, `SEC-002` | **DEFERRED** | VM firewall/systemd uyumluluk paketi Faz 7'ye (`T-V2-7.4`) taşındı. |
| `REM-014` | `ARCH-003`, `ARCH-001`, `REL-001` | **PROMOTED TO PHASE 0** | Daemonsuz 2-crate mimari `P3` opsiyonundan **Faz 0 ana V2 mimarisine** yükseltildi (`ADR-V2-002`). |

---

## 4. Karşılaştırmalı Mimari Değerlendirme (3 Tasarım)

*Uyarı:* Aşağıdaki puanlar deneysel benchmark çıktısı veya objektif ölçüm değildir; yalnızca mimari olgunluk, tutarlılık ve doğrulanabilirlik açısından **gerekçeli mühendislik değerlendirmesidir**.

| Kategori | Maksimum | 1. İlk Claude Tasarımı | 2. Antigravity Bağımsız Önerisi | 3. DPIssOff Architecture V2 |
| :--- | :---: | :---: | :---: | :---: |
| **Teknik doğruluk** | 15 | 7 | 12 | **13** |
| **Güvenlik** | 20 | 10 | 15 | **16** |
| **Uygulama izolasyonu** | 20 | 10 | 14 | **14** |
| **Protokol uyumluluğu** | 10 | 5 | 7 | **7** |
| **Reliability** | 10 | 5 | 7 | **8** |
| **Performans tasarımı** | 5 | 2 | 4 | **4** |
| **Test edilebilirlik** | 10 | 6 | 7 | **9** |
| **Sürdürülebilirlik** | 10 | 6 | 8 | **9** |
| **TOPLAM** | **100** | **51 / 100** | **74 / 100** | **80 / 100** |

*Not:* V1 ve Antigravity puanları bu tabloda aynı sıkı rubrikle (özellikle V1'deki `ARCH-001`/`COMPAT-001` ve Antigravity'deki `EXP-01`/`EXP-03` aşırı genellemeleri ve `P0` saf Rust netlink dayatması düşülerek) yeniden kalibre edilmiştir.

### DPIssOff Architecture V2'nin Kaybettiği 20 Puanın Dürüst Gerekçeleri

V2 tasarımına 95–100 puan verilmemesinin somut teknik nedenleri:
1. **Teknik doğruluk (−2):** `POC-01..17` henüz çalıştırılmamıştır; Arch `/usr/bin/discord` wrapper davranışı ve `NETLINK_SOCK_DIAG` çoklu kullanıcı davranışı hâlâ doğrulanmayı beklemektedir.
2. **Güvenlik (−4):** Aynı Linux UID'si altında çalışan kötü niyetli süreçlerin loopback ephemeral SOCKS5 portunu keşfedip kullanması Linux UID modeli gereği engellenemez (`OUT OF SCOPE`); ayrıca `sock_diag` çoklu kullanıcı reddi VM üzerinde henüz test edilmemiştir.
3. **Uygulama izolasyonu (−6):** MVP A1 yalnızca `--proxy-server` flag'ini onurlandıran Chromium/Electron TCP akışlarını yakalar; Node.js core modülleri, harici updater'lar, proxy-flag'siz uygulamalar (Firefox) ve `systemd-resolved` DNS sorguları kapsam dışındadır (`A2` Faz 7'ye ertelendiği için).
4. **Protokol uyumluluğu (−3):** Discord UDP ses/görüntü/ekran paylaşımı desteklenmez; `split` wire segmentasyonu ve gerçek ISP DPI başarısı henüz ölçülmemiştir (`UNKNOWN`).
5. **Reliability (−2):** MVP oturumu çökerse çalışan uygulama **doğal fail-closed** durumuna düşer (ephemeral port nedeniyle kullanıcı uygulamayı yeniden başlatmalıdır); canlı oturum taşıması yoktur.
6. **Performans tasarımı (−1):** Matematiksel kaynak modeli tutarlıdır, ancak henüz gerçek kod üzerinde benchmark (`TEST-V2-P01..P05`) ölçümü yapılmamıştır (`THEORETICAL` / `ASSUMPTION`).
7. **Test edilebilirlik (−1):** Çok kullanıcılı `UID 1000 vs 1001` testi ve `userns` (`unshare`) kapalı ortamlarda E2E lab koşumu ek kurulum gerektirir.
8. **Sürdürülebilirlik (−1):** Gelecekte daemon/helper/GUI (`Faz 7`) eklenmek istendiğinde oturum yönetim katmanının genişletilmesi gerekecektir (kabul edilmiş YAGNI ödünü).
