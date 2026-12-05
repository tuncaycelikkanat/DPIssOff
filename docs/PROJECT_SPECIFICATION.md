# DPIssOff — Proje ve Gereksinim Spesifikasyonu (`PROJECT_SPECIFICATION`)

Bu doküman DPIssOff Architecture V2'nin proje kimliğini, değişmez ilkelerini, MVP Kapsam Sözleşmesini ve tüm `MUST` gereksinimlerinin **tek kanonik tanımını** (`REQ-V2-*`) içerir. Diğer tüm `docs/` belgeleri gereksinimleri kopyalamadan bu ID'lere atıf yapar.

---

## 1. Proje Kimliği ve Değişmez İlkeler

- **Proje Adı:** DPIssOff (*"Mind your own packets."*)
- **Tanım:** Application-Selective DPI Circumvention for Linux
- **Repository / CLI:** `dpissoff`
- **Hedef Platform:** Arch Linux (`x86_64`, `systemd`, `cgroup v2`, Wayland/X11)
- **Programlama Dili ve Çalışma Zamanı:** Rust (`stable`, `tokio` `current_thread` + `max_blocking_threads(16)` — `ADR-V2-001` `ACCEPTED`)
- **İlk Arayüz:** CLI (`dpissoff`)
- **İlk Kullanım Senaryosu:** Discord (TCP/TLS bileşenleri — geçici bir "yalnız Discord" yaması değil, profil tabanlı modüler Linux ağ aracı)
- **Dış Sunucu / Telemetri / TLS MITM:** **Yok / Yasak** (`ADR-V2-009`)

### Değişmez İlkeler
1. **Application-first (Seçici Müdahale):** Seçilmeyen hiçbir uygulamanın ağ ayarlarına, DNS'ine veya trafiğine müdahale edilmez.
2. **No MITM & Zero Telemetry (`ADR-V2-009`):** TLS sertifikası üretilmez, şifreli içerik çözülmez, dış sunucuya veri gönderilmez.
3. **Rootless & Non-invasive MVP:** Ana araç root yetkisiyle çalışmaz; sistem firewall, routing, DNS veya kalıcı sistem servisi değiştirmez.
4. **Loopback-only & Bounded Resources:** Tüm yerel dinleyiciler yalnızca loopback (`127.0.0.1` / `::1`) bağlar ve sabit bellek/FD/timeout sınırlarına uyar.
5. **Fail-open Parser & Honest Failures:** Bilinmeyen/bozuk protokol akışları bozulmadan relay edilir; desteklenmeyen senaryolar gizlenmeden kullanıcıya net çıkış koduyla bildirilir.

---

## 2. MVP (`v0.1`) Kapsam Sözleşmesi

Her özellik aşağıdaki 5 statüden birini alır: **`MUST`**, **`SHOULD`**, **`COULD`**, **`DEFERRED`** (Faz 7), **`OUT OF SCOPE`**.

| Özellik / Alan | V2 MVP Statüsü | Kısa Gerekçe ve Sınır |
| :--- | :---: | :--- |
| **Uygulama seçimi** | **MUST** | Açık profil dosyası (`<name>.toml`) üzerinden mutlak ikili yolu ile seçim (`REQ-V2-F01`). |
| **Uygulama launcher** | **MUST** | `dpissoff run <profile>` ile shell'siz `argv` çalıştırma ve `--proxy-server` enjeksiyonu (`REQ-V2-F02`). |
| **Uygulama profilleri** | **MUST** | Profil başına bağımsız `domains`, `strategies`, `ports` ve doğrulama (`REQ-V2-F01`, `REQ-V2-F11`). |
| **Birden fazla eşzamanlı oturum** | **MUST** | Her oturum kendi sürecinde izole ephemeral port çifti açar (`REQ-V2-F04`). |
| **SOCKS5** | **MUST** | `RFC 1928` `NO AUTH` + `CONNECT` (`ATYP 0x01`, `0x03`, `0x04`); `BIND`/`UDP ASSOCIATE` `0x07` reddi (`REQ-V2-F03`). |
| **TCP bağlantıları** | **MUST** | Stream desync (`split`, `tlsrec`), server-speaks-first (`select!`), half-close/idle timeout (`REQ-V2-F06`, `REQ-V2-F07`). |
| **IPv4** | **MUST** | `127.0.0.1:0` dinleyici, SOCKS5 IPv4, `AF_INET` upstream & `sock_diag` (`REQ-V2-F05`). |
| **IPv6** | **MUST** | `[::1]:0` dinleyici (yapılandırılabilir, varsayılan açık), SOCKS5 IPv6, `AF_INET6` upstream & `sock_diag` (`REQ-V2-F05`). |
| **DNS** | **MUST** | Sistem resolver'ına (`getaddrinfo`) delege edilen remote DNS; sistem DNS'ine dokunulmaz (`REQ-V2-F08`). |
| **Alt süreç yönetimi** | **MUST** | `systemd-run --user --scope --slice=app.slice` ile süreç grubu + `pidfd`/`cgroup.events` takibi (`REQ-V2-F09`). |
| **Oturum kapatma** | **MUST** | `SIGTERM`/`SIGINT`/`dpissoff stop` ile temiz sonlandırma ve runtime meta veri silme (`REQ-V2-F10`). |
| **Crash recovery** | **MUST** | Oturum çökmesinde runtime meta verisinin (`sessions/*.json`) bir sonraki `status`/`run`/`stop`'ta PID+starttime ile temizlenmesi (`REQ-V2-F10`). |
| **Kaynak kotaları** | **MUST** | Bağlantı, FD, tampon, `max_blocking_threads`, DNS eşzamanlılık ve timeout sınırları (`REQ-V2-S06`). |
| **Log yönetimi** | **MUST** | `stderr` / `journald` uyumu, gizli veri yasağı, `DEBUG` uyarısı (`REQ-V2-S07`). |
| **Configuration validation** | **MUST** | Katı TOML şeması, mutlak `exec`, port aralığı, bilinmeyen strateji reddi (`REQ-V2-F11`). |
| **Uygulama uyumluluğu (Chromium/Electron)** | **MUST** | `--proxy-server` destekleyen Chromium/Electron TCP akışları (`REQ-V2-F02`; gerçek `Chromium 158` `POC-02`/`POC-09`'da doğrulandı; canlı Discord/Electron doğrulaması Milestone 7'ye ertelendi). *(Proxy-flag'siz/Node kaçakları MVP kapsamı dışındadır.)* |
| **JSON çıktı, `--detach`, `--redact`** | **SHOULD** | `status --json`, `doctor --json`, `run --detach`, `doctor/logs --redact`, TR+EN belgeler. |
| **`mss` (`TCP_MAXSEG`), `profile edit`** | **COULD** | Kalıcı throughput düşüşü riski nedeniyle `mss` varsayılan kapalı opsiyonel strateji; `profile edit`. |
| **UDP (Ses / Video / QUIC desync)** | **DEFERRED** | Faz 7 (`A3` / `NFQUEUE` araştırması); MVP'de UDP akışına dokunulmaz. |
| **GUI (`DPIssOff Desktop`)** | **DEFERRED** | Faz 7 (`v1.0` sonrası); çekirdek motor olgunlaşmadan UI yükü alınmaz. |
| **Always-on Daemon (`dpissoffd`) & IPC** | **DEFERRED** | Faz 7; tekil oturum yönetimi için MVP'de gereksiz karmaşıklık (`ARCH-003`). |
| **Privileged Helper (`nftables` A2)** | **DEFERRED** | Faz 7; Node/updater/Firefox transparent yakalama için `POC-02` sonrası karar. |
| **Global Mode (Per-user opt-in)** | **DEFERRED** | Faz 7 (`v1.0` aday özelliği). |
| **TLS MITM / Telemetri / Live `attach`** | **OUT OF SCOPE** | Kalıcı olarak yasaklı (`ADR-V2-009`, `sk_cgrp_data` çekirdek kısıtı). |
| **Aynı-UID yerel süreç auth** | **OUT OF SCOPE** | Linux UID güven sınırı içinde sağlanamaz (`AUDIT_REMEDIATION.md` §1.1). |

> [!NOTE]
> **Açık Ürün Sınırlaması:** MVP (`v0.1`), seçilmeyen uygulamaların ağ ayarlarını değiştirmemeyi garanti eder (`REQ-V2-I01`), ancak seçilen uygulamanın `--proxy-server` bayrağını yok sayan alt süreçlerini (Node.js core modülleri, harici updater, UDP medya) veya aynı UID altındaki başka yerel süreçlerin loopback portunu keşfetmesini engelleyemez.

---

## 3. Kanonik `MUST` Gereksinimleri (`REQ-V2-*`)

### 3.1 Fonksiyonel Gereksinimler (`REQ-V2-F01`..`REQ-V2-F11`)

| ID | Beklenen Davranış | Sınırlar | Kabul Kriteri | Doğrulama Testi | Başarısızlık Davranışı |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-V2-F01` | Kullanıcı tanımlı `config.toml` ve `profiles/<name>.toml` profilleriyle hedef uygulama seçimi yapılır. | İsim `^[a-z0-9][a-z0-9-]{0,31}$`; `exec` mutlak yol; en fazla `1` aktif oturum/profil (varsayılan). | Geçerli profil yüklenir; eksik/bozuk alanlar reddedilir. | `TEST-V2-U04`, `TEST-V2-I06` | Çıkış kodu `5` ve hatalı alanı gösteren açık mesaj. |
| `REQ-V2-F02` | `dpissoff run <profile>` hedefi doğrudan `argv` ile başlatır; `kind = "chromium"` ise `--proxy-server` ve `--proxy-bypass-list=<-loopback>`/localhost enjekte eder. | Shell yok; env proxy (`ALL_PROXY`) yok; Node/native UDP flag'i dinlemeyebilir. | Hedef süreç `systemd` scope içinde başlar; Chromium trafiği proxy'ye gelir. | `POC-01`, `POC-02`, `TEST-V2-I05`, `TEST-V2-S05` | Scope veya binary başlatılamazsa dinleyici kapanır, çıkış kodu `1` veya `5`. |
| `REQ-V2-F03` | Her `dpissoff run` oturumu kendi sürecinde ephemeral loopback SOCKS5 `CONNECT` dinleyicisi (`127.0.0.1:0` / `[::1]:0`) açar. | Yalnız `NO AUTH` (`0x00`) ve `CONNECT` (`0x01`); `BIND`/`UDP ASSOCIATE` `0x07` döner. | Port `0` ile bind başarılı; `UDP ASSOCIATE` `0x07` alır. | `TEST-V2-I01`, `TEST-V2-F04` | Bind hatasında oturum başlamadan çıkış kodu `1` ile çıkar. |
| `REQ-V2-F04` | Aynı anda birden fazla bağımsız uygulama oturumu (`discord`, `appB`) çakışmasız çalışır. | Her oturum ayrı ephemeral port çifti ve bellek içi profil bağlamı taşır. | Paralel iki profil farklı `domains`/`strategies` politikasını karıştırmaz. | `POC-04`, `TEST-V2-E02` | Profil zaten aktifse çakışan ikinci örnek başlatılmaz (çıkış `6` veya uyarı). |
| `REQ-V2-F05` | IPv4 ve IPv6 eşdeğer çalışır: dual-stack dinleyici, SOCKS5 `ATYP 0x01/0x03/0x04`, `AF_INET`/`AF_INET6` upstream ve `sock_diag`. | Hostta IPv6 loopback yoksa IPv6 dinleyici yapılandırmayla kapatılabilir veya uyarıyla düşülür. | `netns` lab'da IPv4 (`10.200.x`) ve IPv6 (`fd00:x`) bypass geçer. | `POC-08`, `TEST-V2-E04` | Tek aile başarısızsa SOCKS5 uygun hata kodu (`0x04`/`0x05`) döner; diğer aile çalışır. |
| `REQ-V2-F06` | `dpissoff-core` içinde `#![forbid(unsafe_code)]`, I/O'suz TLS `ClientHello`/SNI/ECH, HTTP/1.x `Host` ve SOCKS5 parser'ları çalışır. | Maks. `16 KiB` ilk paket incelemesi; heap taşması ve `unwrap`/`expect` yasak. | Tüm unit ve 4 fuzz hedefinde sıfır panic/OOM. | `POC-16`, `TEST-V2-U01..U03`, `TEST-V2-F01..F04` | Parse hatası üst katmana `FailOpen` kararı döner; süreç asla çökmez. |
| `REQ-V2-F07` | Eşleşen `domains` akışlarına `split` / `tlsrec` uygular; ilk okumada upstream'i de (`tokio::select!`) dinler; `half_close_timeout=30s` ve `idle_timeout=300s` uygular. | Server-speaks-first akışlarda `2 s` beklemez; yalnızca `ClientHello`/HTTP header çerçevelenir. | `dpi-sim` (`stateless`) karşısında bypass; server-first `< 50 ms`; half-close `30 s`'de kapanır. | `POC-10`, `POC-11`, `POC-16`, `POC-17`, `TEST-V2-I02..I03`, `TEST-V2-E01` | Parse hatası veya `2 s` peek timeout'ta okunan ham byte'lar değiştirilmeden relay edilir. |
| `REQ-V2-F08` | SOCKS5 `ATYP 0x03` hostname'leri sistem `getaddrinfo` ile çözülür; sistem DNS dosyalarına dokunulmaz. | `Semaphore(16)` ve `max_blocking_threads(16)`; `5 s` DNS timeout. | Hostname'ler IPv4/IPv6 çözülür; `/etc/resolv.conf` değişmez. | `POC-09`, `POC-12`, `TEST-V2-I01` | Çözümleme hatası/timeout'ta SOCKS5 `Host unreachable` (`0x04`) döner. |
| `REQ-V2-F09` | Hedef `systemd-run --user --scope --slice=app.slice --unit=dpissoff-<profile>-<8hex>.scope` içinde başlatılır; `pidfd` + `cgroup.events` izlenir; `canonicalize` + `cmdline`/lockfile ile single-instance denetlenir. | `systemd --user` gerektirir; AppImage `/tmp/.mount_*` istisnası belgelenir. | Alt süreçler aynı scope'ta kalır; dışarıda çalışan örnek `exit 6` ile reddedilir. | `POC-01`, `POC-03`, `TEST-V2-I05`, `TEST-V2-E03` | Zaten çalışan örnek varsa çıkış kodu `6`; `systemd --user` yoksa çıkış kodu `3`. |
| `REQ-V2-F10` | `dpissoff stop`, `SIGTERM`, `SIGINT` veya hedef kapanışında oturum kaynakları `1 s` drain grace ile kapatılır ve runtime JSON silinir; çökme artığı ölü kayıtlar budanır. | `SIGKILL` anında kendisi temizleyemez; bir sonraki CLI komutu ölü meta veriyi temizler. | Stop sonrası süreç/port/runtime dosyası kalmaz; stale kayıt otomatik silinir. | `POC-14`, `POC-15`, `TEST-V2-R01..R05`, `TEST-V2-E05` | Grace dolunca kalan soketler kapatılır, scope durdurulur ve runtime dosyası silinir. |
| `REQ-V2-F11` | `dpissoff` CLI (`run`, `stop`, `status`, `profile`, `doctor`) deterministik çıkış kodları (`0`–`6`) ve TOML doğrulaması sunar. | `doctor` yalnız salt-okunur tanı yapar; sistem ayarı değiştirmez. | Tüm alt komutlar ve `0`–`6` çıkış kodları entegrasyon testinden geçer. | `TEST-V2-I04`, `TEST-V2-I06`, `TEST-V2-I07` | Geçersiz CLI argümanında çıkış kodu `2`, bozuk config/profilde `5`. |

### 3.2 Güvenlik ve Gizlilik Gereksinimleri (`REQ-V2-S01`..`REQ-V2-S08`)

| ID | Beklenen Davranış | Sınırlar | Kabul Kriteri | Doğrulama Testi | Başarısızlık Davranışı |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-V2-S01` | Başlangıçta `euid == 0` kontrolü yapılıp hemen çıkılır; capability, firewall, routing ve kalıcı servis değişikliği yapılmaz. | Yalnız kullanıcı alanı yetkisi. | Root (`euid == 0`) ile çalıştırma deterministik reddedilir. | `TEST-V2-S01` | Hata mesajı basılır ve iş yapılmadan çıkış kodu `1` ile çıkılır. |
| `REQ-V2-S02` | Dinleyici yalnız loopback bağlar (`0.0.0.0`/`::` reddedilir) ve her bağlantıda `NETLINK_SOCK_DIAG` (`/proc/net/tcp{,6}` fallback) ile `idiag_uid == geteuid()` doğrular. | Aynı-UID süreçleri ayırmaz (yalnız cross-UID sınırı). | Farklı UID reddedilir; lookup başarısızsa **fail-closed** bağlantı kapatılır. | `POC-07`, `TEST-V2-S02` | UID uyuşmazlığı veya lookup hatasında soket handshake'siz kapatılır. |
| `REQ-V2-S03` | Tek-çözümlemeli SSRF & DNS rebinding koruması: loopback, link-local (`169.254/16`), RFC1918, CGNAT (`100.64/10`), ULA (`fc00::/7`), `fe80::/10`, `::ffff:0:0/96` içindeki özel IPv4'ler ve profil `ports` dışı hedefler reddedilir. | `allow_private_destinations` varsayılan `false`. | Pre-DNS ve post-DNS özel IP ile port dışı istekler engellenir. | `POC-06`, `TEST-V2-S03` | SOCKS5 `Connection not allowed by ruleset` (`0x02`) döner ve soket açılmaz. |
| `REQ-V2-S04` | Sıfır TLS MITM ve sıfır telemetri (`ADR-V2-009`). | İstemci kriptografisine dokunulmaz. | MVP ikililerinde `rustls`/`openssl` crate'i ve dış telemetri çağrısı yoktur. | `TEST-V2-S08`, `TEST-V2-S09` | CI `cargo-deny` yasaklı TLS/telemetri crate'lerini reddeder. |
| `REQ-V2-S05` | `sh -c` yasaktır; yalnız `argv` ile çalıştırılır; `exec` mutlak yol olmalı, `--` sonrası kullanıcı argümanları güvenli ayrılır; gevşek dosya izinleri uyarılır. | Wrapper betiklerde yalnız doğrudan `argv` geçişi. | Shell metakarakterli `exec` reddedilir; argüman enjeksiyonu engellenir. | `TEST-V2-U04`, `TEST-V2-S05`, `TEST-V2-S06` | Geçersiz `exec` çıkış kodu `5`; `--` sınır ihlali çıkış kodu `2`. |
| `REQ-V2-S06` | Oturum kotaları: `max_connections` (varsayılan `256`, maks `1024`), başlangıçta `RLIMIT_NOFILE` kontrolü, `16 KiB` peek tamponunun relay öncesi `drop()`, `max_blocking_threads(16)`, tüm timeout'lar. | Yük altında yeni bağlantılar kontrollü reddedilir. | Kota dolumunda panik/OOM yok; FD ve RAM bütçe içinde kalır. | `POC-12`, `POC-13`, `TEST-V2-S07`, `TEST-V2-P01..P05` | Kota doluysa yeni bağlantı gecikmeden reddedilir; timeout dolumunda soket kapatılır. |
| `REQ-V2-S07` | Varsayılan `INFO` loglarında domain/IP yer almaz; `TRACE` dahil parola/token/cookie/payload loglanmaz; `DEBUG` uyarı basar; `--redact` desteklenir. | `dpissoff` kendi disk log dosyasını yönetmez (`stderr`/`journald`). | Log çıktılarında token/payload sızıntısı sıfır; `--redact` IP/kullanıcı maskeler. | `TEST-V2-S08`, `TEST-V2-I07` | Hassas alan tespitinde test başarısız olur. |
| `REQ-V2-S08` | `Cargo.lock` (`--locked`), minimal feature'lar ve `cargo-deny check` (`advisories`, `licenses`, `bans`, `sources`) CI zorunludur. | Nightly `cargo-fuzz` hariç stable toolchain. | `cargo deny check` sıfır ihlal ile geçer. | `TEST-V2-S09` | CI pipeline derleme/yayın kapısını durdurur. |

### 3.3 Uygulama İzolasyonu Gereksinimleri (`REQ-V2-I01`..`REQ-V2-I03`)

| ID | Beklenen Davranış | Sınırlar | Kabul Kriteri | Doğrulama Testi | Başarısızlık Davranışı |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-V2-I01` | Seçilmeyen uygulamaların ağ ayarları ve paket düzeyindeki trafiği değişmez. | `xdg-open` ile yeni doğan tarayıcı aynı scope'a düşerse bu `APP_ISOLATION.md` kenar durumudur. | Gözlemlenebilir uygulama seçiciliği: seçilmeyen süreç sıfır proxy/env mutasyonuyla doğrudan hedefe bağlanır, proxy sıfır bağlantı kabul eder, payload SHA-256 korunur (`TEST-V2-E01` revize). | `POC-05`, `TEST-V2-E01`, `TEST-V2-E02` | İzolasyon sızıntısı varsa test başarısız olur. |
| `REQ-V2-I02` | Farklı Linux kullanıcılarının (`UID != geteuid()`) süreçleri oturum proxy'sine bağlanamaz ve runtime dosyalarına erişemez. | Aynı UID süreçlerini kapsamaz. | Runtime dizini `0700`/dosya `0600` ve `NETLINK_SOCK_DIAG` yabancı UID'yi reddeder. | `POC-07`, `TEST-V2-S02` | Yabancı UID bağlantısı anında düşürülür. |
| `REQ-V2-I03` | PID reuse durumunda yanlış süreç takip edilmez/öldürülmez; oturum kapanınca yeni bağlantılar doğrudan normale döner. | Proxy çökerse mevcut uygulama akışları doğal fail-closed olur. | `pidfd` + start-time kontrolü sahte PID'e `SIGTERM` atmaz; stop sonrası yeni akış doğrudan geçer. | `POC-03`, `POC-14`, `TEST-V2-E05`, `TEST-V2-E06` | PID kimliği uyuşmazsa süreç sinyallenmez, yalnızca stale meta veri silinir. |
