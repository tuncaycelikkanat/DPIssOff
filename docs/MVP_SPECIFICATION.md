# DPIssOff — MVP Spesifikasyonu (`v0.1`)

Bu belge `v0.1` MVP sürümünün kullanıcı arayüzü, yapılandırma ve çalışma zamanı sözleşmesini tanımlar. Tüm gereksinim tanımları [PROJECT_SPECIFICATION.md](./PROJECT_SPECIFICATION.md) içindeki `REQ-V2-*` ID'lerine bağlıdır.

---

## 1. MVP Hedefi ve Sınırı

Architecture V2 MVP (`v0.1`), **daemonsuz, rootless, oturum tabanlı CLI/launcher + per-session ephemeral SOCKS5 proxy** mimarisini uygular (`ADR-V2-002`):
- Her `dpissoff run <profile>` komutu kendi sürecinde (veya `--detach` ile arka plan alt sürecinde) izole bir SOCKS5 proxy açar, uygulamayı `systemd-run --user --scope --slice=app.slice` altında başlatır ve uygulamanın ömrünü takip eder.
- Hiçbir kalıcı arka plan servisi (`dpissoffd`), IPC crate'i (`dpissoff-ipc`), `dpissoff-helper`, `nftables` kuralı veya `root`/`sudo` adımı yoktur (`REQ-V2-S01`).

---

## 2. CLI Sözleşmesi (`dpissoff`)

| Komut | Statü | Açıklama |
| :--- | :---: | :--- |
| `dpissoff run <profile> [--detach] [-- <extra_args...>]` | **MUST** (`--detach` **SHOULD**) | Profili doğrular, single-instance çakışmasını kontrol eder, ephemeral SOCKS5 açıp uygulamayı `systemd` user scope içinde başlatır (`REQ-V2-F02`, `REQ-V2-F09`). |
| `dpissoff stop <profile\|session-id>` | **MUST** | Çalışan oturum sürecine `SIGTERM` iletir (veya kapsamındaki scope'u durdurur), temiz sonlanmayı bekler (`REQ-V2-F10`). |
| `dpissoff status [--json]` | **MUST** (`--json` **SHOULD**) | `$XDG_RUNTIME_DIR/dpissoff/sessions/*.json` dosyalarını okur, `pidfd`/start-time ile ölü kayıtları budar ve aktif oturumları listeler (`REQ-V2-F10`, `REQ-V2-F11`). |
| `dpissoff profile list\|show\|new\|validate\|rm <name>` | **MUST** (`edit` **COULD**) | `~/.config/dpissoff/profiles/` altındaki profilleri yönetir ve şema doğrulaması yapar (`REQ-V2-F01`, `REQ-V2-F11`). |
| `dpissoff doctor [--json] [--redact]` | **MUST** (`--json`/`--redact` **SHOULD**) | Salt-okunur tanı: `euid != 0`, `systemd --user`, `cgroup v2`, `RLIMIT_NOFILE`, `systemd-resolved` uyarısı, config izinleri (`REQ-V2-F11`). |

### Çıkış Kodları (`REQ-V2-F11`)
- **`0`:** Başarılı (hedef uygulama normal çıkışla kapandı veya komut tamamlandı).
- **`1`:** Genel çalışma zamanı hatası (veya `euid == 0` reddi / bind hatası).
- **`2`:** CLI argüman veya kullanım hatası.
- **`3`:** `systemd --user` / `systemd-run` veya `cgroup v2` çalışma ortamı erişilemiyor.
- **`4`:** *Rezerve (Faz 7 privileged helper yok/yetkisiz durumu için).*
- **`5`:** `config.toml` veya profil TOML doğrulama hatası (eksik ikili, mutlak olmayan `exec`, geçersiz alan).
- **`6`:** Hedef uygulama zaten DPIssOff scope'u dışında çalışıyor (single-instance çakışması) veya aynı profil için aktif bir DPIssOff oturumu zaten var.

---

## 3. Yapılandırma, Profil ve Runtime Şemaları

### 3.1 Kullanıcı Yapılandırması (`~/.config/dpissoff/config.toml`)

| Alan | Tip | Varsayılan | Zorunlu Doğrulama Kuralı |
| :--- | :--- | :--- | :--- |
| `version` | `u32` | `1` | Yalnızca `1` kabul edilir. |
| `bind_v4` | `Ipv4Addr` | `127.0.0.1` | Yalnızca loopback (`127.0.0.0/8`); `0.0.0.0` reddedilir (`REQ-V2-S02`). |
| `enable_ipv6` | `bool` | `true` | `true` ise `[::1]:0` ek dinleyici açılır (`REQ-V2-F05`). |
| `bind_v6` | `Ipv6Addr` | `::1` | Yalnızca `::1`; `::` reddedilir (`REQ-V2-S02`). |
| `max_connections` | `usize` | `256` | `1..=1024`; başlangıçta `RLIMIT_NOFILE` ile kontrol edilir (`REQ-V2-S06`). |
| `socks5_handshake_timeout_ms` | `u64` | `5000` | `500..=15000`. |
| `dns_timeout_ms` | `u64` | `5000` | `500..=15000`. |
| `upstream_connect_timeout_ms` | `u64` | `10000` | `1000..=30000`. |
| `initial_peek_timeout_ms` | `u64` | `2000` | `200..=10000` (`REQ-V2-F07`). |
| `half_close_timeout_ms` | `u64` | `30000` | `5000..=120000` (`REQ-V2-F07`). |
| `idle_timeout_ms` | `u64` | `300000` | `10000..=3600000` (`0` yasak değil ama varsayılan kapalı). |
| `allow_private_destinations` | `bool` | `false` | `false` varsayılanı tüm özel/loopback hedefleri engeller (`REQ-V2-S03`). |
| `log_level` | `String` | `"info"` | `error \| warn \| info \| debug \| trace` (`REQ-V2-S07`). |

*Not:* V1'deki sabit `listen_v4 = 127.0.0.1:47010` / `listen_v6` alanları tamamen kaldırılmıştır; port daima kernel tarafından `:0` ephemeral atanır (`REQ-V2-F03`).

### 3.2 Uygulama Profili (`~/.config/dpissoff/profiles/<name>.toml`)

```toml
version = 1
name = "discord"
exec = "/usr/bin/discord"
args = []
kind = "chromium"         # "chromium" | "generic"
domains = [
  "discord.com",
  "*.discord.com",
  "gateway.discord.gg",
  "cdn.discordapp.com",
  "media.discordapp.net",
  "*.discord.media"
]
strategies = ["tlsrec:1+sni", "split:2"]
ports = [80, 443]
# Opsiyonel: single-instance tespiti için yardımcı lockfile yolu
# lockfile = "$XDG_CONFIG_HOME/discord/SingletonLock"
```

**Profil Doğrulama Kuralları (`REQ-V2-F01`, `REQ-V2-S05`):**
- `name`: `^[a-z0-9][a-z0-9-]{0,31}$`.
- `exec`: `/` ile başlayan mutlak yol olmalı, disk üzerinde mevcut ve çalıştırılabilir olmalı; shell metakarakterleri veya boşlukla ayrılmış gömülü argüman kabul edilmez (`args` dizisi ayrıdır).
- `kind`: MVP'de `"chromium"` (otomatik `--proxy-server` enjeksiyonu yapar) veya `"generic"` (yalnız scope + proxy port bilgisi sunar; kullanıcı özel argümanla kullanabilir).
- `ports`: Boş olamaz; her port `1..=65535` aralığında olmalıdır (`REQ-V2-S03`).
- `strategies`: Yalnız MVP'de desteklenen `split:<pos>` (`pos` = `sni`, `sni+N`, `1..=16384`) ve `tlsrec:<pos>` (`1+sni` vb.) kabul edilir; `mss:<n>` opsiyonel `COULD` olarak kabul edilebilir (aktifse performans uyarısı basar); bilinmeyen stratejiler `exit 5` ile reddedilir.
- Yapılandırma dizini/dosyaları grup veya world-writable (`mode & 0o022 != 0`) ise başlatmada açık güvenlik uyarısı basılır (`REQ-V2-S05`).

### 3.3 Runtime Oturum Meta Verisi (`$XDG_RUNTIME_DIR/dpissoff/sessions/<session-id>.json`)

Dizin `0700`, oturum JSON dosyaları `0600` izinle yazılır (`REQ-V2-I02`):
- Alanlar: `version`, `session_id` (`8hex`), `profile_name`, `dpissoff_pid`, `dpissoff_start_time_ticks`, `scope_unit`, `app_pid`, `app_start_time_ticks`, `listen_v4`, `listen_v6`, `started_at_unix`.
- `dpissoff status` / `stop` bu dosyaları okur; `/proc/<dpissoff_pid>/stat` start-time değeri uyuşmuyorsa PID yeniden kullanılmış kabul edilip stale JSON silinir (`REQ-V2-F10`, `REQ-V2-I03`).

---

## 4. SOCKS5 Dinleyicisi ve Desync Executor Davranışı

1. **Bağlantı Kabulü & Peer UID Doğrulaması (`REQ-V2-S02`):**
   - `accept()` sonrası bağlantının `local_addr` / `peer_addr` 4-tuple'ı alınır.
   - `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY`, exact 4-tuple) sorgulanır; netlink başarısızsa `/proc/net/tcp` veya `/proc/net/tcp6` fallback'i okunur.
   - `idiag_uid == geteuid()` doğrulanamıyorsa (hata dahil) bağlantı **fail-closed** anında kapatılır.
2. **SOCKS5 (`RFC 1928`, `REQ-V2-F03`):**
   - Yalnız `NO AUTH` (`0x00`) ve `CONNECT` (`0x01`); diğer metotlara `0xFF`, `BIND`/`UDP ASSOCIATE` komutlarına `0x07` dönülür.
3. **SSRF, Port Politikası ve DNS (`REQ-V2-F08`, `REQ-V2-S03`):**
   - İstek portu profil `ports` listesinde değilse `0x02` ile reddedilir.
   - `ATYP 0x01`/`0x04` IP doğrudan kontrol edilir; `ATYP 0x03` domain tek seferde `getaddrinfo` (`Semaphore(16)`) ile çözülüp **çözümlenen IP'ler** kontrol edilir ve bağlanılan IP bir daha çözümlenmez (DNS rebinding koruması).
   - `::ffff:0:0/96` IPv4-mapped IPv6 adresleri IPv4 olarak açılıp aynı SSRF CIDR filtresinden geçirilir.
4. **İlk Veri İncelemesi ve Desync (`REQ-V2-F06`, `REQ-V2-F07`):**
   - Upstream TCP `connect()` kurulduktan sonra `max_handshakes = 64` kotası içinde geçici `16 KiB` tampon ayrılır (`SOCK_NODELAY` `TCP_NODELAY=1` set edilir).
   - `tokio::select!` ile `initial_peek_timeout` (`2000 ms`) içinde hem istemciden ilk veri hem de upstream'den olası **server-speaks-first** banner'ı beklenir.
   - Upstream önce konuşursa veya istemci verisi parse edilemezse / timeout dolarsa / domain `domains` listesinde değilse okunan byte'lar değiştirilmeden relay'e geçilir (`fail-open`).
   - `domains` eşleşirse `dpissoff-core` yazma planı (`tlsrec` / `split`) uygulanır.
   - Handshake tamamlanır tamamlanmaz `16 KiB` tampon `drop()` edilir; çift yönlü relay `half_close_timeout = 30s` ve `idle_timeout = 300s` ile yürütülür.

---

## 5. Loglama ve Gizlilik Politikası (`REQ-V2-S07`)

- **Varsayılan `INFO`:** Yalnızca oturum açılış/kapanış olaylarını, ephemeral portları ve toplam sayaç özetini basar; **hedef domain veya IP basmaz**.
- **`DEBUG` / `TRACE` Uyarısı:** `DEBUG` etkinleştirildiğinde ekrana hedef SNI/Host ve IP'lerin görülebileceği açık uyarı basılır; hiçbir seviyede parola, token, cookie, HTTP gövdesi, WebSocket mesajı veya ham `ClientHello` dump'ı yazılmaz.
- **`--redact`:** `$HOME`, `$USER`, `hostname`, özel IP'ler ve profil dışı alan adlarını maskeler.

---

## 6. MVP (`v0.1`) Kabul Kapısı (Definition of Done)

MVP (`v0.1`), şu şartların tümü sağlandığında yayınlanmaya hazır (Release Ready) sayılır:
1. Faz 1 PoC kapısı (`13 PASS`, `4 PARTIAL`, `0 FAIL`) tamamlanmış; `OQ-08` (`MIT OR Apache-2.0`) onaylanmış ve Faz 2 Freeze (`G1`–`G6`) kapatılmış olmalıdır.
2. `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` ve `cargo deny check` sıfır hata ile geçmelidir (`REQ-V2-S08`).
3. [TEST_STRATEGY.md](./TEST_STRATEGY.md) içindeki tüm MVP rootless testleri (`TEST-V2-U01..U06`, `TEST-V2-F01..F04`, `TEST-V2-I01..I08`, `TEST-V2-E01..E06`, `TEST-V2-S01`, `TEST-V2-S03..S09`, `TEST-V2-R01..R05`, `TEST-V2-P01..P05`) yeşil olmalıdır.
4. **Alpha Öncesi Zorunlu Güvenlik Kapısı (`POC-07` / `TEST-V2-S02-VM`):** Gerçek çok kullanıcılı VM ortamında (`UID 1000 vs UID 1001`, `NETLINK_SOCK_DIAG` fail-closed, `/proc` fallback ve `hidepid=2`) cross-UID erişim engeli doğrulaması tamamlanmalıdır. *(Bu test geçmeden cross-UID koruması doğrulanmış sayılmaz ve Alpha çıkışı yapılmaz.)*
5. **Uygulama Entegrasyonu Doğrulaması (Milestone 7):** Ertelenen `POC-01` (`/usr/bin/discord` wrapper), `POC-02` (Discord Electron/Node/updater/UDP yığını) ve `POC-09` (gerçek Electron async DNS) kontrolleri tamamlanmalı; `discord.toml` profili [DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md) sınırlarıyla birebir tutarlı olmalıdır (tam Discord veya UDP ses desteği iddiası yoktur).
