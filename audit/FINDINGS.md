# DPIssOff — Teknik Denetim Bulguları (`FINDINGS`)

Bu belge, DPIssOff mimari, güvenlik ve uygulanabilirlik denetiminde tespit edilen **14 benzersiz bulguyu** standart 17 alanlı kayıt şemasıyla belgeler. Proje henüz tasarım aşamasında olup üretim kodu içermediğinden tüm teknik bulgular **tasarım riski / mimari çelişki** niteliğindedir; doğrulanmış kod açığı iddiası yapılmaz.

## Özet Tablo

| ID | Başlık | Önem | Güven | Durum | MVP Engeli? | Tahmini Efor |
| :--- | :--- | :---: | :---: | :--- | :---: | :--- |
| [`ARCH-001`](#arch-001) | Tek paylaşılan dinleyici portu çoklu profil politikasını kırar | **CRITICAL** | Yüksek | Doğrulandı | **Evet** | 2–3 gün |
| [`COMPAT-001`](#compat-001) | `nftables` `flags owner` `flush ruleset` ve acil temizliği `EPERM` ile kırar | **CRITICAL** | Yüksek | Doğrulandı | Hayır (Beta Engeli) | 2–4 gün |
| [`SEC-001`](#sec-001) | Kimlik doğrulamasız loopback SOCKS5 + MVP `sock_diag` ve SSRF filtresi eksikliği | **HIGH** | Yüksek | Doğrulandı | **Evet** | 2–3 gün |
| [`SEC-002`](#sec-002) | `dpissoff-helper` `CAP_NET_ADMIN` etki alanı, port TOCTOU ve C `libnftables` yüzeyi | **HIGH** | Yüksek | Doğrulandı | Hayır (Beta Engeli) | 3–5 gün |
| [`ARCH-002`](#arch-002) | `libnftables` `GPL-2.0-only` lisans çelişkisi ve kalıcı soket varsayımı | **HIGH** | Yüksek | Doğrulandı | Hayır (Beta/P1 Engeli) | 2–3 gün |
| [`PERF-001`](#perf-001) | Matematiksel çelişki: `4096` bağlantı × 2 FD > `LimitNOFILE=8192` ve `128M` / `TasksMax` | **HIGH** | Yüksek | Doğrulandı | Hayır (`v1.0` Engeli) | 1 gün |
| [`ISO-001`](#iso-001) | A1 `systemd` scope yanılsaması ve `app.slice` / `xdg-open` / Flatpak kaçışları | **HIGH** | Yüksek | Doğrulandı | **Evet** | 2–3 gün |
| [`COMPAT-002`](#compat-002) | UDP/ses desteğinin `v1.0` sonrasına ertelenmesi Discord temel kullanımını tehdit eder | **HIGH** | Orta-Yüksek | Koşullu | Hayır (Ürün Viability Kapısı) | 1–2 gün (`T0.1`) |
| [`REL-001`](#rel-001) | Fail-open iddiası ile A1 fail-closed, mevcut bağlantı kopması ve conntrack çelişkisi | **HIGH** | Yüksek | Doğrulandı | Hayır (Beta Engeli) | 2–3 gün |
| [`SEC-003`](#sec-003) | Kullanıcı biriminde `PrivateTmp=yes` kısıtlı userns çekirdeklerinde `226/NAMESPACE` verir | **MEDIUM** | Yüksek | Doğrulandı | Hayır | 0.5 gün |
| [`ARCH-003`](#arch-003) | Tek geliştirici MVP'si için erken 5 crate + always-on daemon + IPC karmaşıklığı | **MEDIUM** | Orta-Yüksek | Doğrulandı | Hayır | 2–3 gün (basitleştirme) |
| [`PROTO-001`](#proto-001) | `TCP_MAXSEG` kalıcı hız kaybı, `2s` bekleme ve eksik half-close / idle timeout | **MEDIUM** | Yüksek | Doğrulandı | **Evet** | 2 gün |
| [`TEST-001`](#test-001) | MVP kabul kapısında VM gerektiren testlerin yer alması ve kritik güvenlik test eksikleri | **MEDIUM** | Yüksek | Doğrulandı | **Evet** | 1–2 gün |
| [`DOC-001`](#doc-001) | Çapraz doküman tutarsızlıkları (`listen_v4`, `doctor --cleanup`, `zbus`, etiketler) | **LOW** | Yüksek | Doğrulandı | Hayır | 0.5 gün |

---

<a id="arch-001"></a>
### `ARCH-001` — Tek Paylaşılan Dinleyici Portu Çoklu Profil ve Politika Yönlendirmesini Kırar

- **Finding ID:** `ARCH-001`
- **Title:** Tek paylaşılan dinleyici portu (`47010` / `47011` / `47012`) çoklu profil (`REQ-F20`) ve profil bazlı politika (`REQ-F07`) gereksinimini kırar
- **Severity:** **CRITICAL**
- **Confidence:** Yüksek
- **Status:** Tasarım Hatası (Doğrulandı)
- **Affected architecture:** A1 (MVP) ve A2 (Beta)
- **Affected files and line numbers:**
  - [docs/MVP_SPECIFICATION.md](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L92-L93), [L115](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L115), [L133-L135](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L133-L135)
  - [docs/APP_ISOLATION.md](file:///home/tuncay/Projects/DPIssOff/docs/APP_ISOLATION.md#L97-L100)
  - [docs/ARCHITECTURE.md](file:///home/tuncay/Projects/DPIssOff/docs/ARCHITECTURE.md#L59-L60), [L75-L76](file:///home/tuncay/Projects/DPIssOff/docs/ARCHITECTURE.md#L75-L76)
  - [docs/REQUIREMENTS.md](file:///home/tuncay/Projects/DPIssOff/docs/REQUIREMENTS.md#L44), [L57](file:///home/tuncay/Projects/DPIssOff/docs/REQUIREMENTS.md#L57)
- **Requirement affected:** `REQ-F07`, `REQ-F20`, `REQ-I01`, `REQ-I02`
- **Evidence:**
  - `MVP_SPECIFICATION.md:92-93`, tüm daemon için tek `listen_v4` (`127.0.0.1:47010` veya `:0`) ve tek `listen_v6` (`[::1]:47010`) tanımlar.
  - `APP_ISOLATION.md:97-100`, farklı scope'ları aynı `redirect to :47011` (IPv4) / `:47012` (IPv6) portlarına yönlendirir.
  - `REQUIREMENTS.md:57` (`REQ-F20`, MUST MVP): "Aynı anda birden fazla uygulama profilinin/oturumunun çalıştırılması."
  - `REQUIREMENTS.md:44` (`REQ-F07`, MUST MVP): "Profil başına `domains` desync politikası."
- **Root cause:** Dinleyici portunun oturum/profil başına değil, tüm `dpissoffd` süreci başına tek bir statik port olarak modellenmesi ve gelen TCP/SOCKS5 bağlantısının hangi profile ait olduğunu taşıyacak mekanizmanın tanımlanmaması.
- **Technical explanation:** İki farklı uygulama profili (ör. Profil A: `discord`, `domains = ["discord.com"]`, `strategies = ["tlsrec:1+sni"]`; Profil B: `appB`, `domains = ["example.org"]`, `strategies = ["split:2"]`) eşzamanlı çalıştırıldığında ikisi de `127.0.0.1:47010` (veya A2'de `47011`) portuna bağlanır. Daemon `accept()` yaptığında elinde yalnızca kaynak port vardır; A1'de SOCKS5 el sıkışması kaynak sürecin profil bilgisini taşımaz. A2'de ise `getsockopt` ile kaynak cgroup alınamaz (istemcinin PID'i veya soket cgroup'u için ayrıca `sock_diag` + `/proc/<pid>/cgroup` gerekir ki bu kırılgan/TOCTOU'ludur). Sonuç olarak daemon, gelen bağlantıya hangi profilin `domains` ve `strategies` kurallarını uygulayacağını deterministik olarak bilemez. Dahası, bir profil aktifken başka bir yerel süreç aynı `47010` portuna bağlanırsa birinci profilin politikasını devralır.
- **Impact:** `REQ-F20` (aynı anda birden fazla profil) ve `REQ-F07` (profil başına `domains` ve strateji) A1'de uygulanamaz hâle gelir; farklı profillerin trafik politikaları birbirine karışır veya ilk profil tüm port trafiğine uygulanır.
- **Recommended remediation:** **Oturum başına dinamik ephemeral loopback dinleyici (`127.0.0.1:0` ve `[::1]:0`)** kullanın. Her `dpissoff run <profil>` başlatıldığında daemon yalnızca o oturuma ait geçici bir IPv4/IPv6 dinleyici çifti açar ve bağlantı kabul ederken profil bağlamını (`SessionId`, `domains`, `strategies`, sahip `UID`) doğrudan o dinleyici görevine bağlar. A2'de `AddScopeRule(unit_name, port_v4, port_v6)` ilgili scope'u yalnızca o oturumun portlarına yönlendirir.
- **Alternative remediation:** Tek paylaşılan port korunacaksa her bağlantıda `NETLINK_SOCK_DIAG` ile `idiag_inode` → `/proc/*/fd/*` → `/proc/<pid>/cgroup` eşlemesi yapılmalıdır; ancak kısa ömürlü bağlantılarda (istemci `connect()` sonrası soketi kapatırsa veya process çıkarsa) yarış durumu ve O(N) `/proc` tarama maliyeti doğar. Ephemeral port modeli çok daha temiz, hızlı ve TOCTOU'suzdur.
- **Validation method:** `TEST-E-ISO-02` genişletilerek aynı hedef TLS sunucusuna paralel bağlanan iki ayrı profil (`discord` ve `appB`, farklı `domains` ve stratejilerle) çalıştırılır; her iki profilin yalnızca kendi `domains` politikasını ve stratejisini uyguladığı pcap ile doğrulanır.
- **MVP blocker:** **Yes**
- **Estimated remediation effort:** 2–3 gün

---

<a id="compat-001"></a>
### `COMPAT-001` — `nftables` `flags owner` Özelliği `flush ruleset` ve `sudo nft delete` Komutlarını `EPERM` ile Kırar

- **Finding ID:** `COMPAT-001`
- **Title:** `table inet dpissoff { flags owner }` kullanımı sistemin `nft flush ruleset` (`nftables.service`) ve acil `sudo nft delete table` kurtarma akışını bozar
- **Severity:** **CRITICAL**
- **Confidence:** Yüksek (Resmî Netfilter/nftables belgeleri ve `nf_tables_api.c` semantiği ile doğrulandı)
- **Status:** Tasarım Çelişkisi (Doğrulandı)
- **Affected architecture:** A2 (Beta)
- **Affected files and line numbers:**
  - [docs/APP_ISOLATION.md](file:///home/tuncay/Projects/DPIssOff/docs/APP_ISOLATION.md#L80-L81)
  - [docs/COMPATIBILITY.md](file:///home/tuncay/Projects/DPIssOff/docs/COMPATIBILITY.md#L20), [L46-L48](file:///home/tuncay/Projects/DPIssOff/docs/COMPATIBILITY.md#L46-L48)
  - [docs/RELEASE_PROCESS.md](file:///home/tuncay/Projects/DPIssOff/docs/RELEASE_PROCESS.md#L46), [L56](file:///home/tuncay/Projects/DPIssOff/docs/RELEASE_PROCESS.md#L56)
  - [docs/DEVELOPMENT_ROADMAP.md](file:///home/tuncay/Projects/DPIssOff/docs/DEVELOPMENT_ROADMAP.md#L151) (`R-07`)
- **Requirement affected:** `REQ-S09`, `REQ-S10`, `REQ-X01`
- **Evidence:**
  - `APP_ISOLATION.md:80-81`: `table inet dpissoff { flags owner ... }`.
  - `COMPATIBILITY.md:46-48`: "Arch Linux'ta standart `/etc/nftables.conf` dosyası genellikle en üstte `flush ruleset` komutuyla başlar... `systemctl reload nftables` çalıştırırsa çalışan `inet dpissoff` tablosu da silinir."
  - `RELEASE_PROCESS.md:56`: "acil durumda `dpissoff doctor --cleanup` ... ve manuel `sudo nft delete table inet dpissoff` komutu belgelenir."
  - Resmî `nft(8)` ve Linux kernel `net/netfilter/nf_tables_api.c`: `NFT_TABLE_F_OWNER` bayrağına sahip bir tabloyu **yalnızca o tabloyu oluşturan netlink soketinin sahibi (portid)** değiştirebilir veya silebilir; başka süreçler (root dahil) o tabloyu değiştirmeye veya `nft flush ruleset` çalıştırmaya kalktığında kernel **`EPERM` (Operation not permitted)** döner.
- **Root cause:** `flags owner` mekanizmasının "tablo sadece yaratıcı süreç ölünce silinir" yönüne odaklanılırken, tablo yaşadığı sürece **root dahil başka hiçbir sürecin `flush ruleset` veya `delete table` çalıştıramayacağı** gerçeğinin göz ardı edilmesi.
- **Technical explanation:** `dpissoff-helper` `flags owner` ile `inet dpissoff` tablosunu oluşturduğu anda:
  1. Yönetici veya `systemd` `systemctl reload nftables` (`nft -f /etc/nftables.conf` içinde `flush ruleset` varsa) çalıştırdığında, kernel `inet dpissoff` tablosunu silmeye çalışırken `EPERM` fırlatır ve **`nftables.service` reload/restart işlemi tamamen başarısız olur** — yani kullanıcının kendi sistem güvenlik duvarı servisi kilitlenir!
  2. `RELEASE_PROCESS.md:56` içindeki kurtarma komutu `sudo nft delete table inet dpissoff`, helper hayatta olduğu sürece `EPERM` ile reddedilir (`dpissoff doctor --cleanup` da doğrudan netlink'e yetkisiz olduğu için silme yapamaz).
  3. Dahası `dpissoff` grubundaki yetkisiz bir kullanıcı `helper.sock`'u açık tutarak sistem genelindeki `nftables.service` yenilemelerini engelleyebilir (yerel DoS).
- **Impact:** Arch Linux'ta `nftables.service` veya `firewalld` kullanan sistemlerde firewall yeniden yükleme/kapatma operasyonları `EPERM` ile kırılır; `COMPATIBILITY.md` ve `RELEASE_PROCESS.md` doğrudan yanlış teknik varsayım üzerine kuruludur.
- **Recommended remediation:**
  1. `flags owner` yerine standart (owner bayrağı olmayan) `table inet dpissoff` kullanın veya `flags owner` yalnız çok kısa ömürlü/izole senaryoda tutulacaksa `flush ruleset` uyumsuzluğunu gidermek için farklı bir mimari seçin.
  2. Standart `table inet dpissoff` kullanıldığında helper çökmesine karşı: (a) `dpissoff-helper.service` içine `ExecStopPost=-/usr/bin/nft delete table inet dpissoff` (yalnız o tablo, `flush ruleset` değil) ekleyin; (b) `dpissoffd` tarafında `helper.sock` koptuğunda systemd üzerinden helper yeniden tetiklenip `ClearAll` / tablo silme çağrısı yaptırın; (c) acil durum için `sudo nft delete table inet dpissoff` her zaman çalışır.
  3. Eğer `flags owner` mutlaka korunacaksa, `COMPATIBILITY.md`'deki `flush ruleset` iddiası düzeltilmeli, `/etc/nftables.conf` kullanıcılarının `flush ruleset` yerine tablo bazlı flush kullanması gerektiği ve `dpissoff` grubu riskinin kabul edildiği açıkça belgelenmelidir (ancak önerilmez; çünkü sistem `nftables.service` default'unu bozar).
- **Alternative remediation:** Helper içinde `flags owner` yerine `dpissoff-helper` başlangıcında varsa eski `inet dpissoff` tablosunu temizlemek ve systemd `Restart=on-failure` + `ExecStopPost` ile temizlik garantisi kurmak.
- **Validation method:** İzole Arch Linux VM içinde: (1) `dpissoff-helper` `inet dpissoff` tablosunu yükler; (2) root olarak `systemctl reload nftables` (içinde `flush ruleset` olan standart Arch `/etc/nftables.conf`) çalıştırılır ve `EPERM` alınmadığı doğrulanır; (3) `kill -9 $(pidof dpissoff-helper)` sonrası temizlik mekanizmasının (`ExecStopPost` veya watchdog) tabloyu `≤ 1 s` içinde kaldırdığı test edilir.
- **MVP blocker:** No (Beta / A2 Blocker: **Yes**)
- **Estimated remediation effort:** 2–4 gün (`T0.4` kapsamında VM testi zorunlu)

---

<a id="sec-001"></a>
### `SEC-001` — Kimlik Doğrulamasız Loopback SOCKS5 + MVP'de `sock_diag` ve SSRF Kısıtlaması Eksikliği

- **Finding ID:** `SEC-001`
- **Title:** `NO AUTH` sabit portlu loopback SOCKS5 dinleyicisi aynı makinedeki başka kullanıcılar ve süreçler tarafından suistimal edilebilir
- **Severity:** **HIGH**
- **Confidence:** Yüksek (`EXP-01` ve `EXP-02` ile deneysel doğrulandı)
- **Status:** Tasarım Riski (Doğrulandı)
- **Affected architecture:** A1 (MVP) ve A2 (Beta `socks5` dinleyicisi açık olduğu sürece)
- **Affected files and line numbers:**
  - [docs/MVP_SPECIFICATION.md](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L92-L93), [L132](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L132)
  - [docs/REQUIREMENTS.md](file:///home/tuncay/Projects/DPIssOff/docs/REQUIREMENTS.md#L73) (`REQ-S05`)
  - [docs/SECURITY.md](file:///home/tuncay/Projects/DPIssOff/docs/SECURITY.md#L83)
  - [docs/THREAT_MODEL.md](file:///home/tuncay/Projects/DPIssOff/docs/THREAT_MODEL.md#L26), [L61](file:///home/tuncay/Projects/DPIssOff/docs/THREAT_MODEL.md#L61)
- **Requirement affected:** `REQ-S05`, `REQ-I01`, `REQ-I03`
- **Threat model details:**
  - **Saldırı ön koşulları:** Aynı makinede yer alan başka bir yerel kullanıcı (ör. `UID 1001`) veya aynı kullanıcının seçilmemiş bir başka süreci (ör. `curl`, `ssh`, bir tarayıcı eklentisi).
  - **Güven sınırı:** Yerel kullanıcı sınırı (`UID 1000` ↔ `UID 1001`) ve uygulama izolasyon sınırı (seçilen scope ↔ seçilmeyen süreçler).
  - **Mevcut önlem ve yeterliliği:** `control.sock` için `0600` + `SO_PEERCRED` mevcut, ancak **TCP loopback portunda `SO_PEERCRED` çalışmaz (`EXP-02`: `pid=0, uid=-1, gid=-1` döner)**. `REQUIREMENTS.md:73` `sock_diag` peer UID kontrolünü yalnızca **Beta**'ya bırakmıştır; MVP'de `127.0.0.1:47010` `NO AUTH` dinleyicisi hiçbir peer UID doğrulaması yapmaz ve hedef IP/port kısıtlaması (SSRF filtresi) içermez.
- **Evidence:**
  - `EXP-02`: `AF_INET` soketinde `SO_PEERCRED` kimlik doğrulamaz; yetkisiz yerel istemci `050100 -> 0500` ile `SOCKS5` bağlantısı açabildi.
  - `EXP-01`: Yetkisiz `UID=1000` kullanıcısı `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY`) ile 4-tuple sorgusunda `idiag_uid=1000` bilgisini root olmadan çekebildi.
  - Web aramasıyla doğrulanan Chromium kısıtı: Chromium `--proxy-server=socks5://user:pass@...` kullanıcı adı/parola kimlik doğrulamasını desteklemez (`net::ERR_NO_SUPPORTED_PROXIES`).
- **Root cause:** Loopback'in kendi başına erişim kontrolü sağladığı varsayımı ve `sock_diag` peer UID doğrulamasının MVP yerine Beta'ya ertelenmesi; ayrıca SSRF hedef adres/port filtrelemesinin tanımlanmamış olması.
- **Technical explanation:**
  1. **Cross-user proxy kullanımı (`REQ-I03` ihlali):** Çok kullanıcılı bir Linux sisteminde (veya ayrı bir servis kullanıcısı olan bir makinede) `UID 1001`, `UID 1000`'in `127.0.0.1:47010` portuna doğrudan bağlanarak `UID 1000`'in adına ağ bağlantıları açabilir, daemon'un `max_connections` (1024) kotasını tüketerek DoS yaratabilir.
  2. **SSRF / Yerel servislere pivot:** SOCKS5 `CONNECT`, `127.0.0.1`, `169.254.169.254`, `10.0.0.0/8` gibi özel/loopback hedefleri ve `22`, `6379` gibi portları reddetmediği için, tarayıcı/Electron renderer içindeki bir XSS/kötü eklenti veya başka yerel kullanıcı proxy üzerinden `UID 1000`'in yerel portlarına/servislerine (örn. yerel veritabanı, D-Bus TCP, cloud metadata) bağlanabilir.
  3. **SOCKS5 Auth çıkmazı:** Chromium `--proxy-server=socks5://` ile RFC 1929 kullanıcı/parola doğrulamasını desteklemediği için şifreli SOCKS5 auth A1'de uygulanamaz.
- **Impact:** Çok kullanıcılı ortamda `REQ-I03` MVP'de sağlanamaz; port tahmin edilebilir (`47010`) olduğu için yerel süreç/kullanıcı suistimali ve yerel DoS mümkündür.
- **Recommended remediation:**
  1. **MVP (`v0.1`)'den itibaren** `dpissoffd` SOCKS5 dinleyicisinde `NETLINK_SOCK_DIAG` (başarısız olursa `/proc/net/tcp` + `/proc/net/tcp6` fallback) ile gelen loopback bağlantısının `idiag_uid == geteuid()` olduğunu zorunlu doğrulayın (`EXP-01` kanıtlıdır).
  2. **Ephemeral port (`127.0.0.1:0`)** kullanın (sabit `47010` yerine) (`ARCH-001` ile uyumlu).
  3. **SSRF ve Port Politikası:** SOCKS5 `CONNECT` (ve DNS çözümlemesi sonrası IP kontrolünde) `127.0.0.0/8`, `::1`, `169.254.0.0/16`, RFC1918/ULA hedeflerini ve profil `ports` (ör. `[80, 443]`) dışındaki portları varsayılan olarak reddedin (`allow_private_destinations = false`).
- **Alternative remediation:** Chromium için HTTP proxy (`--proxy-server=http://user:pass@127.0.0.1:port`) kullanılabilir (Chromium HTTP proxy auth destekler), ancak ek HTTP başlık parse/auth maliyeti getirir ve A2 transparent modunda zaten `sock_diag` gereklidir.
- **Validation method:** `TEST-S-04` ve `TEST-S-05` genişletilerek MVP kapsamına alınır: (a) başka UID veya fake `sock_diag` cevabında SOCKS5 bağlantısının reddedildiği, (b) `CONNECT 127.0.0.1:22` / `CONNECT 169.254.169.254:80` isteklerinin DNS sonrası da engellendiği test edilir.
- **MVP blocker:** **Yes**
- **Estimated remediation effort:** 2–3 gün

---

<a id="sec-002"></a>
### `SEC-002` — `dpissoff-helper` `CAP_NET_ADMIN` Etki Alanı, Port Sahipliği TOCTOU ve Grup Kötüye Kullanımı

- **Finding ID:** `SEC-002`
- **Title:** `dpissoff-helper` `CAP_NET_ADMIN` init-netns yetki sınırı, port doğrulama TOCTOU yarış durumu ve `dpissoff` grubu suistimali
- **Severity:** **HIGH**
- **Confidence:** Yüksek
- **Status:** Tasarım Riski (Doğrulandı)
- **Affected architecture:** A2 (Beta)
- **Affected files and line numbers:**
  - [docs/SECURITY.md](file:///home/tuncay/Projects/DPIssOff/docs/SECURITY.md#L23), [L31-L40](file:///home/tuncay/Projects/DPIssOff/docs/SECURITY.md#L31-L40), [L49-L66](file:///home/tuncay/Projects/DPIssOff/docs/SECURITY.md#L49-L66)
  - [docs/THREAT_MODEL.md](file:///home/tuncay/Projects/DPIssOff/docs/THREAT_MODEL.md#L76), [L84-L89](file:///home/tuncay/Projects/DPIssOff/docs/THREAT_MODEL.md#L84-L89)
  - [docs/adr/0003-privileged-helper-and-nft-access.md](file:///home/tuncay/Projects/DPIssOff/docs/adr/0003-privileged-helper-and-nft-access.md#L9-L12)
- **Requirement affected:** `REQ-S02`, `REQ-S09`, `REQ-S11`, `REQ-I03`
- **Threat model details:**
  - **Saldırı ön koşulları:** (a) Aynı UID içinde çalışan veya ele geçirilmiş `dpissoffd` / kötü niyetli kullanıcı süreci (`dpissoff` grubu üyesi); veya (b) `dpissoff-helper` içinde C `libnftables` veya netlink parser zafiyeti tetikleyen zararlı girdi.
  - **Güven sınırı:** `dpissoff` grubundaki yetkisiz kullanıcı (`UID 1000`) ↔ `CAP_NET_ADMIN` taşıyan `dpissoff-helper` (`init_net` ağ yığını).
  - **Mevcut önlem ve yeterliliği:** `SO_PEERCRED`, regex unit adı doğrulaması, `/sys/fs/cgroup/...` `stat()` UID kontrolü ve `sock_diag` port sahipliği kontrolü planlanmış; ancak aşağıda açıklanan 4 boşluk kalmaktadır.
- **Root cause:** `CAP_NET_ADMIN`'in gerçek sistem etki alanının küçümsenmesi, IPC bağlantısı ile port/cgroup yaşam döngüsü arasındaki zaman boşlukları ve `dpissoff` grubu erişim modelinin `helper.sock`'u tüm grup üyelerine açması.
- **Technical explanation:**
  1. **`dpissoffd` ele geçirilirse ne olur?** Tehdit modelinin sorduğu gibi, `dpissoffd` (veya aynı `UID`'deki zararlı bir süreç) doğrudan `helper.sock`'a `AddScopeRule` gönderebilir. Helper yalnızca o `UID`'nin kendi cgroup'larına ve portlarına izin verse de: (a) `UID 1000`'in **aynı UID içindeki** herhangi bir scope adı formatına uyan cgroup'una (eğer unit adını kendisi üretip scope oluşturabilirse) veya `UID 1000`'in başka bir yerel servis portuna yönlendirme yapabilir; (b) `COMPAT-001` nedeniyle `flags owner` varsa sistemdeki root `nft flush ruleset` işlemini bloke edebilir; (c) helper'ın kendisinde (ör. C `libnftables` içinde) bir bellek güvenliği hatası tetiklenirse saldırgan `init_net` içinde tam **`CAP_NET_ADMIN`** kazanır (Linux'ta `CAP_NET_ADMIN` ile tüm sistem trafiği yönlendirilebilir, VPN/routing/XFRM/tüm nftables kuralları değiştirilebilir — sadece `inet dpissoff` ile kısıtlı değildir).
  2. **Port sahipliği TOCTOU:** Helper `AddScopeRule(unit, port)` anında `sock_diag` ile `port`'un `peer_uid`'ye ait olduğunu doğrular. Ancak `dpissoffd` o dinleyici soketi sonradan kapatıp aynı portta başka bir işlem (veya aynı UID/sistem servisi çakışması) açılırsa helper kuralı bunu algılamaz.
  3. **Symlink / Mount / Cgroup Path Varsayımı:** `SECURITY.md:35-36` sabit `/sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service/app.slice/<unit>` yolunu kurup `stat()` yapar. Helper `O_NOFOLLOW` + `lstat()` veya `openat2(RESOLVE_NO_SYMLINKS)` kullanmazsa veya `systemd` cgroup hiyerarşisi özel slice kullanıyorsa hata doğar. Ayrıca `helper` kural ekledikten sonra `dpissoffd` exec gate'i açıp cgroup'u boşaltırsa kural yaşamaya devam eder (helper `cgroup.events` izlemez).
  4. **Sandboxing direktif çelişkisi:** `SECURITY.md:65` `SystemCallFilter=@system-service` ve `ProtectControlGroups=yes` yazar; ancak `@system-service` grubunun içinden `netlink` (`socket`/`sendmsg`/`recvmsg` + `CAP_NET_ADMIN`) ve `nft` akışının izinli kalması ile `AF_NETLINK` + `NETLINK_NETFILTER` + `NETLINK_SOCK_DIAG` erişiminin test edilmesi gerekir.
- **Impact:** Helper ele geçirilmesi sistem genelinde ağ ele geçirme (tam `CAP_NET_ADMIN`) riskidir; port TOCTOU ve grup bazlı suistimal `REQ-S02` ve `REQ-S11` garantilerini zayıflatır.
- **Recommended remediation:**
  1. `dpissoff-helper` içinde **C `libnftables` yerine saf Rust netlink (`nftnl` olmadan doğrudan `AF_NETLINK` `NETLINK_NETFILTER` mesaj üretimi)** kullanarak memory-unsafe C kütüphanesini TCB'den tamamen çıkarın (`ARCH-002`).
  2. Helper, `AddScopeRule` sırasında cgroup dizinini `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW)` ile açıp `fstat()` ile `st_uid == peer_uid` doğrulamalı; `nft` kuralını ise bu açık dirfd veya doğrulanmış cgroup ID/path üzerinden atomik yüklemelidir.
  3. `helper` her kural için portun **yalnızca bir kez** değil, kural aktifken belirli aralıkla (veya kural eklerken `sock_diag` ile **soket inode / cookie** kaydedip bağlantının kapanıp kapanmadığını izleyerek) ya da helper ↔ daemon kalıcı Unix soketi üzerinden soketin SCM_RIGHTS ile değil `ephemeral` rastgele yüksek port (`49152–65535`) kullanımının zorunlu kılınmasıyla korunmalıdır. (Not: Linux'ta `/proc/sys/net/ipv4/ip_local_port_range` dışındaki veya `bind()` edilmiş dinleyici portun `sock_diag` inode'u helper'da tutulursa başka bir soketin aynı portu devralması `inode` değişikliğiyle yakalanır!)
  4. `helper.toml` içinde izinli port alt sınırı (`min_port = 1024` veya `>= 32768`) zorunlu kılın; iyi bilinen sistem portlarına (`< 1024`) yönlendirmeyi kesin reddedin.
- **Alternative remediation:** Multi-user olmayan tek kullanıcılı Arch masaüstü kurulumlarında `dpissoff` grubu yerine `polkit` veya belirli UID whitelisting kullanmak (`OQ-06`).
- **Validation method:** `TEST-S-02` ve `TEST-S-09` VM üzerinde: (a) `< 1024` port reddi, (b) cgroup symlink enjeksiyon denemesi, (c) dinleyici soket kapatılıp başka soketle değiştirildiğinde inode/kural temizliği, (d) `SystemCallFilter=@system-service` altında `dpissoff-helper` tüm netlink çağrılarının çalıştığı test edilir.
- **MVP blocker:** No (Beta Blocker: **Yes**)
- **Estimated remediation effort:** 3–5 gün

---

<a id="arch-002"></a>
### `ARCH-002` — `libnftables` `GPL-2.0-only` Lisans Çelişkisi ve Netlink Soket Ömrü Yanılgısı

- **Finding ID:** `ARCH-002`
- **Title:** `libnftables` kütüphanesi `GPL-2.0-only` lisanslıdır (`ADR-0010` Seçenek A `GPL-3.0-or-later` ve Seçenek B `Apache-2.0` ile uyumsuz); ayrıca `nft_ctx` kalıcı `flags owner` garantisi vermez
- **Severity:** **HIGH**
- **Confidence:** Yüksek (Netfilter `COPYING` / SPDX doğrulaması ve `libnftables` dokümantasyonu)
- **Status:** Tasarım Çelişkisi (Doğrulandı)
- **Affected architecture:** A2 (Beta) ve Proje Lisanslama (`P1` öncesi `T0.6`)
- **Affected files and line numbers:**
  - [docs/adr/0010-license.md](file:///home/tuncay/Projects/DPIssOff/docs/adr/0010-license.md#L9-L11)
  - [docs/LICENSE_ANALYSIS.md](file:///home/tuncay/Projects/DPIssOff/docs/LICENSE_ANALYSIS.md#L34-L37), [L65-L66](file:///home/tuncay/Projects/DPIssOff/docs/LICENSE_ANALYSIS.md#L65-L66)
  - [docs/adr/0003-privileged-helper-and-nft-access.md](file:///home/tuncay/Projects/DPIssOff/docs/adr/0003-privileged-helper-and-nft-access.md#L12), [L24](file:///home/tuncay/Projects/DPIssOff/docs/adr/0003-privileged-helper-and-nft-access.md#L24)
- **Requirement affected:** `REQ-S10`, `REQ-S12`
- **Evidence:**
  - `ADR-0010:10`: "Seçenek A: `GPL-3.0-or-later` (güçlü copyleft; ... GPLv2+ sistem kütüphaneleriyle uyumlu olabilir)."
  - `LICENSE_ANALYSIS.md:37`: "`libnftables` kütüphanesi GPLv2 (veya üstü değil, kontrol edilmeli!) lisanslıdır."
  - `nftables` resmi kaynak ağacı `COPYING` ve SPDX kimliği: `nftables` / `libnftables` **`GPL-2.0-only`**'dir ("or any later version" ibaresi YOKTUR).
  - `GPL-2.0-only` ile `GPL-3.0-or-later` birbirleriyle uyumsuzdur (GPLv2-only kodu GPLv3'lü bir projeye bağlanamaz; yalnızca `GPL-2.0-or-later` veya `GPL-2.0-only` uyumludur). `Apache-2.0` da `GPL-2.0-only` ile uyumsuzdur.
  - `libnftables` dokümantasyonu: `nft_ctx` kalıcı bir `flags owner` sahibi netlink soketini açık tutmak için tasarlanmamıştır (her komut çağrısında netlink oturumu açıp kapatabilir; ayrıca C FFI unsafe yüzeyi ekler).
- **Root cause:** `libnftables`'ın `GPLv2+` olabileceği varsayımıyla `ADR-0010`'un iki seçeneğinin (`GPL-3.0-or-later` veya `MIT OR Apache-2.0`) ikisinin de `libnftables` ile çatışmasının fark edilmemesi.
- **Technical explanation:** Eğer `dpissoff-helper`, `libnftables`'a dinamik/statik bağlanırsa: (1) `ADR-0010` Seçenek A (`GPL-3.0-or-later`) **hukuken geçersiz** kalır, (2) `ADR-0010` Seçenek B (`MIT OR Apache-2.0`) yalnız `MIT` kısmıyla kurtulabilir ama `Apache-2.0` ile çakışır. Tek uyumlu yol ya `GPL-2.0-only` seçmek ya da `libnftables` C FFI'ından tamamen vazgeçip **saf Rust netlink (`NETLINK_NETFILTER` / `nfnetlink` batch mesajları)** kullanmaktır. Saf Rust netlink hem `MIT OR Apache-2.0` hem `GPL-3.0-or-later` ile %100 uyumludur, hem de netlink soketinin ömrünü doğrudan Rust kodunda kontrol etmeyi sağlar ve `dpissoff-helper`'dan C FFI güvenlik riskini kaldırır.
- **Impact:** `T0.6` lisans seçimi yanlış öncülle yapılırsa `P1` başlangıcında lisans/dağıtım sorunu ve `cargo-deny` çakışması doğar; A2'de C FFI bellek güvenliği yüzeyi büyür.
- **Recommended remediation:** `libnftables` C FFI adayını `ADR-0003`'ten çıkarın; `dpissoff-helper` için **saf Rust `AF_NETLINK` (`NETLINK_NETFILTER`)** katmanını birincil ve tek yöntem olarak belirleyin. Böylece `ADR-0010`'da `MIT OR Apache-2.0` veya `GPL-3.0-or-later` seçeneklerinden herhangi biri `libnftables` kısıtı olmadan serbestçe seçilebilir.
- **Alternative remediation:** İlla `libnftables` kullanılacaksa, projenin (veya en azından `dpissoff-helper` + ortak `dpissoff-ipc` dağıtımının) **`GPL-2.0-only`** lisanslanması gerekir; bu da standart `Apache-2.0` Rust crate'leriyle (GPLv2-only ↔ Apache-2.0 uyumsuzluğu nedeniyle) `cargo-deny` çatışması çıkarır! Bu nedenle saf Rust netlink tek temiz çözümdür.
- **Validation method:** `T0.4` kapsamında saf Rust netlink PoC'unun kernel `inet` tablosuna `socket cgroupv2` kuralı ekleyip sildiği doğrulanır; `cargo-deny check licenses` çalıştırılır.
- **MVP blocker:** No (`T0.6` P1 öncesi lisans netleştirme için gereklidir; A2 Beta için **Yes**)
- **Estimated remediation effort:** 2–3 gün

---

<a id="perf-001"></a>
### `PERF-001` — Kaynak Bütçelerinde Matematiksel Çelişkiler (`FD`, `MemoryMax`, `TasksMax`)

- **Finding ID:** `PERF-001`
- **Title:** `max_connections = 4096` hedefi `LimitNOFILE=8192` sınırını aşar; `1024–4096` bağlantıda RAM ve `TasksMax=256` bütçeleri tutarsızdır
- **Severity:** **HIGH**
- **Confidence:** Yüksek (Matematiksel hesaplama)
- **Status:** Tasarım Çelişkisi (Doğrulandı)
- **Affected architecture:** A1 ve A2 (`dpissoffd`)
- **Affected files and line numbers:**
  - [docs/PERFORMANCE.md](file:///home/tuncay/Projects/DPIssOff/docs/PERFORMANCE.md#L19-L20), [L27](file:///home/tuncay/Projects/DPIssOff/docs/PERFORMANCE.md#L27), [L31](file:///home/tuncay/Projects/DPIssOff/docs/PERFORMANCE.md#L31)
  - [docs/SECURITY.md](file:///home/tuncay/Projects/DPIssOff/docs/SECURITY.md#L75), [L86-L87](file:///home/tuncay/Projects/DPIssOff/docs/SECURITY.md#L86-L87)
  - [docs/MVP_SPECIFICATION.md](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L94)
- **Requirement affected:** `REQ-P01`, `REQ-P02`, `REQ-S08`
- **Evidence:**
  - `PERFORMANCE.md:31`: `File Descriptor tüketimi = 2 / aktif bağlantı + ≤ 32 sabit`.
  - `PERFORMANCE.md:27` & `MVP_SPECIFICATION.md:94`: `max_connections` varsayılan `1024`, üst sınır `4096` (`v1.0` hedefi `4096`).
  - `SECURITY.md:75`: `dpissoffd.service` sınırları: `MemoryMax=128M`, `TasksMax=256`, `LimitNOFILE=8192`.
  - `PERFORMANCE.md:20`: `100` eşzamanlı bağlantıda `≤ 50 MiB` (MVP) / `≤ 30 MiB` (`v1.0`).
- **Root cause:** `LimitNOFILE`, `MemoryMax` ve `TasksMax` systemd unit kotalarının `max_connections = 4096` üst sınırıyla ve Tokio'nun varsayılan çalışma zamanı parametreleriyle çarpıştırılmadan seçilmesi.
- **Technical explanation:**
  1. **FD Aşımı:** Her proxied TCP bağlantısı en az **2 soket FD** (istemci + upstream) gerektirir. `4096` bağlantı = `8192` bağlantı FD'si + `~32` sabit FD (`epoll`, `eventfd`, v4/v6 dinleyiciler, `control.sock`, `helper.sock`, `pidfd`, `inotify/cgroup.events`, DNS soketi) = **`≥ 8224` FD**! `LimitNOFILE=8192` olduğunda daemon `~4080` bağlantıda `EMFILE` hatasıyla yeni bağlantıları (ve hatta DNS/IPC'yi) reddetmeye başlar. Üstelik `sessions` veya çoklu oturum (`ARCH-001`) için ekstra dinleyici FD'leri eklendiğinde sabit FD bütçesi `32`'yi de aşar.
  2. **Bellek Aşımı (`MemoryMax=128M`):** Bağlantı başına `tokio::io::copy_bidirectional` varsayılan çift yönlü iki adet `8 KiB` tampon (`16 KiB`), ilk handshake sırasında `16 KiB` ClientHello tamponu, ayrıca `TcpStream` çekirdek/userspace task state (`~2–4 KiB`) ile bağlantı başı `~20–36 KiB` userspace belleği oluşur. `4096` eşzamanlı bağlantıda: `4096 × 36 KiB ≈ 144 MiB` + idle RSS (`12–20 MiB`) = **`156–164 MiB` > `MemoryMax=128M`**! `systemd` cgroup OOM killer'ı tüm `dpissoffd` sürecini öldürür.
  3. **`TasksMax=256` ve `getaddrinfo`:** Tokio `spawn_blocking` (`getaddrinfo` ve `systemd-run` beklemeleri için) varsayılan olarak **`max_blocking_threads = 512`** kullanır (`tokio::runtime::Builder` varsayılanı). DNS yoğun bir anda bloklanan `getaddrinfo` çağrıları `256` thread sınırına ulaşırsa systemd `EAGAIN` döner ve yeni görev/süreç spawn'ı kırılır.
- **Impact:** Yüksek yük altında `v1.0` (`4096` bağlantı) hedefi matematiksel olarak imkânsızdır; OOM veya `EMFILE` / `EAGAIN` çökmesi yaşanır.
- **Recommended remediation:**
  1. `LimitNOFILE` değerini **`16384`** (veya `max_connections * 2 + 256` formülüne göre; örn. `max_connections = 4096` için `16384`) yapın.
  2. `MemoryMax` değerini `max_connections = 4096` desteklenecekse **`256M`** (`MemoryHigh=192M`) olarak güncelleyin veya `max_connections` üst sınırını `2048` (`MemoryMax=128M` altında kalacak şekilde) olarak yeniden bütçeleyin.
  3. Tokio builder'da `.max_blocking_threads(32)` (veya `64`) sabitleyin ve `getaddrinfo` için ayrı bir `Semaphore` (ör. maks. `32` eşzamanlı DNS sorgusu) koyun; `TasksMax=128` veya `256` altında kalmayı garanti edin.
  4. ClientHello okuma tamponunu handshake bitince hemen `drop()` edin (`copy_bidirectional` sırasında sabit küçük tampon ör. `2 × 4 KiB` veya `2 × 8 KiB` boyutunu açıkça belirtin).
- **Alternative remediation:** MVP ve `v1.0` için gerçekçi masaüstü bağlantı sınırını `1024` (`LimitNOFILE=4096`, `MemoryMax=128M`) olarak sabitlemek.
- **Validation method:** `TEST-S-07` ve `TEST-P-02` içinde yerel mock sunucuya karşı `1024` ve `4096` eşzamanlı açık bağlantı + aktif veri transferi yük testi koşulup `VmHWM`, `ls /proc/<pid>/fd | wc -l` ve thread sayısı ölçülür.
- **MVP blocker:** No (`v1.0` Blocker: **Yes**; MVP'de `max_connections=1024` için `2048+64=2112 < 8192` sığar ama `TasksMax` ve tampon boyutları netleştirilmelidir)
- **Estimated remediation effort:** 1 gün

---

<a id="iso-001"></a>
### `ISO-001` — A1 `systemd` Scope Yanılsaması ve Uygulama İzolasyonu Boşlukları

- **Finding ID:** `ISO-001`
- **Title:** A1'de `systemd` user scope ağ izolasyonu sağlamaz; `app.slice` varsayımı eksik flag içerir ve `xdg-open`/Flatpak/D-Bus kaçışları tam kapatılmamıştır
- **Severity:** **HIGH**
- **Confidence:** Yüksek (`EXP-04` ve doküman incelemesiyle doğrulandı)
- **Status:** Tasarım Riski (Doğrulandı)
- **Affected architecture:** A1 (MVP) ve A2 (Beta)
- **Affected files and line numbers:**
  - [README.md](file:///home/tuncay/Projects/DPIssOff/README.md#L16), [L20](file:///home/tuncay/Projects/DPIssOff/README.md#L20)
  - [docs/APP_ISOLATION.md](file:///home/tuncay/Projects/DPIssOff/docs/APP_ISOLATION.md#L45-L47), [L60](file:///home/tuncay/Projects/DPIssOff/docs/APP_ISOLATION.md#L60), [L67-L69](file:///home/tuncay/Projects/DPIssOff/docs/APP_ISOLATION.md#L67-L69)
  - [docs/MVP_SPECIFICATION.md](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L53)
- **Requirement affected:** `REQ-I01`, `REQ-I02`, `REQ-F01`, `REQ-F04`, `REQ-F21`
- **Evidence:**
  - `README.md:16`: "Discord: Aktif (yalnızca kendi izole `systemd` scope'u içinde)".
  - `APP_ISOLATION.md:45-47`: "`systemd --user` altında kullanıcı scope'ları tipik olarak `user.slice/user-<UID>.slice/user@<UID>.service/app.slice/dpissoff-...scope` hiyerarşisindedir."
  - `MVP_SPECIFICATION.md:53` & `ADR-0004:10`: `systemd-run --user --scope` çağrısında **`--slice=app.slice`** bayrağı açıkça belirtilmemiştir (`systemd-run --user --scope` varsayılan olarak `app.slice` altına koyar ama kullanıcı ortamında slice değişirse `level 5` kuralı sessizce eşleşmez).
  - `EXP-04`: Mevcut Arch Linux ortamında `cat /proc/self/cgroup` çıktısı `0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.chromium.Chromium-4367.scope` (5 seviye) olarak doğrulandı.
  - `APP_ISOLATION.md:60`: Single-instance tespiti yalnız `/proc/<pid>/exe` hedeflerine bakar; Electron uygulamaları veya wrapper scriptler (`/usr/bin/discord` -> `/usr/lib/discord/Discord` veya asıl binary) ile `.desktop`/symlink/AppImage mount path farklarında `exe` eşleşmeyebilir (`OQ-13`).
- **Root cause:** (1) A1'deki süreç izolasyonu (`systemd` scope) ile ağ trafiği yakalamanın (`--proxy-server` flag'i) kavramsal olarak birleştirilmesi; (2) cgroup seviye sabitlemesinin açık `--slice=app.slice` ile garanti altına alınmaması; (3) masaüstü D-Bus/portal ve single-instance mekanizmalarının `/proc/*/exe` ötesindeki davranışları.
- **Technical explanation:**
  1. **A1'de "izole scope" yanılsaması:** A1 MVP'de `systemd` user scope **ağ izolasyonu sağlamaz**. Yalnızca süreçleri gruplamaya, `dpissoff stop` ile tüm alt süreçleri öldürmeye ve CPU/RAM muhasebesine yarar. A1'de ağ yönlendirmesi tamamen `--proxy-server` CLI flag'ine bağımlıdır; bu flag'i yok sayan her alt süreç (Node.js `https`, native UDP, updater) doğrudan internete çıkar (seçilmeyen uygulamalar etkilenmez ama **seçilen uygulamanın trafiğinin kapsanması** garantili değildir).
  2. **A2'de `level 5` kırılganlığı:** `systemd-run --user --scope` açıkça `--slice=app.slice` ve `--unit=dpissoff-...scope` ile çağrılmazsa veya başka bir slice altında başlatılırsa `socket cgroupv2 level 5 "user.slice/.../app.slice/..."` kuralı **hiçbir paketle eşleşmez** (sessiz bypass başarısızlığı).
  3. **D-Bus aktivasyonu ve `xdg-open`:** Uygulama bir link açtığında D-Bus üzerinden zaten çalışan tarayıcıyı çağırırsa sorun olmaz; ancak D-Bus aktivasyonu yoksa tarayıcı alt süreç olarak scope içinde doğar (`R-06`). Tersine, uygulama kendi içinden başka bir D-Bus/systemd servisini tetiklerse (örn. `xdg-desktop-portal`, `gvfs`, veya Flatpak `flatpak-spawn`), o çağrılar **scope dışındaki** servisin cgroup'unda çalışır ve DPIssOff kapsamından çıkar.
  4. **Single-instance `/proc/*/exe` kör noktası:** Birçok Arch paketi `/usr/bin/discord` bir shell wrapper veya symlink'tir; çalışan sürecin `/proc/<pid>/exe` değeri `/opt/discord/Discord` veya `/usr/lib/discord/Discord` olur. Profilde `exec = "/usr/bin/discord"` yazıyorsa `readlink("/proc/<pid>/exe")` ile eşleşmeyebilir ve DPIssOff çalışan örneği kaçırıp `exit 6` vermez.
- **Impact:** A1'de kullanıcı yanlışlıkla "tam uygulama izolasyonu var" izlenimine kapılabilir; A2'de slice kayması tüm yakalamayı bozabilir; wrapper/symlink farkı single-instance korumasını aşabilir.
- **Recommended remediation:**
  1. Tüm dokümanlarda A1 için "scope ağ izolasyonu" ifadesini düzeltin: A1 = **süreç grubu yönetimi + proxy flag enjeksiyonu**; gerçek kernel seviyesi cgroup ağ yakalaması yalnız A2'dir.
  2. Launcher'da daima `--slice=app.slice` ve `--unit=dpissoff-<profile>-<8hex>.scope` kullanın ve helper kural eklerken `realpath`/cgroup dizin derinliğini doğrulayın.
  3. Single-instance taramasında hem profil `exec` yolunun `canonicalize()` (symlink çözümleme) değerini, hem de wrapper betiklerin içindeki hedef ikili veya süreçlerin `comm` / `cmdline[0]` / lockfile (Discord için `$XDG_CONFIG_HOME/discord/SingletonLock` gibi profil bazlı opsiyonel alan) kontrolünü birleştirin (`T0.5`'te doğrulanacak).
  4. Shell wrapper script'leri (`#!/bin/sh`) `REQ-S07` ile çelişmeden çalıştırabilmek için `/usr/bin/discord`'un ELF ikili mi yoksa wrapper script mi olduğunu `T0.2`/`T0.5`'te kontrol edin ve `discord.toml` içinde gerçek ELF yolunu veya desteklenen argüman geçişini doğrulayın.
- **Alternative remediation:** `systemd` `StartTransientUnit` D-Bus çağrısında `Slice="app.slice"` özelliğini zorunlu kılmak.
- **Validation method:** `T0.2` & `T0.5` ile Arch `/usr/bin/discord` incelenir; `TEST-I-04` içine symlink + shell wrapper + çalışan örnek senaryoları eklenir.
- **MVP blocker:** **Yes** (en azından `canonicalize()` + `--slice=app.slice` + A1 scope dokümantasyon netleştirmesi ve `T0.2` wrapper kontrolü)
- **Estimated remediation effort:** 2–3 gün

---

<a id="compat-002"></a>
### `COMPAT-002` — UDP/Ses Desteğinin `v1.0` Sonrasına Ertelenmesi Discord'un Ana Kullanım Senaryosunu Tehdit Eder

- **Finding ID:** `COMPAT-002`
- **Title:** Discord sesli/görüntülü görüşme (UDP) desteğinin MVP, Beta ve `v1.0` dışına çıkarılması ürünün temel amacını zayıflatabilir
- **Severity:** **HIGH**
- **Confidence:** Orta-Yüksek (`T0.1` ölçümü henüz yapılmadığı için ISP UDP engelleme durumu `[UNKNOWN]`)
- **Status:** Kapsam Riski (Doğrulandı; teknik sınır belgelenmiş ama ürün etkisi kritik)
- **Affected architecture:** A1 (MVP) ve A2 (Beta/`v1.0`)
- **Affected files and line numbers:**
  - [README.md](file:///home/tuncay/Projects/DPIssOff/README.md#L56)
  - [docs/DISCORD_COMPATIBILITY.md](file:///home/tuncay/Projects/DPIssOff/docs/DISCORD_COMPATIBILITY.md#L28-L30), [L47](file:///home/tuncay/Projects/DPIssOff/docs/DISCORD_COMPATIBILITY.md#L47), [L61-L62](file:///home/tuncay/Projects/DPIssOff/docs/DISCORD_COMPATIBILITY.md#L61-L62), [L74-L75](file:///home/tuncay/Projects/DPIssOff/docs/DISCORD_COMPATIBILITY.md#L74-L75)
  - [docs/REQUIREMENTS.md](file:///home/tuncay/Projects/DPIssOff/docs/REQUIREMENTS.md#L54) (`REQ-F17`)
- **Requirement affected:** `REQ-F17` (ve ürünün Discord kullanım hedefi)
- **Evidence:**
  - `DISCORD_COMPATIBILITY.md:61-62`: Sesli görüşme ve görüntülü görüşme A1 ve A2'de "Kısmi (UDP engeli yoksa çalışır, engelliyorsa **Desteklenmiyor**)".
  - `DISCORD_COMPATIBILITY.md:75`: "Eğer `T0.1`/`T0.2` testlerinde ses/görüntü UDP portlarının ISP tarafından aktif olarak engellendiği görülürse... kullanıcıya dürüstçe 'TCP sohbet/REST desteklenir, UDP ses engeli için A3 (`NFQUEUE`) aşaması gerekir' bilgisi verilir."
- **Root cause:** Stream proxy mimarisinin (A1/A2) doğası gereği UDP STUN/DTLS-SRTP/RTP paketlerini manipüle edememesi; buna karşın ilk gerçek dünya hedefinin ses/görüntü odaklı Discord seçilmesi.
- **Technical explanation:** Dokümanlar teknik olarak dürüsttür: stream-level TCP proxy ile UDP medya desync'i yapılamaz (`ADR-0005`). Ancak gerçek dünyada bir Discord kullanıcısı için "mesajlaşma açılıyor ama ses kanalları bağlanmıyor (RTC Connecting)" senaryosu, kullanıcı gözünde uygulamanın **çalışmaması** anlamına gelir. Eğer hedef ISP'ler (Türkiye senaryosu) Discord'un `*.discord.media` UDP medya portlarını veya STUN paketlerini de engelliyorsa (ya da Voice WS TCP 443 açıldıktan sonra UDP akışını kesiyorsa), A1 + A2 (`v0.1`..`v1.0`) Discord sesli görüşmeyi çözemeyecektir.
- **Impact:** Hedef ISP'lerde Discord ses UDP engeli mevcutsa, A1/A2 üzerine harcanacak `~40–60` günlük geliştirme çabası sonunda ürün Discord'un birincil kullanım amacını (sesli iletişim) karşılayamayabilir.
- **Recommended remediation:** `T0.1` (ISP ölçümü) ve `T0.2` (Discord ağ analizi) görevlerini **sert Mimari Kapı (Hard Architecture Gate)** yapın. Eğer `T0.1` hedef ISP'lerde UDP voice engeli tespit ederse, P1 kodlamasına başlamadan önce kapsamı şu iki yoldan birine karar verin:
  1. Ürün konumlandırmasını açıkça "yalnız TCP/TLS uygulamaları" olarak güncelleyip ilk hedef senaryoyu netleştirin, **VEYA**
  2. Discord sesli görüşme şartsa A2 yerine/yanına `NFQUEUE` tabanlı dar kapsamlı UDP/TCP paket motorunu (yalnız seçili cgroup `socket cgroupv2` eşleşmesiyle) erken değerlendirin (`A3` önceliklendirmesi).
- **Alternative remediation:** Discord'un ses bağlantısında TCP/TURN fallback'i destekleyip desteklemediğini `T0.2`'de kontrol etmek (resmî olmayan varsayımdır, doğrulanmalıdır).
- **Validation method:** `T0.1` ve `T0.2` kapsamında kontrollü bağlantıda Discord ses kanalı STUN/UDP el sıkışmasının ISP tarafından engellenip engellenmediğinin `tcpdump` ile ölçülmesi.
- **MVP blocker:** No (Ancak **Kodlama Öncesi P0 Ürün Viability Kapısıdır**)
- **Estimated remediation effort:** 1–2 gün (`T0.1` sırasında)

---

<a id="rel-001"></a>
### `REL-001` — Fail-Open İddiası ile A1 Fail-Closed Gerçeği, Mevcut Bağlantıların Kopması ve Global Mode Loop Riski

- **Finding ID:** `REL-001`
- **Title:** Fail-open garantisi A1'de geçerli değildir; A2 çökmesinde mevcut bağlantılar kopar, `conntrack` temizliği/mutabakatı ve `dpissoffd` cgroup kontrolü eksiktir
- **Severity:** **HIGH**
- **Confidence:** Yüksek
- **Status:** Tasarım Riski (Doğrulandı)
- **Affected architecture:** A1 ve A2
- **Affected files and line numbers:**
  - [docs/ADR-0007](file:///home/tuncay/Projects/DPIssOff/docs/adr/0007-fail-open-default.md#L9-L13)
  - [docs/SECURITY.md](file:///home/tuncay/Projects/DPIssOff/docs/SECURITY.md#L97-L102)
  - [docs/LIFECYCLE.md](file:///home/tuncay/Projects/DPIssOff/docs/LIFECYCLE.md#L31-L34), [L50](file:///home/tuncay/Projects/DPIssOff/docs/LIFECYCLE.md#L50)
  - [docs/ARCHITECTURE.md](file:///home/tuncay/Projects/DPIssOff/docs/ARCHITECTURE.md#L83), [L110](file:///home/tuncay/Projects/DPIssOff/docs/ARCHITECTURE.md#L110)
- **Requirement affected:** `REQ-S13`, `REQ-S10`, `REQ-I05`
- **Evidence:**
  - `SECURITY.md:101`: "A1 (MVP) `dpissoffd` çökmesi: Fail-open mümkün değil (doğal fail-closed)".
  - `LIFECYCLE.md:31-32`: "A2'de açık redirect edilmiş akışlar RST alır; yeni bağlantılar doğrudan internete gider."
  - `ARCHITECTURE.md:83` & `APP_ISOLATION.md:111`: Global Mode ve loop önleme, `dpissoffd`'nin `app.slice/dpissoffd.service` cgroup'unda çalışmasına güvenir.
- **Root cause:** "Fail-open default" ilkesinin hem proxy hem transparent katmanları kapsayan mutlak bir kurtarma garantisi gibi sunulması; çökme ve yeniden başlatma kenar durumlarının eksik modellenmesi.
- **Technical explanation:**
  1. **A1 Fail-Closed + Ephemeral Port Sorunu:** A1'de `dpissoffd` çökerse açık tüm proxy bağlantıları düşer ve `systemd` `Restart=on-failure` ile daemon'u yeniden başlatsa bile: (a) sabit port yerine ephemeral port (`ARCH-001`) kullanılıyorsa yeniden başlayan `dpissoffd` **farklı port** açacağından çalışan Discord örneği artık hiç bağlanamaz (yeniden başlatılması gerekir); (b) sabit port kullanılsa bile aktif oturum state'i kaybolmuştur.
  2. **A2 Çökmesi & Mevcut TCP / Conntrack Durumu:** Helper veya daemon öldüğünde `nft` kurallarının silinmesi **yalnızca yeni TCP SYN bağlantılarını** doğrudan internete çıkarır. Halihazırda `redirect` üzerinden NAT edilmiş (conntrack kaydı `127.0.0.1:47011`'e çevrilmiş) mevcut TCP bağlantıları (ör. Discord Gateway WebSocket) daemon öldüğü anda `RST`/`EOF` ile **kopar**. `nft` kuralının silinmesi mevcut `conntrack` akışını eski doğrudan hedefe çeviremez; uygulama yeniden `connect()` yapana kadar kesinti yaşanır.
  3. **`dpissoffd` Cgroup Sabitliği ve Routing Loop (`R-13`):** Kullanıcı `dpissoffd`'yi `systemd --user` servisi yerine CLI'dan manuel (`dpissoffd` doğrudan terminalden) çalıştırırsa süreç `app.slice/dpissoffd.service` içinde değil terminal scope'unda çalışır! Global Mode (`v1.0`) `cgroup != dpissoffd.service` varsaydığı için `dpissoffd`'nin kendi upstream soketleri **kendi dinleyicisine geri yönlenir (routing loop)** ve FD tükenene kadar döngüye girer.
  4. **Yarım Başlangıç / IPC Deadlock:** `dpissoffd` helper'dan `RuleAck` beklerken helper donarsa (veya IPC bağlantısı kilitlenirse) timeout tanımlanmamıştır; `systemd` exec gate sonsuza kadar bekleyebilir.
- **Impact:** A1'de çökme sonrası çalışan uygulama kalıcı ağsız kalabilir; A2'de Global Mode altında manuel başlatılan daemon sistemi kilitleyen routing loop üretebilir.
- **Recommended remediation:**
  1. Global Mode (`v1.0`) kuralında cgroup hariç tutmayı yalnız sabit isim (`dpissoffd.service`) ile değil, daemon'un başlangıçta kendi gerçek `/proc/self/cgroup` yolunu helper'a kanıtlayarak (`SO_PEERCRED` PID → `/proc/<pid>/cgroup` helper tarafından okunur) veya `SO_MARK`/ayrı bir `dpissoffd` kullanıcı/cgroup kontrolüyle güvenceye alın; ayrıca `dpissoffd` manuel çalıştırılırsa ya `systemd --user` altında çalışmayı zorunlu kılın ya da Global Mode'u reddedin.
  2. `helper_client` tüm IPC çağrılarına kısa timeout (ör. `2 s`) koymalıdır; timeout veya hatada yarım kalmış scope temizlenip fail-open çıkış yapılır.
  3. `dpissoffd` ile `dpissoff-helper` arasında keepalive/watchdog ve A1'de `systemd` `Restart=on-failure` + `StartLimitBurst` sınırlaması belirleyin; dokümanda "mevcut proxy/redirect bağlantıları kurtarılamaz, yalnızca yeni bağlantılar fail-open devam eder" gerçeğini netleştirin.
- **Alternative remediation:** A1'de tek-ikili mimari (daemonsuz `dpissoff run`, bkz. `ARCHITECTURE_REVIEW.md`) kullanılırsa daemon çökmesi tüm oturumu temiz sonlandırır ve stale port çelişkisi ortadan kalkar.
- **Validation method:** `TEST-R-01` ve `TEST-R-02`'ye (a) `SIGKILL` sonrası çalışan oturumun `status` raporu, (b) Global Mode'da terminalden başlatılmış daemon loop testi (`TEST-S-10`), (c) helper yanıt vermediğinde 2s timeout + yarım scope temizliği eklenir.
- **MVP blocker:** No (Beta Blocker: **Yes**)
- **Estimated remediation effort:** 2–3 gün

---

<a id="sec-003"></a>
### `SEC-003` — Kullanıcı Servisinde `PrivateTmp=yes` Kısıtlı Userns Çekirdeklerinde `226/NAMESPACE` Hatası Verir

- **Finding ID:** `SEC-003`
- **Title:** `dpissoffd.service` (`systemd --user`) içindeki `PrivateTmp=yes` direktifi `userns` kısıtlı sistemlerde servisin başlamasını engeller
- **Severity:** **MEDIUM**
- **Confidence:** Yüksek (Resmî systemd.exec(5) belgelemesiyle doğrulandı)
- **Status:** Tasarım Hatası (Doğrulandı)
- **Affected architecture:** A1 (MVP) ve A2 (Beta)
- **Affected files and line numbers:**
  - [docs/SECURITY.md](file:///home/tuncay/Projects/DPIssOff/docs/SECURITY.md#L75)
- **Requirement affected:** `REQ-X01`, `REQ-S01`
- **Evidence:**
  - `SECURITY.md:75`: "...bunun yerine kullanıcı unit'inde `NoNewPrivileges=yes`, `PrivateTmp=yes`, `MemoryMax=128M`, `TasksMax=256`, `LimitNOFILE=8192` gibi kaynak kotaları kullanılır."
  - Resmî `systemd` / `systemd.exec(5)` davranışı: Unprivileged `systemd --user` servislerinde `PrivateTmp=yes` gibi mount namespace gerektiren direktifler, kullanıcının yeni mount namespace açabilmesi için örtük olarak `PrivateUsers=yes` (unprivileged user namespace) gerektirir. Arch Linux `linux-hardened` çekirdeğinde veya `kernel.unprivileged_userns_clone=0` ayarlı sistemlerde servis `Failed to set up mount namespacing` (`status=226/NAMESPACE`) ile başlamadan çöker!
  - Ayrıca `dpissoffd` zaten geçici dosya (`/tmp`) kullanmamakta, runtime soketi için `$XDG_RUNTIME_DIR/dpissoff/` kullanmaktadır; `PrivateTmp=yes` ayrıca X11/Wayland/D-Bus veya başka araçların `/tmp` altındaki soketleriyle (gerekirse) beklenmedik izolasyon çıkarabilir.
- **Root cause:** Sistem unit direktifi olan `PrivateTmp=yes`'in `systemd --user` unit'inde unprivileged userns bağımlılığı düşünülmeden eklenmesi.
- **Technical explanation:** `dpissoff` özellikle `linux-hardened` veya `userns` kapalı ortamlarda da çalışabilmelidir (A1 ve A2 `userns`'e bağımlı değildir; sadece test lab'ı `userns` kullanır). `dpissoffd.service` içine `PrivateTmp=yes` koymak gereksiz yere unprivileged userns bağımlılığı yaratır.
- **Impact:** `kernel.unprivileged_userns_clone=0` olan Arch (`linux-hardened`) veya sertleştirilmiş kurumsal sistemlerde `dpissoffd.service` hiç başlayamaz.
- **Recommended remediation:** `dpissoffd.service` user unit'inden `PrivateTmp=yes` direktifini kaldırın; bunun yerine `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes` ve `XDG_RUNTIME_DIR` (`0700` dizin) kullanın.
- **Alternative remediation:** İlla kullanılacaksa `PrivateTmp=yes` yerine yalnızca servis gereksinimi belgelenir (gereksiz olduğu için önerilmez).
- **Validation method:** `kernel.unprivileged_userns_clone=0` ayarlı bir test VM'inde `systemctl --user start dpissoffd.service` başlatılarak `226/NAMESPACE` hatası alınmadığı doğrulanır.
- **MVP blocker:** No (ancak P3 `T3.6` unit dosyası yazılmadan düzeltilmeli)
- **Estimated remediation effort:** 0.5 gün

---

<a id="arch-003"></a>
### `ARCH-003` — Tek Geliştirici MVP'si İçin Erken 5 Crate + Always-On Daemon + IPC Karmaşıklığı

- **Finding ID:** `ARCH-003`
- **Title:** `T0.1`/`T0.2` saha doğrulamaları yapılmadan MVP (`v0.1`) için 5 crate, her zaman açık daemon, IPC protokolü ve `sessions.json` mutabakatı tasarlanmış
- **Severity:** **MEDIUM**
- **Confidence:** Orta-Yüksek
- **Status:** Mimari Aşırı Mühendislik (Over-engineering)
- **Affected architecture:** A1 (MVP)
- **Affected files and line numbers:**
  - [docs/REPOSITORY_STRUCTURE.md](file:///home/tuncay/Projects/DPIssOff/docs/REPOSITORY_STRUCTURE.md#L18-L80)
  - [docs/ARCHITECTURE.md](file:///home/tuncay/Projects/DPIssOff/docs/ARCHITECTURE.md#L149-L170)
  - [docs/DEVELOPMENT_ROADMAP.md](file:///home/tuncay/Projects/DPIssOff/docs/DEVELOPMENT_ROADMAP.md#L76-L89)
  - [docs/LIFECYCLE.md](file:///home/tuncay/Projects/DPIssOff/docs/LIFECYCLE.md#L45-L51)
- **Requirement affected:** `REQ-F10`, `REQ-U02`, `R-17`
- **Evidence:**
  - `DEVELOPMENT_ROADMAP.md`: P1–P3 toplamı `24–34` tam zamanlı gün (`2x–3x` yarı zamanlı = `48–102` takvim günü) yalnız `v0.1` A1 MVP için tahmin ediliyor — henüz gerçek Discord/ISP uyumluluğu (`T0.1`/`T0.2`) bile doğrulanmamışken.
  - A1 MVP'de `dpissoffd` + `dpissoff-cli` + `dpissoff-ipc` (4-byte framing + JSON + `SO_PEERCRED`) + `sessions.json` crash reconciliation + `systemd --user` D-Bus/systemctl başlatma karmaşıklığı bulunuyor, oysa A1 zaten `systemd-run --user --scope` ile ön/arka plan alt süreci yönetebilir.
- **Root cause:** Gelecekteki GUI ve A2 Beta hedefinin soyutlamalarının (`dpissoffd`, `dpissoff-ipc`, `sessions.json`, `5 crate`) ilk hipotez doğrulama sürümü (`v0.1` MVP) içine erken çekilmesi.
- **Technical explanation:** `v0.1` MVP'nin birincil amacı stream düzeyi desync'in ve launcher modelinin işe yaradığını kanıtlamaktır (`MVP_SPECIFICATION.md:21-24`). `v0.1` aşamasında ayrı bir daemon, `control.sock` IPC protokolü, `dpissoff-ipc` crate'i ve `sessions.json` çökme mutabakatı yazmak hem `ARCH-001` hem `REL-001` gibi ek hata sınıfları üretir hem de teslim süresini uzatır. Eğer `dpissoff run discord` komutu kendi sürecinde (`tokio::select!`) ephemeral loopback SOCKS5 dinleyicisini açıp `systemd-run --user --scope` ile Discord'u başlatır ve süreç ömrünü takip ederse (ön planda veya `--detach`), tek oturumda daemon/IPC/state dosyası tamamen gereksizdir.
- **Impact:** Geliştirme süresi 2 katına çıkar; IPC ve state senkronizasyonu kaynaklı erken hatalar asıl DPI motoruna odaklanmayı geciktirir.
- **Recommended remediation:** `v0.1` için iki seçenekten birini seçin: (Önerilen) **Bağımsız Önerilen Mimari** (`ARCHITECTURE_REVIEW.md` Bölüm 23) ile `v0.1`'i `dpissoff-core` + `dpissoff` (2 crate, daemonsuz) olarak kurun; **VEYA** mevcut 5-crate daemon tasarımı korunacaksa en azından `dpissoff-helper` crate iskeletini ve `sessions.json` karmaşasını Beta'ya (`P4`) kadar erteleyin.
- **Alternative remediation:** Mevcut `DEVELOPMENT_ROADMAP.md` takvimini koruyup yalnız `T0.1`/`T0.2` sonuçlarını katı kapı yaparak `R-17` kapsamını sıkı kontrol etmek.
- **Validation method:** `P0` sonrası workspace crate sayısı ve `P1–P3` sprint süresinin gözden geçirilmesi.
- **MVP blocker:** No
- **Estimated remediation effort:** 2–3 gün (plan revizyonu)

---

<a id="proto-001"></a>
### `PROTO-001` — Desync Executor Kenar Durumları: `TCP_MAXSEG`, `2s` Bekleme ve Eksik Yaşam Döngüsü Zaman Aşımları

- **Finding ID:** `PROTO-001`
- **Title:** `TCP_MAXSEG` kalıcı throughput düşüşü yapar, `2 s` ClientHello beklemesi server-speaks-first protokolleri dondurur, half-close ve idle timeout belirtilmemiştir
- **Severity:** **MEDIUM**
- **Confidence:** Yüksek (`PROTOCOL_ANALYSIS.md` ve `EXP-03` ile doğrulandı)
- **Status:** Tasarım Eksikliği (Doğrulandı)
- **Affected architecture:** A1 ve A2 (`dpissoffd/src/executor.rs`)
- **Affected files and line numbers:**
  - [docs/PROTOCOL_ANALYSIS.md](file:///home/tuncay/Projects/DPIssOff/docs/PROTOCOL_ANALYSIS.md#L28-L35), [L71-L73](file:///home/tuncay/Projects/DPIssOff/docs/PROTOCOL_ANALYSIS.md#L71-L73)
  - [docs/MVP_SPECIFICATION.md](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L133-L136)
  - [docs/SECURITY.md](file:///home/tuncay/Projects/DPIssOff/docs/SECURITY.md#L87-L90)
- **Requirement affected:** `REQ-F06`, `REQ-S08`, `REQ-S13`, `REQ-P04`
- **Evidence:**
  - `PROTOCOL_ANALYSIS.md:33`: "`setsockopt(TCP_MAXSEG)` ile `MSS` düşürülürse... çok küçük değerler tüm bağlantı ömrü boyunca throughput'u düşürür." Buna rağmen `REQ-F06` (`REQUIREMENTS.md:43`) `mss` stratejisini **MVP MUST** olarak tutar.
  - `MVP_SPECIFICATION.md:133-135`: Bağlantı kurulduktan sonra ilk istemci verisinden `2 s` timeout içinde ClientHello/HTTP başlığı okunur; sonrasında `tokio::io::copy_bidirectional`.
  - `EXP-03`: İki ardışık `write()` çağrısı arasında alıcı/kuyruk zamanlamasına bağlı olarak kernel `TCP_NODELAY=1` açıkken bile yazmaları tek `recv()` içinde birleştirebilmektedir.
- **Root cause:** Handshake sonrası TCP akış davranışının (server-speaks-first, idle timeout, half-close `shutdown(SHUT_WR)`, `TCP_MAXSEG` ömrü) tam spesifikasyonunun yazılmamış olması.
- **Technical explanation:**
  1. **Server-speaks-first / Sessiz protokoller:** Uygulama bir SMTP/SSH/özel ikili soket açarsa ve sunucu önce banner gönderirken istemci sessiz beklerse, `dpissoffd` önce istemciden `2000 ms` veri beklediği için sunucunun gönderdiği banner istemciye iletilmez ve 2 saniye boyunca **deadlock/gecikme** oluşur.
  2. **`TCP_MAXSEG` ve `REQ-P04` çelişkisi:** Linux'ta `TCP_MAXSEG` `connect()` öncesi veya ilk segmentlerde küçük (ör. `40`–`88` byte) ayarlandığında tüm bağlantı boyunca küçük paket gönderilir; CDN dosya indirmede (veya upload'da) `REQ-P04` ("baseline'ın ≥%80 throughput") hedefini kolayca bozar (üstelik Linux'ta bağlantı kurulmuş sokette `TCP_MAXSEG` artışı her zaman MSS'i büyütmez).
  3. **Half-close (`SHUT_WR`) ve Idle Timeout:** `tokio::io::copy_bidirectional` iki yönü de izler, ancak bir taraf `FIN` (`shutdown(Write)`) gönderip diğer taraftan yanıt beklediğinde `timeout` yoksa yarı açık soketler saatlerce `max_connections` (`1024`) kotasını ve FD'leri işgal edebilir.
  4. **`split` zamanlaması (`EXP-03`):** Loopback üzerinde `recv()` davranışı wire segmentini yansıtmaz; gerçek arayüzde bile `tcp_write_xmit()` tail coalescing yapabileceği için `split` tek başına güvenilir değildir, yalnızca `tlsrec` (byte düzeyi TLSPlaintext bölme) veya belirgin gecikme/seçenekle birlikte anlamlıdır.
- **Impact:** Büyük dosya/CDN transferlerinde throughput çökmesi, TLS dışı protokollerde 2s takılma ve yarı açık bağlantılarda FD tükenmesi riski.
- **Recommended remediation:**
  1. `mss` stratejisini MVP `MUST` listesinden çıkarıp `SHOULD` / opsiyonel strateji yapın (yalnız kısa handshake akışları için uyarı ile).
  2. İlk okumada istemci verisiyle **eşzamanlı olarak upstream'den gelen veriyi de** (`select!` ile) dinleyin; upstream önce veri gönderirse (server-speaks-first) `2 s` beklemeden hemen fail-open `copy_bidirectional` moduna geçin.
  3. Bağlantılar için idle/half-close timeout (ör. `half_close_timeout = 30s`, yapılandırılabilir `idle_timeout`) tanımlayın.
- **Alternative remediation:** `TCP_MAXSEG` yerine `tlsrec` + `split` ikilisini MVP varsayılanı olarak bırakmak (`discord.toml` zaten `["tlsrec:1+sni", "split:2"]` önermektedir).
- **Validation method:** `TEST-I-02`'ye (a) server-speaks-first mock testi (`< 50 ms` ilk byte geçişi), (b) half-close sonrası `30 s` temizlik testi, (c) `TEST-P-04` içinde `mss` vs `tlsrec+split` throughput kıyası eklenir.
- **MVP blocker:** **Yes** (half-close + server-speaks-first düzeltmesi MVP'de yapılmalı)
- **Estimated remediation effort:** 2 gün

---

<a id="test-001"></a>
### `TEST-001` — MVP Kabul Kapısında VM Gerektiren Testler ve Eksik Güvenlik Test Senaryoları

- **Finding ID:** `TEST-001`
- **Title:** `MVP_SPECIFICATION.md` ve `TEST_STRATEGY.md`, MVP (`v0.1`) kabul kapısına henüz `P4`'te kurulacak VM ortamını gerektiren testleri (`TEST-E-ISO-06`, `TEST-S-01`, `TEST-S-05`) koymuştur
- **Severity:** **MEDIUM**
- **Confidence:** Yüksek
- **Status:** Test Planı Çelişkisi (Doğrulandı)
- **Affected architecture:** A1 (MVP) Test Planı
- **Affected files and line numbers:**
  - [docs/MVP_SPECIFICATION.md](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L157-L158)
  - [docs/TEST_STRATEGY.md](file:///home/tuncay/Projects/DPIssOff/docs/TEST_STRATEGY.md#L107-L111), [L123](file:///home/tuncay/Projects/DPIssOff/docs/TEST_STRATEGY.md#L123)
  - [docs/DEVELOPMENT_ROADMAP.md](file:///home/tuncay/Projects/DPIssOff/docs/DEVELOPMENT_ROADMAP.md#L89), [L104](file:///home/tuncay/Projects/DPIssOff/docs/DEVELOPMENT_ROADMAP.md#L104)
- **Requirement affected:** `REQ-I04`, `REQ-S01`, `REQ-S06`, `REQ-S05`
- **Evidence:**
  - `MVP_SPECIFICATION.md:157-158` & `TEST_STRATEGY.md:123`: MVP (`v0.1`) kabul kapısı `TEST-E-ISO-06`, `TEST-S-01` ve `TEST-S-05`'in geçmesini şart koşar.
  - `TEST_STRATEGY.md:107-111`: Bu 3 testin karşısında **"Root/VM?: Evet (VM)"** yazar!
  - `DEVELOPMENT_ROADMAP.md:104` (`T4.8`): VM test paketi yalnızca **P4 (Beta)** aşamasında tanımlanmıştır.
  - `EXP-04`: CI/sandbox gibi kısıtlı ortamlarda `unshare --user --map-root-user --net` bile `Function not implemented` ile başarısız olabilmektedir.
- **Root cause:** Test matrisindeki ortam gereksinimleri ("Root/VM?") ile yol haritasındaki VM kurulum aşamasının (`P4`) ve MVP kabul kapısının (`P3`) senkronize edilmemesi.
- **Technical explanation:**
  1. `TEST-E-ISO-06` (PID reuse), `TEST-S-01` (`euid == 0` reddi) ve `TEST-S-05` (başka UID'nin `control.sock`'a erişim reddi) gerçek çoklu UID veya root gerektirir gibi işaretlenmiştir. Oysa:
     - `TEST-S-01` için unit/integration düzeyinde enjekte edilen `UidProvider` trait'i veya `unshare --user -r` (userns destekleyen hostta) root VM olmadan test edilebilir;
     - `TEST-E-ISO-06` `pidfd_open` + cgroup davranışı için de sahte süreç/mock veya userns dışı simülasyon gerekir (PID wrap-around VM dışında zorlanır);
     - `TEST-S-05` başka gerçek UID gerektirdiğinden VM olmadan koşulamaz (yalnız dosya modu `0600` + `SO_PEERCRED` mantığı `uid` enjeksiyonuyla unit test edilir).
  2. **Eksik kritik testler:** Test kataloğunda (a) `SEC-001` SSRF hedef engelleme testi (`127.0.0.1`, `169.254.169.254` reddi), (b) `COMPAT-001` `nft flush ruleset` `EPERM` uyumluluk testi, (c) `PERF-001` `4096` bağlantı + FD/RSS stres testi ve (d) `EXP-04` nedeniyle `unshare` desteklemeyen CI runner fallback planı eksiktir.
- **Impact:** MVP (`v0.1`) kabul kapısı P3 sonunda ya geçirilemez (VM henüz kurulmadığı için) ya da testler atlanarak kapı kuralı ihlal edilir.
- **Recommended remediation:**
  1. `TEST-S-01`, `TEST-S-05` ve `TEST-E-ISO-06`'yı **iki katmana** bölün: MVP kapısında rootless unit/integration versiyonları (`UidSource` trait / `0600` izin / `pidfd` unit testi) zorunlu olsun; tam çok kullanıcılı `UID 1000 vs 1001` ve gerçek PID wrap-around testleri (`TEST-S-05-VM`, `TEST-E-ISO-06-VM`) Beta `T4.8` VM kapısına alınsın.
  2. Kataloğa `TEST-S-11` (SOCKS5 SSRF/özel IP reddi) ve `TEST-C-02b` (`systemctl reload nftables` + `flush ruleset` testi) ekleyin.
  3. CI iş akışında rootless `userns` (`unshare`) yeteneği olmayan runner'lar için KVM/QEMU veya özelleşmiş self-hosted/GitHub Ubuntu runner (`unprivileged_userns_clone=1`) şartını belgeleyin.
- **Alternative remediation:** Basit `T4.8` VM iskeletini (`virtme-ng`) P3'e çekmek (tek geliştirici için P3 süresini uzatır).
- **Validation method:** `TEST_STRATEGY.md` tablosu ile `MVP_SPECIFICATION.md` §8 çapraz karşılaştırılarak her MVP kapısı testinin VM'siz çalışabilir olduğu doğrulanır.
- **MVP blocker:** **Yes** (Kabul kapısı tanımı netleştirilmeden P3 çıkışı belirsiz kalır)
- **Estimated remediation effort:** 1–2 gün

---

<a id="doc-001"></a>
### `DOC-001` — Çapraz Doküman Tutarsızlıkları ve Eksik Tanımlar

- **Finding ID:** `DOC-001`
- **Title:** `listen_v4` varsayılan değeri, belgelenmemiş `dpissoff doctor --cleanup` komutu, standart dışı kanıt etiketi ve `zbus` bağımlılık çelişkisi
- **Severity:** **LOW**
- **Confidence:** Yüksek
- **Status:** Dokümantasyon Tutarsızlığı (Doğrulandı)
- **Affected architecture:** A1 ve A2
- **Affected files and line numbers:**
  - [docs/MVP_SPECIFICATION.md](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L64-L72), [L92](file:///home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md#L92)
  - [docs/RELEASE_PROCESS.md](file:///home/tuncay/Projects/DPIssOff/docs/RELEASE_PROCESS.md#L46), [L56](file:///home/tuncay/Projects/DPIssOff/docs/RELEASE_PROCESS.md#L56)
  - [docs/PERFORMANCE.md](file:///home/tuncay/Projects/DPIssOff/docs/PERFORMANCE.md#L26)
  - [docs/PROTOCOL_ANALYSIS.md](file:///home/tuncay/Projects/DPIssOff/docs/PROTOCOL_ANALYSIS.md#L78)
  - [docs/TECHNOLOGY_DECISIONS.md](file:///home/tuncay/Projects/DPIssOff/docs/TECHNOLOGY_DECISIONS.md#L54)
- **Requirement affected:** `REQ-F10`, `REQ-F11`, `REQ-S01`, `REQ-S12`
- **Evidence:**
  1. `MVP_SPECIFICATION.md:92`: `listen_v4` varsayılanı `"127.0.0.1:0 (veya sabit 127.0.0.1:47010)"` şeklinde belirsiz bırakılmış (ve `:0` ile `47010` arasında ciddi mimari fark var, bkz. `ARCH-001` / `SEC-001`).
  2. `RELEASE_PROCESS.md:46,56`: `dpissoff doctor --cleanup` komutundan bahsediyor; ancak bu bayrak `MVP_SPECIFICATION.md:64-72` CLI sözleşmesinde yok ve `dpissoff` CLI `REQ-S01` gereği root çalışamadığı için helper olmadan `nft delete table` yapamaz (`COMPAT-001` ile de çelişir).
  3. `PERFORMANCE.md:26`: `[VERIFIED tasarım]` ve `PROTOCOL_ANALYSIS.md:78`: `[VERIFIED mimari]` etiketleri kullanılmış; `AGENTS.md` §7 ise yalnız `[VERIFIED]`, `[THEORETICAL]`, `[ASSUMPTION]`, `[UNKNOWN]` etiketlerini tanımlar.
  4. `TECHNOLOGY_DECISIONS.md:54`: `zbus` için "Beta'da `dpissoffd` içine eklenir" derken, `AGENTS.md` §5 minimum bağımlılık kuralı ve `ADR-0004` zaten `systemd-run --user --scope` + placeholder child ile çözülebilen bir iş için devasa D-Bus crate ağacı (`zbus` onlarca alt crate çeker) eklemenin gerekliliğini tartışmamıştır.
- **Root cause:** Dokümanların paralel yazımı sırasında alt ayrıntıların sonradan senkronize edilmemesi.
- **Technical explanation:** Tekil olarak küçük görünse de `doctor --cleanup` gibi var olmayan/çelişkili bir CLI bayrağının kurulum dokümanına yazılması implementasyon sırasında kafa karışıklığı ve `REQ-S01` ihlali doğurur.
- **Impact:** Geliştirici ve kullanıcı dokümanları arasında küçük çelişkiler; CLI sözleşmesinde belirsizlik.
- **Recommended remediation:** (1) `listen_v4` için ephemeral `127.0.0.1:0` kararını netleştirin; (2) `doctor --cleanup` yerine `sudo nft delete table inet dpissoff` (veya helper üzerinden `ClearAll` çağrısı) yazın; (3) tüm kanıt etiketlerini standart sözlüğe çekin; (4) Beta exec gate için `zbus` yerine küçük bir `systemd-run --user --scope` + pipe/eventfd sarmalayıcısını değerlendirin.
- **Alternative remediation:** `doctor --cleanup` bayrağını yalnızca helper'a `ClearAll` IPC isteği gönderen bir alt komut olarak `REQ-F11`'e eklemek.
- **Validation method:** Doküman çapraz tarama (grep) ile tüm CLI bayrakları, port numaraları ve etiketlerin tutarlı olduğu doğrulanır.
- **MVP blocker:** No
- **Estimated remediation effort:** 0.5 gün
