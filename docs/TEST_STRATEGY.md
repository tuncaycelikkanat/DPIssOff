# DPIssOff — Test Stratejisi ve Kabul Kapıları (`TEST_STRATEGY`)

Bu belge V2 test piramidini, `TEST-001` bulgusunu çözen **%100 rootless MVP test kapısını**, VM gerektiren genişletilmiş testlerden ayrımını ve tüm `TEST-V2-*` kataloğunu tanımlar.

---

## 1. MVP Kapısı vs Genişletilmiş VM Kapısı (`TEST-001` Çözümü)

V1'de MVP kapısında VM gerektiren testlerin yer alması teslim kapısını kilitliyordu (`TEST-001`). V2'de iki katman kesin olarak ayrılmıştır:

1. **MVP (`v0.1`) Kabul Kapısı — %100 Rootless (VM ve `sudo` Yok):**
   - **Unit (`TEST-V2-U*`):** `dpissoff-core` ve salt mantık (`cargo test`), root gerektirmez.
   - **Fuzz (`TEST-V2-F*`):** `cargo fuzz` (PR'larda corpus regresyonu, nightly süreli koşu), root gerektirmez.
   - **Integration (`TEST-V2-I*`):** Localhost soketleri, enjekte `UidProvider` trait'i (`euid == 0` ve farklı UID mantığı), `systemd --user` scope veya mock launcher, root gerektirmez.
   - **Rootless `netns` E2E (`TEST-V2-E*`, `TEST-V2-P*`):** `unshare --user --map-root-user --net` ile 3'lü `netns` lab + `dpi-sim` + `tcpdump` baseline karşılaştırması.
   - *CI Runner Notu (`EXP-04` Dersi):* `EXP-04` bazı kısıtlı sandbox/container runner'larda `unshare` syscalls'ının `Function not implemented` ile kapalı olabileceğini göstermiştir. CI iş akışında `unprivileged_userns_clone=1` destekleyen standart Linux runner kullanılmalı; kapalı ortamlarda `netns` katmanı açıkça `SKIPPED (no userns)` olarak ayrılıp host/CI runner üzerinde koşulmalıdır.
2. **Genişletilmiş / Çok Kullanıcılı VM Kapısı (Alpha Öncesi Zorunlu Güvenlik Kapısı & Faz 7):**
   - Gerçek çok kullanıcılı (`UID 1000` vs `UID 1001`, `/proc` fallback ve `hidepid=2`) **`TEST-V2-S02-VM`** testi (`POC-07`) **Alpha çıkışı öncesi zorunlu güvenlik kapısıdır** (`MANDATORY SECURITY GATE BEFORE ALPHA`). Gerçek kernel PID wrap-around ve Faz 7 `dpissoff-helper` (`nft flush ruleset` `EPERM`, `O_NOFOLLOW`, `firewalld`/`UFW`) testleri de izole QEMU / `virtme-ng` VM'de koşulur.

---

## 2. Rootless `netns` Lab ve `dpi-sim`

`testkit/lab` (`ns-client` ↔ `ns-router` ↔ `ns-server`) `veth` IPv4 (`10.200.1.0/24`) ve IPv6 (`fd00:1::/64`) arayüzleriyle çalışır. Router'daki `testkit/dpi-sim` yalnızca sentetik regresyon içindir:
- Modlar: `stateless-first-packet-sni`, `stateful-reassembly-sni` (negatif sınır testi), `tls-record-aware` (negatif sınır testi), `http-host`.
- **Asla** gerçek kullanıcı trafiği yakalaması (`pcap`) `tests/fixtures/` dizinine konulmaz (`AGENTS.md` §6).

---

## 3. Kapsamlı V2 Test Kataloğu (`TEST-V2-*`)

### 3.1 Unit ve Fuzz Testleri (Root: Hayır, `dpissoff-core`)

| ID | Hedef | İlgili `REQ` |
| :--- | :--- | :--- |
| `TEST-V2-U01` | TLS Record & ClientHello SNI/ECH parser (parçalı, sınır, bozuk uzunluklar) *(M3 Parça 1'de `tls.rs` + fixture ile kapsandı)* | `REQ-V2-F06` |
| `TEST-V2-U02` | HTTP/1.x request-line & `Host` parser *(M3 Parça 1'de `http.rs` + fixture ile kapsandı)* | `REQ-V2-F06` |
| `TEST-V2-U03` | SOCKS5 handshake & `CONNECT` (`ATYP 0x01/03/04`, `0x07` reddi) + SSRF CIDR / `::ffff:` unwrap *(`socks5.rs` kapsandı; SSRF/`::ffff:` sonraki M3 adımında)* | `REQ-V2-F03`, `REQ-V2-S03` |
| `TEST-V2-U04` | `config.toml` & profil TOML doğrulama (loopback, mutlak `exec`, port, strateji) | `REQ-V2-F01`, `REQ-V2-F11`, `REQ-V2-S05` |
| `TEST-V2-U05` | `split` / `tlsrec` (ve opsiyonel `mss`) strateji planlayıcı | `REQ-V2-F07` |
| `TEST-V2-U06` | Wildcard/tam domain eşleme politikası | `REQ-V2-F07` |
| `TEST-V2-F01` | Fuzz: `tls_client_hello` (`16 KiB` + malformed uzunluklar, 0 panic/OOM) *(M3 Parça 1: seeded `1,381,368` iterasyon, `0` crash — kısa fuzz-smoke)* | `REQ-V2-F06` |
| `TEST-V2-F02` | Fuzz: `http_request` *(M3 Parça 1: seeded `993,545` iterasyon, `0` crash — kısa fuzz-smoke)* | `REQ-V2-F06` |
| `TEST-V2-F03` | Fuzz: `config_toml` *(M2 hedefleri `config_toml`/`profile_toml`/`session_metadata_json` host'ta `8.39M` iterasyon `0` crash)* | `REQ-V2-F01`, `REQ-V2-S05` |
| `TEST-V2-F04` | Fuzz: `socks5_request` *(M3 Parça 1: seeded `758,760` iterasyon, `0` crash — kısa fuzz-smoke; V1'de eksikti, `TEST-001`/`SEC-001` düzeltmesi)* | `REQ-V2-F03`, `REQ-V2-F06` |

### 3.2 Integration Testleri (Root: Hayır)

| ID | Hedef | İlgili `REQ` |
| :--- | :--- | :--- |
| `TEST-V2-I01` | Ephemeral `:0` SOCKS5 el sıkışması, `ATYP 0x01/03/04`, remote `getaddrinfo` DNS, `0x07` reddi | `REQ-V2-F03`, `REQ-V2-F05`, `REQ-V2-F08` |
| `TEST-V2-I02` | Desync executor: `tlsrec`/`split`, parse hatasında byte-exact fail-open, `tokio::select!` server-speaks-first (`< 50 ms`) | `REQ-V2-F07` |
| `TEST-V2-I03` | `half_close_timeout` (`30 s` / ölçekli test) ve `idle_timeout` kapanışı, `0` FD sızıntısı | `REQ-V2-F07`, `REQ-V2-S06` |
| `TEST-V2-I04` | CLI alt komutları (`run`, `stop`, `status`, `profile`, `doctor`) ve çıkış kodları (`0`–`6`) + `--json` | `REQ-V2-F11` |
| `TEST-V2-I05` | Launcher `systemd-run --user --scope --slice=app.slice`, wrapper/symlink `canonicalize()` + `lockfile` single-instance (`exit 6`) | `REQ-V2-F02`, `REQ-V2-F09` |
| `TEST-V2-I06` | Çoklu oturum profil çakışması tespiti (`exit 6`) ve runtime `sessions/*.json` (`0700`/`0600`) yönetimi | `REQ-V2-F01`, `REQ-V2-F04` |
| `TEST-V2-I07` | `dpissoff doctor` salt-okunur kontrolleri, grup-yazılabilir config uyarısı ve `--redact` maskeleme | `REQ-V2-F11`, `REQ-V2-S05`, `REQ-V2-S07` |
| `TEST-V2-I08` | `RLIMIT_NOFILE` başlangıç tavan ayarlaması (düşük `ulimit -n` altında güvenli küçültme) | `REQ-V2-S06` |

### 3.3 E2E İzolasyon, Güvenlik, Recovery ve Performans Testleri

| ID | Hedef | Ortam | İlgili `REQ` |
| :--- | :--- | :---: | :--- |
| `TEST-V2-E01` | `netns` + `dpi-sim` (`stateless`) bypass (`tlsrec`, `split`) + seçilmeyen süreçte doğrudan yol, `0` proxy kabulü, sıfır env/sistem mutasyonu ve bozulmamış payload (revize kriter) | Rootless `netns` | `REQ-V2-F07`, `REQ-V2-I01` |
| `TEST-V2-E02` | Paralel iki profil (`profilA` `tlsrec` vs `profilB` `split`) farklı `domains` politikasını karıştırmaz (`ARCH-001` çözümü) | Rootless `netns` | `REQ-V2-F04`, `REQ-V2-I01` |
| `TEST-V2-E03` | Alt süreçlerin (`fork`/`exec`) scope'ta kalması ve `cgroup.events` (`populated=0`) ile temizlenmesi | Rootless `systemd` | `REQ-V2-F09` |
| `TEST-V2-E04` | Tam IPv4 + IPv6 (`[::1]:0`, `fd00::/64`) eşdeğer bypass + IPv6 kapalı hostta zarif fallback | Rootless `netns` | `REQ-V2-F05` |
| `TEST-V2-E05` | `dpissoff stop` sonrası yeni bağlantıların proxy'siz doğrudan baseline'a dönmesi | Rootless `netns` | `REQ-V2-F10`, `REQ-V2-I03` |
| `TEST-V2-E06` | PID reuse simülasyonu (farklı `start_time` enjekte edilmiş runtime JSON ile sahte `SIGTERM` yok) | Rootless (`TEST-V2-E06-VM` opsiyonel) | `REQ-V2-I03` |
| `TEST-V2-S01` | `euid == 0` reddi (`UidProvider` unit/integration + opsiyonel `unshare -r`) | Rootless | `REQ-V2-S01` |
| `TEST-V2-S02` | `NETLINK_SOCK_DIAG` peer-UID kontrolü, `/proc/net/tcp{,6}` fallback, lookup hatasında fail-closed (`TEST-V2-S02-VM`: `UID 1000 vs 1001` Alpha öncesi zorunlu) | Rootless + **Zorunlu Alpha VM** | `REQ-V2-S02`, `REQ-V2-I02` |
| `TEST-V2-S03` | SSRF CIDR (`127/8`, `169.254/16`, RFC1918, ULA, `::ffff:127.0.0.1`), port allowlist ve DNS rebinding reddi | Rootless | `REQ-V2-S03` |
| `TEST-V2-S04` | Loopback-only bind doğrulaması (`0.0.0.0` ve `::` reddi) | Rootless | `REQ-V2-S02` |
| `TEST-V2-S05` | Shell injection yasağı (`exec` metakarakter reddi, `sh -c` çağrılmaması) | Rootless | `REQ-V2-S05` |
| `TEST-V2-S06` | `--` sonrası CLI argüman enjeksiyonu reddi | Rootless | `REQ-V2-S05` |
| `TEST-V2-S07` | Bağlantı kotası (`max_connections`), `max_handshakes=64`, `max_blocking_threads(16)`, 6 timeout DoS direnci | Rootless | `REQ-V2-S06` |
| `TEST-V2-S08` | Loglarda gizli veri/payload olmaması (`INFO` domain/IP yazmaz; `TRACE` payload yazmaz) | Rootless | `REQ-V2-S04`, `REQ-V2-S07` |
| `TEST-V2-S09` | `cargo deny check` + MVP ikilisinde `rustls`/`openssl`/`zbus` bulunmaması | CI | `REQ-V2-S04`, `REQ-V2-S08` |
| `TEST-V2-R01..R05` | `SIGTERM`, `SIGINT`, `SIGKILL` stale JSON budama, uygulama çökmesi (`populated=0`), ağ kaybı / IP değişimi sonrası temizlik | Rootless | `REQ-V2-F10`, `REQ-V2-I03` |
| `TEST-V2-P01..P05` | Idle RSS, aktif 256/1024 bağlantı `VmHWM`/FD/thread, 100 Mbit/s CPU/throughput oranı, p95 gecikme, başlatma/durdurma süresi | Rootless `netns` | `REQ-V2-S06` |

---

## 4. Test Kriteri Revizyon Kaydı (`TEST-V2-E01` / `POC-05`)

- **Eski kriter:** Seçilmeyen uygulamanın paralel `pcap` akışının segment sayısı, uzunlukları, TCP options ve ham ağ baytları itibarıyla baseline ile **`%100` byte/paket özdeş** olması (`POC_PLAN.md` `POC-05`, ilk `TEST-V2-E01` satırı).
- **Teknik problem:** Ayrı TCP bağlantılarında **TCP sequence/acknowledgment numaraları, ephemeral kaynak portlar, zamanlama, kernel scheduling ve socket buffering/offload birleştirmeleri** doğal ve meşru olarak değişir. Bu alanların birebir aynı kalmasını zorunlu tutmak teknik olarak gerçekçi değildir ve uygulama seçiciliğini değil kernel determinizmini ölçmeye çalışır.
- **Yeni kriter:**
  1. Seçilen oturum (`App A` / `App C`) trafiği kendi ephemeral proxy'si üzerinden beklenen stratejiyle geçer.
  2. Seçilmeyen süreç (`App B`) doğrudan beklenen hedef IP:port'a proxy'siz bağlanır; proxy dinleyicileri bu süreçten **`0` bağlantı kabul eder**.
  3. Sistem ağ ayarları, `/etc/resolv.conf`, `ALL_PROXY`/`HTTPS_PROXY` env ve başka profillerin ortamı değişmez.
  4. Uygulama katmanı payload içeriği (`ClientHello` / HTTP gövdesi SHA-256) ve hedef bağlantısı standart davranışla bozulmadan iletilir; seçilen oturum durdurulduğunda seçilmeyen sürecin akışları etkilenmez.
- **Gerekçe:** Gerçek ağ yığınında deterministik olmayan L3/L4 başlık alanlarını dışlayarak DPIssOff'un gerçek sorumluluğu olan gözlemlenebilir uygulama seçiciliğini, doğrudan bağlantı yolunu ve yapılandırma izolasyonunu ölçmek.
- **Güvenlik etkisi:** Seçilmeyen uygulamaya proxy/env sızıntısı olmadığı doğrudan doğrulanır; güvenlik kapsamı gevşetilmez (aynı-UID süreçlerin *kasten* loopback port keşfetme sınırı ise ayrı olarak `SECURITY.md` §6 ve `POC-07` kapsamında belgelenmiştir). *Not: Bu revizyon başarısız bir testi geçirmek için kriter gevşetmesi değildir; `POC-05` düzeltme sonrası gerçek host `netns` ortamında `PASS` vermiştir.*
- **İlgili deneysel kanıt:** `POC-05` ([proxy_isolation.json](../research/results/host/proxy_isolation.json), [netns_lab_poc.json](../research/results/host/netns_lab_poc.json)) ve `POC-17` (izole `netns` + `tcpdump` 4 sentetik loopback paketi gözlemi).
