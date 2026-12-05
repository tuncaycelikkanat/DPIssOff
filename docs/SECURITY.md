# DPIssOff — Güvenlik Mimarisi (`SECURITY`)

Bu belge DPIssOff Architecture V2 MVP (`v0.1`) güvenlik modelini, rootless yetki sınırlarını, yerel proxy güvenliğini, SSRF/DNS rebinding önlemlerini ve aynı-UID vs farklı-UID koruma sınırlarını tanımlar (`REQ-V2-S01..S08`).

---

## 1. Yetki Modeli (Sıfır Root, Sıfır Capability)

| Bileşen | Çalışma Kimliği | Capabilities | Sistem Değişiklikleri |
| :--- | :--- | :--- | :--- |
| **`dpissoff` (CLI + Launcher + Oturum Proxy)** | Normal kullanıcı (`UID`); `euid == 0` ise başlangıçta reddeder (`REQ-V2-S01`) | **Yok** | Sıfır firewall (`nftables`), sıfır routing, sıfır `/etc/` DNS değişikliği, sıfır kalıcı servis |
| **Hedef Uygulama Scope** | Aynı kullanıcı (`UID`), `systemd --user` altında `app.slice` | **Yok** | Yalnız `--proxy-server` flag'i ile geçici oturum |

*Not:* V1'deki `dpissoff-helper` (`CAP_NET_ADMIN`) ve `dpissoffd.service` MVP'de bulunmadığı için helper `confused deputy` (`SEC-002`), `flags owner` `EPERM` (`COMPAT-001`) ve `PrivateTmp=yes` `226/NAMESPACE` (`SEC-003`) saldırı yüzeyleri MVP'den tamamen elimine edilmiştir.

---

## 2. Yerel Proxy Güvenlik Modeli (`REQ-V2-S02`)

1. **Loopback & Ephemeral Port Gerçeği:**
   - `bind_v4` (`127.0.0.1:0`) ve `bind_v6` (`[::1]:0`) yalnızca loopback bağlar; `0.0.0.0` ve `::` TOML doğrulamasında reddedilir.
   - Ancak loopback üzerinde dinlemek ve rastgele ephemeral port kullanmak **kimlik doğrulaması değildir**; aynı makinedeki başka kullanıcılar ve aynı UID süreçleri açık portları `ss`/`/proc/net/tcp` üzerinden görebilir.
2. **Cross-User Kontrolü (`NETLINK_SOCK_DIAG`):**
   - Chromium `--proxy-server=socks5://user:pass@...` SOCKS5 kimlik doğrulamasını desteklemez (`VERIFIED BY SOURCE` — `net/docs/proxy.md`), `AF_INET` üzerinde `SO_PEERCRED` de kimlik dönmez (`VERIFIED BY EXPERIMENT` `EXP-02`: `pid=0, uid=-1`).
   - Bu nedenle `dpissoff` her gelen loopback bağlantısında `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY`, exact 4-tuple) sorgusu yapar; netlink başarısız olursa `/proc/net/tcp` / `/proc/net/tcp6` fallback okunur.
   - `idiag_uid == geteuid()` **doğrulanamıyorsa** (hata veya `hidepid` kısıtı dahil) bağlantı **fail-closed** kapatılır.
   - **Açık Sınır:** `NETLINK_SOCK_DIAG` **cross-user** (`UID 1001 -> UID 1000`) kontrolüdür; **uygulama kimliği değildir** (`AUDIT_REMEDIATION.md` §1.1).

---

## 3. SSRF ve DNS Rebinding Koruması (`REQ-V2-S03`)

Chromium renderer/XSS veya aynı UID'deki bir süreç loopback SOCKS5 üzerinden yerel servislere (SSH, Redis, bulut metadata) pivot etmeye çalışabilir:
- **Varsayılan Politika:** `allow_private_destinations = false`.
- **Engellenen IPv4 Hedefleri:** `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local/metadata), `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4` (multicast), `240.0.0.0/4`.
- **Engellenen IPv6 Hedefleri:** `::/128`, `::1/128`, `fc00::/7` (ULA), `fe80::/10` (link-local), `ff00::/8` (multicast).
- **IPv4-Mapped IPv6 Unwrapping:** `::ffff:0:0/96` adresleri dahili IPv4'e çözülüp IPv4 engelleme listesinden geçirilir (bypass önlemi).
- **Port Allowlist:** Hedef port, profilin `ports` dizisinde (örn. `[80, 443]`) değilse SOCKS5 `0x02` ile reddedilir.
- **DNS Rebinding Önlemi:** `ATYP 0x03` domain için `getaddrinfo` **yalnız bir kez** çağrılır; dönen tüm IP'ler yukarıdaki CIDR listesinden geçirilir; yalnızca doğrulanan tek IP'ye doğrudan `TcpStream::connect(SocketAddr)` yapılır (ikinci DNS sorgusu yapılmaz).

---

## 4. Aynı Kullanıcı Altındaki Kötü Niyetli Süreç Sınırı

Linux güvenlik modelinde aynı `UID` altında kod çalıştıran iki süreç aynı yetki alanındadır:

| Koruma / Soru | MVP Sağlar mı? | Açıklama |
| :--- | :---: | :--- |
| Başka `UID`'nin loopback proxy'yi kullanmasını engelleme | **Tasarımda Evet — Henüz Çok Kullanıcılı VM'de Doğrulanmadı** | `NETLINK_SOCK_DIAG` `idiag_uid` kontrolü + `0700`/`0600` runtime dosyaları. Tek kullanıcılı hostta (`POC-07` `PARTIAL`) test edilemedi; **Alpha öncesi zorunlu VM güvenlik kapısıdır** (`TEST-V2-S02-VM`). |
| Aynı `UID`'deki yetkisiz sürecin loopback portuna bağlanmasını engelleme | **Hayır (Kapsam Dışı)** | Aynı `UID`'deki süreçler soketi görüp bağlanabilir; `sock_diag` aynı `UID`'i geçirir. |
| Aynı `UID`'deki sürecin proxy üzerinden `127.0.0.1:22` / `169.254.169.254` SSRF yapmasını engelleme | **Evet (Hasar Sınırlama)** | `REQ-V2-S03` SSRF CIDR filtresi ve profil `ports` kısıtı bunu bloke eder. |
| Aynı `UID`'deki sürecin `dpissoff` kotalarını tüketip OOM/EMFILE yaratması | **Kısmi (Oturumla Sınırlı)** | `max_connections` ve `16 KiB` peek limiti oturum sürecini korur; yeni bağlantılar reddedilir (yerel DoS riski sürer). |

---

## 5. Rust Memory Safety vs Uygulama Düzeyi Güvenlik

- **Rust'ın Sağladıkları:** `dpissoff-core` içinde `#![forbid(unsafe_code)]` bellek taşması, use-after-free, out-of-bounds okuma ve data race sınıflarını derleme zamanında önler (malformed TLS/HTTP/SOCKS5 paketlerine karşı).
- **Rust'ın Tek Başına Sağlamadıkları (Mühendislik Kontrolleri Gerekenler):**
  1. **Mantıksal / Protokol Güvenliği:** SSRF CIDR kontrolü, DNS rebinding tek-çözümleme, `::ffff:` unwrap, `sock_diag` fail-closed.
  2. **Kaynak Tükenmesi (DoS):** `max_connections`, `max_handshakes`, `max_blocking_threads(16)`, 6 ayrı timeout (`REQ-V2-S06`).
  3. **Komut / Argüman Enjeksiyonu:** `sh -c` yasağı, mutlak `exec`, `--` sınırı (`REQ-V2-S05`).
  4. **Güvenli Çökme / Gizlilik:** `unwrap`/`expect` yasağı, log redaksiyonu, MITM/telemetri yasağı (`REQ-V2-S04`, `REQ-V2-S07`).
  5. **Tedarik Zinciri:** `Cargo.lock` + `cargo-deny` (`REQ-V2-S08`).

---

## 6. MVP Security Contract (Kesin Güvenlik Sözleşmesi)

Aşağıdaki **10 temel güvenlik gerçeği** DPIssOff Architecture V2 MVP (`v0.1`) sözleşmesinin değiştirilemez sınırlarıdır:

1. **UID doğrulaması uygulama kimliği doğrulaması değildir.** `NETLINK_SOCK_DIAG` yalnızca soket sahibi Linux `UID`'sini doğrular; aynı `UID` altındaki iki farklı programı ayıramaz.
2. **Ephemeral port authentication mekanizması değildir.** Rastgele `:0` portlar başka yerel süreçlerce `/proc/net/tcp` veya `ss` üzerinden görülebilir (`POC-07`'de ampirik doğrulandı).
3. **Loopback erişimi tek başına güvenlik sınırı değildir.** Yerel kullanıcı veya zararlı eklenti `127.0.0.1` / `::1`'e bağlanabilir.
4. **Aynı UID altındaki süreç izolasyonu garanti edilmez.** Linux kullanıcı güven alanında (`UID 1000`) çalışan diğer süreçlerin proxy soketine bağlanması MVP kapsamı dışındadır (`OUT OF SCOPE`).
5. **Seçilmeyen uygulamaların ağ ayarlarının değiştirilmemesi, bu uygulamaların proxy'ye hiçbir zaman erişememesi anlamına gelmez.** Aynı `UID` altındaki seçilmeyen bir süreç portu keşfedip kasten SOCKS5'e bağlanabilir; SSRF filtresi yalnızca izin verilmeyen hedeflere erişimi engeller.
6. **`systemd` scope süreç gruplandırması sağlar; tek başına ağ izolasyonu sağlamaz.** Ağ yönlendirmesi yalnızca `--proxy-server` flag'i üzerinden gerçekleşir.
7. **Proxy yapılandırmasını kullanmayan bağlantılar otomatik olarak proxy'ye yönlendirilmez.** Node.js core modülleri, harici updater ikilileri ve native UDP akışları doğrudan kernel ağına çıkar.
8. **Proxy çökmesi durumunda mevcut ve yeni proxy bağlantıları kesilebilir.** Oturum proxy'si ölürse `--proxy-server` ile bağlı uygulama doğal **fail-closed** davranır.
9. **Parser fail-open davranışı ile bağlantı fail-closed davranışı birbirinden farklıdır.** Veri yolunda `ClientHello`/HTTP ayrıştırma hatası veya `2 s` peek zaman aşımı ham baytları değiştirmeden relay eder (`fail-open`); buna karşılık `NETLINK_SOCK_DIAG` UID lookup hatası veya oturum süreci çökmesi bağlantıyı kapatır (`fail-closed`).
10. **Başarılı PoC testleri üretim güvenlik denetimi yerine geçmez.** Faz 1/1B PoC'ları tasarımsal fizibiliteyi gösterir; üretim kodu tamamlandığında tam fuzzing (`cargo fuzz`), statik analiz (`clippy`/`cargo-deny`), çok kullanıcılı VM (`POC-07` / `TEST-V2-S02-VM`) ve bağımsız güvenlik gözden geçirmesi zorunludur.

---

## 7. Ölçülebilir Güvenlik Garantileri ve Bildirim Politikası

Tüm güvenlik gereksinimleri `TEST-V2-S01..S09`, `TEST-V2-F01..F04` ve Alpha öncesi zorunlu **`TEST-V2-S02-VM`** testleriyle doğrulanır ([TEST_STRATEGY.md](./TEST_STRATEGY.md)). Güvenlik açıkları kamuya açık issue yerine GitHub Private Vulnerability Reporting üzerinden bildirilir (alındı teyidi hedefi `72 saat`, koordineli açıklama `≤ 90 gün`).
