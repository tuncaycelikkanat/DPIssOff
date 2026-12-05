# DPIssOff — Test Stratejisi Denetimi, Deney Sonuçları ve Bütünlük Doğrulaması (`TEST_RESULTS`)

---

## 1. `TEST_STRATEGY.md` Denetimi (Bölüm 18)

| Boyut | Mevcut Durum | Denetim Bulgusu |
| :--- | :--- | :--- |
| **Unit (`TEST-U-*`)** | 5 hedef tanımlı (TLS, HTTP, strateji, config, domain) | Sağlam; `dpissoff-core` I/O'suz olduğu için hızlı ve rootless koşar. |
| **Fuzz (`TEST-F-*`)** | 4 hedef (`tls_client_hello`, `http_request`, `ipc_frame`, `config_toml`) | `socks5_request` (RFC 1928 ayrıştırma) fuzz hedefi eklenmelidir (`SEC-001`). |
| **Integration (`TEST-I-*`)** | 5 MVP hedefi + Beta hedefleri | Server-speaks-first & half-close senaryoları eksik (`PROTO-001`). |
| **İzolasyon (`TEST-E-ISO-01..06`)** | Pcap baseline kıyası güçlü tasarım | `TEST-E-ISO-02` çoklu profil politika ayrımını da doğrulamalı (`ARCH-001`); `TEST-E-ISO-06` VM istediği halde MVP kapısında (`TEST-001`). |
| **Güvenlik (`TEST-S-*`)** | 10 senaryo (`S-01..S-10`) | `TEST-S-01` ve `TEST-S-05` VM ister (`TEST-001`). **Eksikler:** `TEST-S-11` (SOCKS5 SSRF özel-IP reddi), `TEST-S-04`'ün MVP'ye çekilmesi (`SEC-001`). |
| **Uyumluluk & Recovery (`TEST-C-*`, `TEST-R-*`)** | VM testleri P4'te tanımlı | `TEST-C-02b` (`systemctl reload nftables` + `flush ruleset` `EPERM` testi, `COMPAT-001`) eklenmeli; `TEST-R-01/02` conntrack / helper deadlock kapsamalı (`REL-001`). |
| **Performans (`TEST-P-*`)** | 5 metrik tanımlı | `4096` bağlantı × 2 FD (`8224 > 8192`) sınır testi yok (`PERF-001`). |
| **CI Rootless Lab (`userns`)** | `unshare --user --map-root-user --net` varsayılır | `EXP-04`'te kısıtlı sandbox ortamında `Function not implemented` ile başarısız oldu; CI runner ön koşulu belgelenmelidir (`TEST-001`). |

---

## 2. Güvenli Yerel Deney Kayıtları (`EXP-01`..`EXP-04`)

Tüm deneyler proje dizini dışında `/tmp/dpissoff_audit_exp/run_experiments.py` ile, root yetkisi olmadan, yalnızca localhost (`127.0.0.1`) ve salt-okunur sistem arayüzleri üzerinde çalıştırılmıştır.

### `EXP-01` — Yetkisiz `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY`) ile Loopback TCP Peer UID Sorgusu

- **Amaç:** `dpissoffd`'nin root yetkisi ve capability olmadan loopback SOCKS5 bağlantılarının gerçek sahip `UID`'sini `NETLINK_SOCK_DIAG` üzerinden alıp alamadığını doğrulamak (`SEC-001` çözümü).
- **Ortam:** Linux `7.3.6-zen1-2-zen` (`x86_64`), Python `3.x`, kullanıcı `UID=1000` (`EUID=1000`, yetkisiz sandbox).
- **Ön koşullar:** Loopback arayüzü açık, kernel `CONFIG_INET_TCP_DIAG` aktif.
- **Kullanılan yöntem:** `127.0.0.1:0` üzerinde TCP sunucu ve istemci soketi açıldı; `AF_NETLINK` (`NETLINK_SOCK_DIAG=4`) soketinden `inet_diag_req_v2` (`SOCK_DIAG_BY_FAMILY=20`, `AF_INET`, `IPPROTO_TCP`) hem exact 4-tuple hem `NLM_F_DUMP` isteğiyle gönderildi; ayrıca `/proc/net/tcp` okunabilirliği denendi.
- **Beklenen sonuç:** Kernel `idiag_uid=1000` değerini dönmeli (veya sandbox kısıtlıysa `EPERM` vermeli).
- **Gerçekleşen sonuç:** **BAŞARILI (`PASS`)** — Hem exact 4-tuple sorgusu hem `DUMP` sorgusu root olmadan `idiag_uid=1000` döndürdü; `/proc/net/tcp` de okunabildi.
- **Ham çıktı:**
```text
=== EXP-01: Unprivileged NETLINK_SOCK_DIAG Peer UID Lookup ===
UID=1000 EUID=1000 client=127.0.0.1:57968 -> server=127.0.0.1:49103
Exact query SUCCESS: family=2 state=1 sport=57968 dport=49103 idiag_uid=1000 idiag_inode=1407606 matches_getuid=True
Dump matched tuple 57968->49103: uid=1000 inode=1407606
Dump total IPv4 TCP sockets visible=3, matched_tuple=True
/proc/net/tcp readable=True line_count=4
```
- **Sınırlamalar:** Aynı süreçte açık soket üzerinde test edildi; başka bir kullanıcının soketinin `idiag_uid != geteuid()` olarak görünmesi (veya `hidepid` altında `/proc/net/tcp` davranışı) çok kullanıcılı VM gerektirir.
- **Tekrarlanabilirlik:** Yüksek (her standart Linux çekirdeğinde `/tmp/dpissoff_audit_exp/run_experiments.py` ile tekrarlanabilir).

---

### `EXP-02` — `AF_UNIX` vs `AF_INET` Üzerinde `SO_PEERCRED` ve Kimliksiz Loopback SOCKS5 Erişimi

- **Amaç:** `SO_PEERCRED`'in `AF_INET` loopback TCP soketlerinde çalışmadığını ve `NO AUTH` dinleyicinin kimlik doğrulaması olmadan bağlanılabildiğini göstermek (`P01`, `SEC-001`).
- **Ortam:** Linux `7.3.6-zen1-2-zen`, `UID=1000`.
- **Ön koşullar:** Yok.
- **Kullanılan yöntem:** `AF_UNIX` `socketpair` ve `AF_INET` `127.0.0.1:0` TCP bağlantısı üzerinde `getsockopt(SOL_SOCKET, SO_PEERCRED=17)` çağrıldı; ayrıca loopback TCP üzerinden `0x05 0x01 0x00` (`SOCKS5 NO AUTH`) el sıkışması yapıldı.
- **Beklenen sonuç:** `AF_UNIX` geçerli `(pid, uid, gid)` dönmeli; `AF_INET` geçerli peer kimliği dönememeli ve kimliksiz SOCKS5 isteği kabul edilmeli.
- **Gerçekleşen sonuç:** **BAŞARILI (Bulgu Doğrulandı)** — `AF_UNIX` `(pid=31, uid=1000, gid=1000)` döndü; `AF_INET` hata yerine **`pid=0, uid=-1, gid=-1`** (`INVALID_UID`/`GID`) döndü; `SOCKS5 NO AUTH` başarıyla `0500` yanıtını aldı. *(Önemli gözlem: `AF_INET` üzerinde `SO_PEERCRED` `ENOPROTOOPT` fırlatmak yerine `uid=-1` dönmektedir!)*
- **Ham çıktı:**
```text
=== EXP-02: SO_PEERCRED on AF_UNIX vs AF_INET & Unauthenticated Loopback ===
AF_UNIX SO_PEERCRED: pid=31 uid=1000 gid=1000 (my_pid=31 my_uid=1000)
AF_INET SO_PEERCRED: pid=0 uid=-1 gid=-1 (no peer identity on AF_INET)
Unauthenticated loopback SOCKS5 greeting=050100 server_choice=0500
```
- **Sınırlamalar:** İstemci aynı kullanıcı içindedir; çok kullanıcılı `UID 1001 -> UID 1000` loopback erişimi aynı TCP loopback semantiğiyle gerçekleşir.
- **Tekrarlanabilirlik:** Yüksek.

---

### `EXP-03` — Loopback Üzerinde TCP `write()` Birleşmesi vs `TCP_NODELAY`

- **Amaç:** İki ayrı `write()` çağrısının (`"HELLO"` ve `"WORLD"`) `TCP_NODELAY=1` açıkken bile alıcı/kuyruk zamanlamasına bağlı olarak tek `recv()` içinde birleşebileceğini sınamak (`PROTOCOL_ANALYSIS.md`, `PROTO-001`).
- **Ortam:** Linux `7.3.6-zen1-2-zen`, `127.0.0.1` loopback.
- **Ön koşullar:** Yok.
- **Kullanılan yöntem:** (1) İlk koşuda alıcı okumadan önce `20 ms` bekledi (`gap_ms=0`), (2) ikinci koşuda alıcı ayrı thread'de anlık okudu (`TCP_NODELAY=0/1`, `gap_ms=0.0` ve `5.0`).
- **Beklenen sonuç:** Stream soket sınırlarının korunmadığını ve `recv()` davranışının wire segmentasyonuyla özdeş olmadığını gözlemek.
- **Gerçekleşen sonuç:** **DOĞRULANDI** — İlk koşuda gecikmeli alıcı `TCP_NODELAY=1` ve `gap_ms=5.0` durumunda bile **`recv_calls=1 chunks=['HELLOWORLD']`** aldı; eşzamanlı okuyucu thread koşusunda `recv_calls=2 chunks=['HELLO', 'WORLD']` gözlendi.
- **Ham çıktı:**
```text
# İlk koşu (alıcı buffer biriktirmesi):
TCP_NODELAY=0 gap_ms=0.0: recv_calls=1 chunks=['HELLOWORLD']
TCP_NODELAY=1 gap_ms=0.0: recv_calls=1 chunks=['HELLOWORLD']
TCP_NODELAY=1 gap_ms=5.0: recv_calls=1 chunks=['HELLOWORLD']

# İkinci koşu (eşzamanlı reader thread):
TCP_NODELAY=0 gap_ms=0.0: recv_calls=2 chunks=['HELLO', 'WORLD']
TCP_NODELAY=1 gap_ms=0.0: recv_calls=2 chunks=['HELLO', 'WORLD']
TCP_NODELAY=1 gap_ms=5.0: recv_calls=2 chunks=['HELLO', 'WORLD']
```
- **Sınırlamalar:** Loopback (`lo`) MTU `65536` ve donanım TSO/GSO yokluğu nedeniyle gerçek NIC/`veth` üzerindeki wire segment sınırlarını (`tcpdump`) birebir temsil etmez.
- **Tekrarlanabilirlik:** Yüksek.

---

### `EXP-04` — Ana Bilgisayar Ortamı, Cgroup Hiyerarşisi ve Sandbox Kısıtları

- **Amaç:** Hedef Arch Linux ortamındaki kernel, `nftables`, `systemd`, `ulimit -n`, `cgroup v2` hiyerarşisini doğrulamak ve `unshare` rootless lab yeteneğini sınamak (`ISO-01`, `TEST-001`).
- **Ortam:** Mevcut çalışma ortamı.
- **Ön koşullar:** Salt-okunur kontrol.
- **Kullanılan yöntem:** `uname`, `/proc/self/cgroup`, `nft --version`, `ulimit -n`, `systemd-run --version`, `unshare --user --map-root-user --net true`.
- **Beklenen sonuç:** 5 seviyeli `app.slice` cgroup yolunu doğrulamak ve `unshare` desteğini görmek.
- **Gerçekleşen sonuç:** **KISMEN BAŞARILI** — Kernel `7.3.6-zen1-2-zen`, `nftables v1.1.7`, `systemd 262` ve 5 seviyeli `user.slice/user-1000.slice/user@1000.service/app.slice/...scope` hiyerarşisi doğrulandı; ancak `unshare --user --map-root-user --net true` bu sandbox içinde **`Function not implemented` (`rc=1`)** ile başarısız oldu.
- **Ham çıktı:**
```text
=== EXP-04: Host Environment & Sandbox Constraints ===
kernel=7.3.6-zen1-2-zen machine=x86_64
cgroup=0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.chromium.Chromium-4367.scope
cmd=['nft', '--version'] rc=0 out='nftables v1.1.7 (Commodore Bullmoose #8)'
cmd=['sh', '-c', 'ulimit -n'] rc=0 out='524288'
cmd=['unshare', '--user', '--map-root-user', '--net', 'true'] rc=1 out='unshare: unshare failed: Function not implemented'
cmd=['systemd-run', '--version'] rc=0 out='systemd 262 (262.2-1-arch)...'
```
- **Sınırlamalar:** Sandbox seccomp/userns kısıtı nedeniyle `netns` oluşturulamadı.
- **Tekrarlanabilirlik:** Ortama bağlı (`userns` açık Arch Linux hostta `unshare` `rc=0` dönmelidir).

---

## 3. Gerçekleştirilemeyen Testler ve Nedenleri

Aşağıdaki testler yetki, sandbox veya saha kısıtları nedeniyle **gerçekleştirilmemiştir** ve kesinlikle `PASS` olarak işaretlenmemiştir:

1. **`T0.1` (ISP DNS / SNI / UDP Ses Ölçümü):** Canlı dış ağa izinsiz ölçüm yapılmaması ve ağ erişimsiz sandbox nedeniyle gerçekleştirilemedi (`[UNKNOWN]` kalmaya devam ediyor).
2. **`T0.2` & `T0.5` (Canlı Discord `--proxy-server`, Node Updater, `xdg-open`, Flatpak):** Discord masaüstü istemcisi üzerinde canlı oturum/ağ testi yapılmadı.
3. **`T0.3` & `TEST-C-02b` (`nftables socket cgroupv2`, `flags owner` `EPERM`, `SO_ORIGINAL_DST`):** `CAP_NET_ADMIN`/root ve `unshare` yetkisi bu denetimde yasaklı/kapalı olduğundan kernel üzerinde çalıştırılamadı (`COMPAT-001` ve `ARCH-002` birincil kernel/Netfilter/nftables belgeleriyle doğrulandı).
4. **`TEST-E-ISO-04` (`UID 1000` vs `UID 1001` Çok Kullanıcılı İzolasyon) & `TEST-S-02` (`dpissoff-helper.service` Sandbox):** Root/VM gerektirir; gerçekleştirilemedi.
5. **`cargo test` / `cargo clippy` / `cargo deny`:** Depoda henüz Rust kaynak kodu (`Cargo.toml`) bulunmadığı için çalıştırılamadı.

---

## 4. Dosya Bütünlüğü Doğrulaması (SHA-256 Manifesti)

Denetim başlangıcında ve sonunda projedeki mevcut **36 dosyanın tamamının** SHA-256 özetleri karşılaştırılmıştır. **Hiçbir mevcut dosya değiştirilmemiş, silinmemiş veya yeniden adlandırılmamıştır (`36/36` özdeş).**

```text
b674976e987b873ceef929ecac077cbd034dfd877e25d0bff81878e2948e704d  /home/tuncay/Projects/DPIssOff/AGENTS.md
aadd5b74599b3beb4fe91bb1641e5c032fccab40a8a8f8e1ff69e8634fff549f  /home/tuncay/Projects/DPIssOff/CONTRIBUTING.md
5b25679de56eb8fe33258ca0ce96b7c0d71caabbaab41b6a7da0489ead0eda98  /home/tuncay/Projects/DPIssOff/docs/adr/0001-language-rust.md
a28d9f3833aad7b03168f9a26c1f6a4a41937bb7e8da34fbd25f56cac3e56689  /home/tuncay/Projects/DPIssOff/docs/adr/0002-app-capture-mechanism.md
d48456e6ca222a0234637ee7c4c66ef7075e185b037b3111ab4cc390e820073b  /home/tuncay/Projects/DPIssOff/docs/adr/0003-privileged-helper-and-nft-access.md
e160a4b028f1c51bb3c4c6df8e43f05f98f5144186e0fa1e8c5c7b0eca29f7cd  /home/tuncay/Projects/DPIssOff/docs/adr/0004-launcher-and-scope-creation.md
5d812edd81f7fca62f9eb07e04243586cdeb5c7771c52b3e8cda4f7586dacf66  /home/tuncay/Projects/DPIssOff/docs/adr/0005-stream-desync-first.md
12bba4580b3661ef5e8f0ac0ede59b107707f4d870a47ca06805516d7cfd169a  /home/tuncay/Projects/DPIssOff/docs/adr/0006-ipc-protocol.md
35fbe7805433c04d33eb30e45f9b72281d3137eba74dbfeab5a050b383dfd072  /home/tuncay/Projects/DPIssOff/docs/adr/0007-fail-open-default.md
d8ec011e7d643932f45a74ff9ae5c6ada4bd8cdec4dd1949b96f0402b6091cd6  /home/tuncay/Projects/DPIssOff/docs/adr/0008-dns-strategy.md
8884d99eb1bee36f8b820c2ceba01fd8fae0c6f4303689b076b317287936e97b  /home/tuncay/Projects/DPIssOff/docs/adr/0009-gui-deferred.md
317771e8617ca5d9154863c0259399c2f7598e3863240a52c6366459075b2a70  /home/tuncay/Projects/DPIssOff/docs/adr/0010-license.md
df6152447e211df7d7086aa8d66e5c01299600c16371bfe44f5f1a2745ada80f  /home/tuncay/Projects/DPIssOff/docs/adr/0011-no-mitm-no-telemetry.md
2e4c5502bf7357ee64a50343a09c48956470991a6b74b62d12dd3692c0c3e805  /home/tuncay/Projects/DPIssOff/docs/adr/README.md
641c2478a9b1eafa5fab917f3329ed3c7ba923321de0b83e2fb5f730e69e890b  /home/tuncay/Projects/DPIssOff/docs/APP_ISOLATION.md
c612731d8854be769eb604b45d811b83a9cddf9868c83570abc5be2b7641d4fd  /home/tuncay/Projects/DPIssOff/docs/ARCHITECTURE.md
73de9b1063cecf5b78a625aed88827d8720729af491447d8909baffab440bf8a  /home/tuncay/Projects/DPIssOff/docs/COMPATIBILITY.md
978a1f16b4d4d817f3c6f6d889c44540670001bfece44350ca9c880771f2180e  /home/tuncay/Projects/DPIssOff/docs/DEVELOPMENT_ROADMAP.md
5db589aa1a545f4b8699f11b08b23d6ccaa173e66420a972c4310f4d9555e159  /home/tuncay/Projects/DPIssOff/docs/DISCORD_COMPATIBILITY.md
835f4cb0aad5deabcac6835ba567fc7c5e21fe861976dd4c3a206e7fd5078185  /home/tuncay/Projects/DPIssOff/docs/LICENSE_ANALYSIS.md
558718189bb4ae671d2b3a74299199d648433049425bc6d16079a5fb45612ca8  /home/tuncay/Projects/DPIssOff/docs/LIFECYCLE.md
6967172be05fccab1fb0aa299962c017ec6fe6f089b54334341ab2a631347529  /home/tuncay/Projects/DPIssOff/docs/LOGGING.md
129692eabbdadc04e5769dbd36e500a988b4fe4559ff53c6ea7d9ce3f3ad86d6  /home/tuncay/Projects/DPIssOff/docs/MVP_SPECIFICATION.md
65eb72952f67e7104b3962221b9a0f7bbccc34f3aa16793ffab2f3dda55cc526  /home/tuncay/Projects/DPIssOff/docs/OPEN_QUESTIONS.md
f5c4fb81c8ca7fdfae37a6b6e2363eecd9c7a5d7c8899e4c76c0cfea7ae66d85  /home/tuncay/Projects/DPIssOff/docs/PERFORMANCE.md
81380622526fb85adceca7cc281b03631f87cbb12f6707547606ef7781441be7  /home/tuncay/Projects/DPIssOff/docs/PROJECT_OVERVIEW.md
9017e69c55d6790f28048dddc43edaec7e893d4e7fd11214de4093b1648f8c74  /home/tuncay/Projects/DPIssOff/docs/PROTOCOL_ANALYSIS.md
9b86940357db49d07988038e2e67a9f7cf6bacd1b046fc27e1a65f8a606b5765  /home/tuncay/Projects/DPIssOff/docs/RELEASE_PROCESS.md
e6bc69b0ee598e1f084005be4fa8ccace4994b937692c25752f65cd979de7a5c  /home/tuncay/Projects/DPIssOff/docs/REPOSITORY_STRUCTURE.md
abe18f06eb83a23fb0214139dcffe5ae9b59107ec7368e0229d5a6715828a32f  /home/tuncay/Projects/DPIssOff/docs/REQUIREMENTS.md
618ad2633523575c3da1c04854071675838061c6f92517675e888206769dc759  /home/tuncay/Projects/DPIssOff/docs/SECURITY.md
b60d2bf7c625d685d36030c910feedbba2c8bf3212bf332e237c6f5988f1e58a  /home/tuncay/Projects/DPIssOff/docs/TECHNICAL_RESEARCH.md
a55e53541d942467c1702e471f7c13d7ca3549773aed444a57f4c42ad4415f93  /home/tuncay/Projects/DPIssOff/docs/TECHNOLOGY_DECISIONS.md
710c7264fe91036bf5c46b9d37eb72977e3654bc710898b8a519dded85ea5d19  /home/tuncay/Projects/DPIssOff/docs/TEST_STRATEGY.md
f2e1c6af0413cf26d4d1aa4ca2dc631adb4944b843d391086b27488a773a5a34  /home/tuncay/Projects/DPIssOff/docs/THREAT_MODEL.md
6f5162d541af6f807245d9bf0be975daff284ac4a1cd1cdb05a13dbe0d2ae665  /home/tuncay/Projects/DPIssOff/README.md
```
