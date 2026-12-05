# DPIssOff — Sistem Mimarisi ve Performans Modeli (`ARCHITECTURE`)

Bu belge DPIssOff Architecture V2'nin daemonsuz, rootless, oturum tabanlı sistem mimarisini, V1'den çıkarılan bileşenleri, TCP/TLS katman modelini ve matematiksel kaynak/performans bütçesini tanımlar.

---

## 1. Mimari Genel Bakış (Daemonsuz, Rootless, Oturum Tabanlı)

DPIssOff V2 MVP (`v0.1`), her çalıştırmada kendi kendini yöneten izole bir oturum modeli kullanır (`ADR-V2-002`):
- **`dpissoff run <profile>`** komutu kendi sürecinde (`tokio` `current_thread`) profili doğrular, ephemeral loopback SOCKS5 dinleyicisini (`127.0.0.1:0` ve opsiyonel `[::1]:0`) açar, `systemd-run --user --scope --slice=app.slice` içinde uygulamayı başlatır ve `pidfd` + `cgroup.events` üzerinden yaşam döngüsünü izler.
- Oturum bittiğinde (`SIGTERM`, `SIGINT`, `dpissoff stop` veya uygulama çıkışı) dinleyici, soketler, `systemd` scope'u ve `$XDG_RUNTIME_DIR/dpissoff/sessions/<id>.json` dosyası doğrudan aynı oturum tarafından kapatılıp temizlenir.

```mermaid
flowchart LR
    U["dpissoff run discord"] -->|"argv + --proxy-server"| SD["systemd-run --user --scope (--slice=app.slice)"]
    SD --> APP["Uygulama Scope (Chromium / Electron)"]
    APP -->|"Loopback Ephemeral SOCKS5 :0"| PROXY["dpissoff Oturum Proxy (Aynı Süreç)"]
    PROXY -->|"NETLINK_SOCK_DIAG UID + SSRF Filtresi"| CORE["dpissoff-core (Parser + Strateji Planı)"]
    CORE -->|"tlsrec / split veya Fail-Open"| UP["Upstream TCP (İnternet)"]
    OTHER["Diğer Uygulamalar (Firefox, Steam)"] -->|"Doğrudan (Dokunulmaz)"| UP
```

### V1'den Çıkarılan Bileşenler ve YAGNI Gerekçesi

| V1 Bileşeni | V2 MVP Durumu | Neden Çıkarıldı? |
| :--- | :---: | :--- |
| **`dpissoffd` (always-on daemon)** | **Çıkarıldı** (Faz 7'ye ertelendi) | Oturum başına süreç modeli aynı işi sıfır idle RSS ve sıfır IPC ile yapar (`ARCH-003`). |
| **`dpissoff-ipc` (`control.sock`)** | **Çıkarıldı** (Faz 7'ye ertelendi) | CLI ile daemon arası özel JSON framing protokolü gereksiz saldırı ve bakım yüzeyi ekliyordu. |
| **`sessions.json` crash reconciliation** | **Çıkarıldı** | Yerine basit `$XDG_RUNTIME_DIR/dpissoff/sessions/<id>.json` pid+start-time doğrulaması geldi (`REL-001`). |
| **Sabit portlar (`47010`/`47011`/`47012`)** | **Çıkarıldı** | Çoklu profil çakışmasına (`ARCH-001`) ve stale port sorununa yol açıyordu; yerine `:0` ephemeral port geldi. |
| **`dpissoff-helper` & `nftables`** | **Faz 7'ye ertelendi** | MVP rootless ve sıfır firewall değişikliği ile sınırlandırıldı (`REQ-V2-S01`). |
| **`zbus` (D-Bus crate ağacı)** | **Çıkarıldı** | `systemd-run --user --scope` doğrudan `argv` ile çalıştığı için onlarca D-Bus crate'i gereksizdir. |

*Mühendislik Kanıtı:* Bu sadeleştirme `REQ-V2-F01..F11` gereksinimlerinin tamamını karşılar. Always-on daemon veya helper yalnızca (a) `POC-02` sonrası proxy-flag'siz uygulamaların (`A2` transparent) zorunlu tutulması veya (b) GUI (`DPIssOff Desktop`) eklenmesi gerektiğinde (`Faz 7`) haklı çıkar.

---

## 2. Oturum Veri Akışı ve Yürütme Sırası

```mermaid
flowchart TD
    A["SOCKS5 İsteği (Loopback :0)"] --> B{"NETLINK_SOCK_DIAG: idiag_uid == geteuid()?"}
    B -->|"Hayır / Hata (Fail-Closed)"| DROP["Bağlantıyı Kapat"]
    B -->|"Evet"| C{"Port in profile.ports & Hedef IP SSRF Dışı?"}
    C -->|"Hayır"| REJ["SOCKS5 0x02 Reddi"]
    C -->|"Evet (ATYP 0x03 ise Tek-Çözümleme + Post-DNS SSRF)"| D["Upstream TCP Connect (10s Timeout)"]
    D --> E{"tokio::select! (2s Peek Timeout)"}
    E -->|"Upstream Önce Konuştu (Server-Speaks-First)"| FO["16 KiB Tamponu Drop Et -> Doğrudan Relay"]
    E -->|"İstemci Verisi Geldi <= 16 KiB"| P["dpissoff-core Parser (SNI / Host)"]
    P -->|"Parse Hatası / Timeout / Domain Dışı"| FO
    P -->|"Domain Eşleşti"| DES["Yazma Planı (tlsrec / split)"]
    DES --> REL["Tampon Drop -> copy_bidirectional (half_close=30s, idle=300s)"]
    FO --> REL
```

---

## 3. TCP Stream ve Protokol Katmanları Ayrımı

`AUDIT_REMEDIATION.md` §1.2 gereği DPI bypass davranışını yorumlarken şu 6 kavram birbirinden kesin olarak ayrılır:

1. **Application Write Boundaries (`write()`):** Userspace'ten sokete yapılan her `write()` çağrısı yalnızca kernel gönderme tamponuna bayt bırakır; wire üzerinde paket sınırı garanti etmez (`VERIFIED BY SOURCE` — `tcp(7)`).
2. **TCP Stream Semantics:** TCP mesaj sınırlarını korumayan sürekli bir bayt akışıdır.
3. **TCP Segment Boundaries (Wire-Level):** Ağ kartından çıkan gerçek IP/TCP paket sınırları `tcp_write_xmit()`, Nagle, tail coalescing, MSS/PMTU ve zamanlamaya bağlıdır (`VERIFIED BY SOURCE`); yalnızca `veth`/`NIC` üzerinde `tcpdump` ile (`POC-17`) gözlemlenebilir.
4. **TLS Record Boundaries (`RFC 8446` §5.1):** `tlsrec` tekniği, tek bir `ClientHello` el sıkışma mesajını bayt akışı içinde birden fazla `TLSPlaintext` (`0x16`) kaydına böler (`VERIFIED BY SOURCE`). Kernel TCP segmentlerini birleştirse bile TLS record sınırları bayt düzeyinde **deterministik** kalır.
5. **Receiver Buffering:** Alıcı uygulamanın `recv()` zamanlaması (örn. `EXP-03`'teki gecikmeli okuma) gelen ayrı segmentleri tek userspace okumada birleştirir; bu nedenle alıcı `recv()` çıktısı wire segment sayısını gösteremez.
6. **Kernel Offload (`TSO`/`GSO`/`GRO`):** Donanım veya kernel offload mekanizmaları küçük yazmaları birleştirebilir veya büyük yazmaları MSS'e bölebilir (`VERIFIED BY SOURCE`).

**Tasarım Sonucu:** `tlsrec` V2 MVP'nin birincil deterministik tekniğidir; `split` ise `TCP_NODELAY=1` ile tamamlayıcı tekniktir (`POC-17` ile wire davranışı doğrulanacaktır). `TCP_MAXSEG` (`mss`) tüm bağlantı ömründe hız düşürdüğü için `MUST` değil `COULD` olarak tutulur.

---

## 4. Performans ve Kaynak Bütçesi (Matematiksel Model)

İlk tasarımdaki `4096` bağlantı hedefi tek bir masaüstü uygulama oturumu için gerçekçi değildir (`PERF-001`). V2, her oturum için gerçek masaüstü ölçeğine göre bütçelenmiştir:
- **Varsayılan `max_connections`:** $C_{\text{def}} = 256$ (tek bir Discord/Chromium oturumu tipik olarak $10\text{--}60$ eşzamanlı TCP akışı açar `[ASSUMPTION]`).
- **Sert Üst Sınır:** $C_{\max} = 1024$.

### 4.1 Matematiksel Bağıntılar

1. **File Descriptors (FD):**
   $$FD_{\text{total}} = FD_{\text{base}} + 2 \cdot C + FD_{\text{dns}}$$
   - $FD_{\text{base}} \le 24$ (`stdin/stdout/stderr`, `epoll`, `eventfd`, v4/v6 dinleyiciler, `pidfd`, `cgroup.events`, `NETLINK_SOCK_DIAG` soketi).
   - Her aktif proxy bağlantısı $2$ FD (istemci soketi + upstream soketi) tüketir.
   - $FD_{\text{dns}} \le 16$ (eşzamanlı DNS `Semaphore(16)`).
   - $C = 256 \implies FD_{\text{total}} \le 24 + 512 + 16 = 552$; $C = 1024 \implies FD_{\text{total}} \le 24 + 2048 + 16 = 2088$.
   - **Başlangıç Koruması:** `dpissoff` açılışta `getrlimit(RLIMIT_NOFILE)` yumuşak limitini okur; etkin tavan $(RLIMIT_{\text{soft}} - 64) / 2$ değerini $max\_connections$ üstüne çıkarmaz (`EMFILE` önlemi).
2. **Userspace Bellek (RSS) & Handshake Tampon Havuzu:**
   $$M_{\text{userspace}} \approx M_{\text{base}} + H_{\max} \cdot B_{\text{peek}} + C \cdot (2 \cdot B_{\text{relay}} + M_{\text{task}})$$
   - $M_{\text{base}} \approx 8\text{--}15\text{ MiB}$ (Rust + `tokio` `current_thread` tabanı, `[ASSUMPTION]`).
   - Handshake aşamasındaki $16\text{ KiB}$ (`B_peek`) tamponları ayrı bir `Semaphore(max_handshakes = 64)` ile sınırlandırılır ($64 \times 16\text{ KiB} = 1\text{ MiB}$ tepe) ve handshake biter bitmez **relay başlamadan `drop()` edilir**.
   - Relay aşamasında `tokio::io::copy_bidirectional` varsayılan $2 \times 8\text{ KiB} = 16\text{ KiB}$ tampon kullanır (`VERIFIED BY SOURCE`) + task/soket state $M_{\text{task}} \approx 4\text{ KiB} \implies \sim 20\text{ KiB}$/bağlantı.
   - $C = 256 \implies M_{\text{userspace}} \approx 15 + 1 + (256 \times 20\text{ KiB}) \approx 21\text{ MiB}$.
   - $C = 1024 \implies M_{\text{userspace}} \approx 15 + 1 + (1024 \times 20\text{ KiB}) \approx 36\text{ MiB}$.
3. **Kernel Socket Buffers & Backpressure:**
   - Kernel `sk_rmem` / `sk_wmem` tamponları process RSS'inden ayrıdır (`rmem_default`/`tcp_rmem`).
   - `copy_bidirectional` her akışta tek yönlü okuduğunu karşı tarafa yazmadan sonraki `read()`'i çağırmadığı için yavaş upstream/istemci durumunda TCP penceresi doğal olarak dolar ve kullanıcı alanı tamponu büyümeden **backpressure** uygular (`VERIFIED BY SOURCE`).
4. **Tokio Runtime & Blocking Thread Havuzu:**
   - `tokio::runtime::Builder::new_current_thread()` kullanılır (1 async worker thread).
   - `getaddrinfo` ve `systemd-run` beklemeleri için Tokio'nun varsayılan `512` thread limiti (`VERIFIED BY SOURCE`) açıkça **`.max_blocking_threads(16)`** ile sınırlandırılır; ek olarak DNS çözümlemeleri `Semaphore(16)` arkasındadır.
5. **Bağlantı Zaman Aşımları (6 Sabit Sınır):**
   - `socks5_handshake_timeout`: `5 s`
   - `dns_timeout`: `5 s`
   - `upstream_connect_timeout`: `10 s`
   - `initial_peek_timeout`: `2 s`
   - `half_close_timeout`: `30 s`
   - `idle_timeout`: `300 s`

### 4.2 Performans Hedefleri Tablosu

*Uyarı:* Aşağıdaki hedeflerin tamamı **henüz ölçülmemiştir**; hiçbir değer benchmark sonucu olarak sunulmaz.

| Hedef | Hedef Değer | Hesaplama Gerekçesi | Test Ortamı | Ölçüm Yöntemi | Kabul Eşiği | Doğrulama Durumu |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| **Idle RAM (oturum boşta)** | `≤ 15 MiB` (`VmRSS`) | `current_thread` Tokio + daemon/zbus/TLS crate yok | `testkit/lab` (yerel host/netns) | `/proc/<pid>/status` `VmRSS` | `≤ 20 MiB` (MVP) | `ASSUMPTION` |
| **Aktif RAM (256 bağlantı)** | `≤ 25 MiB` (`VmHWM`) | `15 + 1 + 256 × 20 KiB ≈ 21 MiB` | `testkit/lab` mock yük | `/proc/<pid>/status` `VmHWM` | `≤ 35 MiB` | `THEORETICAL` |
| **Aktif RAM (1024 bağlantı)** | `≤ 45 MiB` (`VmHWM`) | `15 + 1 + 1024 × 20 KiB ≈ 36 MiB` | `testkit/lab` stres testi | `VmHWM` + `/proc/<pid>/fd` | `≤ 64 MiB` ve FD `≤ 2150` | `THEORETICAL` |
| **CPU (100 Mbit/s TCP relay)** | `≤ %10` (1 çekirdek) | 12.5 MB/s userspace `read/write` kopyası | `testkit/lab` (`veth` + `iperf3`/HTTP) | `perf stat` / `/proc/<pid>/stat` | `≤ %15` (MVP) | `ASSUMPTION` |
| **Ek bağlantı gecikmesi (p95)** | `≤ 2 ms` (desync hariç) | Loopback accept + `sock_diag` + passthrough | `testkit/lab` | Özel zamanlayıcı istemci (`100` örnek p95) | `≤ 3 ms` | `ASSUMPTION` |
| **Tek akış throughput oranı** | Baseline'ın `≥ %80`'i | `tlsrec`+`split` yalnız ilk pakette; sonra relay (`mss` kapalı) | `testkit/lab` büyük HTTP transfer | Baseline vs proxy oran medyanı | `≥ %80` | `ASSUMPTION` |
| **Thread / Blocking tavanı** | `≤ 20` OS thread | 1 runtime + 16 blocking + birkaç sistem thread'i | `testkit/lab` yoğun DNS yükü | `/proc/<pid>/status` `Threads` | Asla `> 24` | `THEORETICAL` |
