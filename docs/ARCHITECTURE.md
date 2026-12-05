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

*Mühendislik Kanıtı:* Bu sadeleştirme `REQ-V2-F01..F11` tasarım çerçevesi ile uyumludur ve `POC-03`/`04`/`05`/`13`/`14`/`15` deneylerinde doğrulanmıştır (`13 PASS`, `4 PARTIAL`, `0 FAIL`). Always-on daemon veya helper yalnızca (a) Milestone 7 canlı Discord testi (`POC-02`) sonrası proxy-flag'siz uygulamaların (`A2` transparent) zorunlu tutulması veya (b) GUI (`DPIssOff Desktop`) eklenmesi gerektiğinde (`Faz 7`) haklı çıkar.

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

**Tasarım Sonucu:** `tlsrec` V2 MVP'nin birincil deterministik tekniğidir; `split` ise `TCP_NODELAY=1` ile tamamlayıcı tekniktir (`POC-17` izole `netns` + `tcpdump` ortamında 4 sentetik loopback paketi gözlemlemiş olup gerçek ISP/DPI wire etkinliği henüz ölçülmemiştir). `TCP_MAXSEG` (`mss`) tüm bağlantı ömründe hız düşürdüğü için `MUST` değil `COULD` olarak tutulur.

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

### 4.2 PoC Benchmark Ölçümleri vs Üretim Kabul Hedefleri

> [!IMPORTANT]
> Aşağıdaki PoC ölçümleri yalın Rust/Tokio prototipinden (`dpissoff-poc-tokio-bench`, `tokio 1.54.1` `current_thread + max_blocking_threads(16)`) alınmıştır (`POC-13`, Run 1 & Run 2). **PoC prototip sonuçları, tam üretim ikilisi (`dpissoff-cli`) kabul testleri (`TEST-V2-P01..P05`) yerine geçmez;** üretim ikilisi `NETLINK_SOCK_DIAG`, profil yükleme, `pidfd`/`cgroup.events` ve parser katmanı nedeniyle ek FD (`FD_base`) ve bellek tüketecektir. En iyi throughput (`7503 Mbps`) veya en düşük latency (`0.063 ms`) değerleri ürün garantisi değildir.

1. **Doğrulanmış Prototip FD Formülü:** $FD_{\text{total}} = FD_{\text{base}} + 2 \times \text{concurrent\_connections}$ (`10 + 2×256 = 522` FD, temizlik sonrası `10` FD; Run 1 & Run 2). *Not:* Üretim ikilisinde `systemd` scope / `pidfd` / `NETLINK_SOCK_DIAG` FD'leri $FD_{\text{base}}$'e eklenecektir.
2. **Thread-per-Connection Reddi (`rust_std_bench`):** `std::net` prototipi `256` bağlantı hedefinde yalnızca `169` bağlantı açabilmiş, `508` OS thread ve `1018` FD üretmiştir; `Tokio current_thread` zorunluluğu deneysel olarak kanıtlanmıştır (`OQ-11` → `RESOLVED`).

| Metrik | PoC Ölçümü (Tokio Run 1 / Run 2) | Üretim Kabul Hedefi (`TEST-V2-P*`) | Test / Ölçüm Yöntemi | Doğrulama Durumu |
| :--- | :---: | :---: | :--- | :---: |
| **Idle RAM (`VmRSS`)** | `2.83 MiB` / `2.82 MiB` | **`≤ 15 MiB`** (kapı: `≤ 20 MiB`) | `/proc/<pid>/status` `VmRSS` | `PARTIALLY VERIFIED` *(PoC geçti; üretim kodu bekliyor)* |
| **Aktif RAM (`256` bağlantı)** | `7.18 MiB` / `7.17 MiB` (`256/256`) | **`≤ 25 MiB`** (kapı: `≤ 35 MiB`) | `VmHWM` + `/proc/<pid>/fd` (`522` FD PoC) | `PARTIALLY VERIFIED` *(PoC geçti; üretim kodu bekliyor)* |
| **Aktif RAM (`1024` bağlantı)** | PoC'ta çalıştırılmadı (`256`'ya kadar) | **`≤ 45 MiB`** (kapı: `≤ 64 MiB`, FD `≤ 2150`) | `testkit/lab` stres testi | `THEORETICAL` *(Milestone 7 stres testi)* |
| **Başlatma / Kapanış (medyan)** | `0.73 / 0.65 ms` (R1) · `0.66 / 0.85 ms` (R2) | `< 50 ms` / `< 1000 ms` | Çoklu çalıştırma medyanı | `PARTIALLY VERIFIED` *(PoC geçti)* |
| **Ek bağlantı gecikmesi (`p95`)** | `0.063 ms` (R1) · `0.385 ms` (R2) | **`≤ 2 ms`** (kapı: `≤ 3 ms`, desync hariç) | Loopback accept + passthrough p95 | `PARTIALLY VERIFIED` *(Varyans gözlendi; üretim `sock_diag` ekler)* |
| **Yerel 16 MiB throughput / CPU** | `7503.0 Mbps` / `3292.8 Mbps` (`3` / `7` tick) | **`≥ %80`** baseline oranı, **`≤ %10`** (`≤ %15`) CPU @100M | `testkit/lab` (`veth` + HTTP/iperf3) | `PARTIALLY VERIFIED` *(Üretim HTTP/TCP testleri Milestone 7)* |
| **OS Thread / Blocking Tavanı** | `1` normal / **`17`** tepe (`32` blocking görev) | **`≤ 20` OS thread** (asla `> 24`) | `/proc/<pid>/status` `Threads` | `VERIFIED BY EXPERIMENT` *(Prototip `max_blocking_threads(16)`)* |
