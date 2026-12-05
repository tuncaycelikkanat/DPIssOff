# DPIssOff — Tehdit Modeli (`THREAT_MODEL`)

Bu belge DPIssOff Architecture V2 MVP (`v0.1`) sisteminin güven sınırlarını, tehdit aktörlerini ve 14 somut güvenlik vektörünün analizini içerir.

---

## 1. Güven Sınırları (9 Sınır)

1. **CLI (`dpissoff`):** Kullanıcı argümanları, `--` sonrası uygulama argümanları, `euid == 0` kontrolü.
2. **Yapılandırma ve Runtime Dosyaları:** `~/.config/dpissoff/*.toml`, `$XDG_RUNTIME_DIR/dpissoff/sessions/*.json` (`0700`/`0600`).
3. **Uygulama Süreci (`app.slice` Scope):** Başlatılan Chromium/Electron veya `generic` süreç ağacı.
4. **Yerel Proxy (`127.0.0.1:0` / `[::1]:0`):** Ephemeral SOCKS5 dinleyicisi, `dpissoff-core` parser'ı, `executor`.
5. **İşletim Sistemi / Kernel:** `NETLINK_SOCK_DIAG`, `/proc`, `pidfd`, `cgroup v2`, `RLIMIT_NOFILE`.
6. **Diğer Yerel Süreçler (Aynı UID):** Kullanıcının diğer uygulamaları/eklentileri (*aynı UID içinde tam erişim izolasyonu kapsam dışıdır*).
7. **Diğer Kullanıcılar (Farklı UID):** Aynı makinedeki başka yerel kullanıcı hesapları (`UID 1001` vb.).
8. **Harici Ağ:** ISP/DPI orta düğümleri, yerel LAN, uzak sunucular (malformed yanıt / DNS rebinding).
9. **Bağımlılıklar (Supply Chain):** Cargo crate ağacı ve `Cargo.lock`.

```mermaid
flowchart LR
    subgraph TB_USER ["Güven Alanı: Kullanıcı UID 1000"]
        CLI["1. CLI ve Profiller"]
        APP["3. Hedef Uygulama Scope"]
        PROXY["4. Oturum Proxy + Core"]
        SAME["6. Aynı-UID Süreçler (İzolasyon Dışı)"]
        FILES["2. Config ve Runtime 0700/0600"]
    end

    subgraph TB_OTHER ["7. Diğer Kullanıcılar (UID != 1000)"]
        ATK_LOCAL["Yerel Saldırgan UID 1001"]
    end

    subgraph TB_OS ["5. Linux Kernel / OS"]
        KERN["sock_diag / cgroup v2 / pidfd"]
    end

    subgraph TB_NET ["8. Harici Ağ / ISP / Sunucu"]
        EXT["Uzak Sunucu ve DPI"]
    end

    CLI -->|"argv (shell yok)"| APP
    APP -->|"Loopback SOCKS5"| PROXY
    SAME -.->|"Aynı UID: Loopback'e erişebilir, SSRF engellenir"| PROXY
    ATK_LOCAL -.->|"Engellenir (sock_diag UID + 0700)"| PROXY
    PROXY <-->|"NETLINK_SOCK_DIAG"| KERN
    PROXY <-->|"Güvenilmeyen Baytlar (16 KiB)"| EXT
```

---

## 2. 14 Tehdit Vektörü Analizi

| # | Tehdit Vektörü | Saldırı Senaryosu | Güven Sınırı | Önlem (`REQ-V2-*`) | Doğrulama | Kalan Risk |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **Local proxy abuse** | Aynı makinedeki süreç/eklenti açık proxy'yi kendi dış trafiği için kullanır. | `4 ↔ 6, 7` | Farklı UID `sock_diag` ile reddedilir (`REQ-V2-S02`); port allowlist (`REQ-V2-S03`). | `POC-07`, `TEST-V2-S02` | Aynı-UID süreçler port `80/443` genel hedeflere proxy'yi kullanabilir. |
| 2 | **Unauthorized access** | `UID 1001` kullanıcısı `UID 1000`'in proxy veya session JSON dosyasına erişir. | `2, 4 ↔ 7` | Runtime dizini `0700`, dosya `0600`; `NETLINK_SOCK_DIAG` fail-closed (`REQ-V2-S02`, `REQ-V2-I02`). | `POC-07` (`PARTIAL`), **`TEST-V2-S02-VM` (Alpha Zorunlu Kapı)** | Çok kullanıcılı `UID 1001 vs 1000` + `hidepid=2` VM testi henüz koşulmadı (doğrulanmış sayılmaz). |
| 3 | **Local network access** | Uygulama içi XSS veya yerel süreç proxy üzerinden LAN (`192.168.x`, `10.x`, `fc00::/7`) tarar. | `3, 6 ↔ 4` | `allow_private_destinations = false` ile RFC1918/ULA/link-local reddi (`REQ-V2-S03`). | `POC-06`, `TEST-V2-S03` | Kullanıcı açıkça `allow_private_destinations = true` yaparsa açılır. |
| 4 | **Sensitive destination handling** | `127.0.0.1:22`, `169.254.169.254` (metadata) veya `::ffff:127.0.0.1` bypass denemesi. | `3, 6 ↔ 4` | Loopback, metadata CIDR, `::ffff:0:0/96` unwrap ve profil `ports` allowlist (`REQ-V2-S03`). | `POC-06`, `TEST-V2-S03` | Yalnız profildeki portlara (örn. `80, 443`) genel IP'ler açık kalır. |
| 5 | **DNS rebinding risk** | Saldırgan domain ilk sorguda public IP, milisaniye sonra `127.0.0.1` döner (`TOCTOU`). | `4 ↔ 8` | Tek `getaddrinfo` çağrısı → tüm IP'ler SSRF filtresinden geçer → doğrudan IP'ye bağlanılır (`REQ-V2-S03`). | `POC-06`, `TEST-V2-S03` | Çok düşük (TCP bağlantısı çözümlenen IP'ye kurulur). |
| 6 | **Command injection** | Profil `exec` alanında `; rm -rf`, `$(...)` veya `sh -c` ile kabuk çalıştırma. | `1, 2 ↔ 5` | `sh -c` yasak; `exec` mutlak yol + executable doğrulama + `argv` dizisi (`REQ-V2-S05`). | `TEST-V2-U04`, `TEST-V2-S05` | Profil dosyası zaten kullanıcının kendi yazabildiği alandadır. |
| 7 | **Argument injection** | `dpissoff run` içine geçirilen ek argümanların `systemd-run` bayraklarını ezmesi. | `1 ↔ 3` | `systemd-run ... -- <exec>` `--` sınır ayırıcı; ayrıca profile özel argüman doğrulaması (`REQ-V2-S05`). | `TEST-V2-S06` | Hedef uygulamanın kendi CLI flag'leri hedeflenebilir (beklenen kullanım). |
| 8 | **Resource exhaustion** | Binlerce eşzamanlı SOCKS5 bağlantısı, dev peek, yavaş half-close soketlerle FD/RAM/thread tükenmesi. | `3, 6, 8 ↔ 4` | `max_connections` (`256`/`1024`), `max_handshakes=64`, `RLIMIT_NOFILE` clamp, `max_blocking_threads(16)`, 6 timeout (`REQ-V2-S06`). | `POC-12`, `POC-13`, `TEST-V2-S07` | Aynı-UID süreci kotayı doldurarak yeni oturum akışlarını reddettirebilir. |
| 9 | **Malformed protocol input** | Bozuk TLS `ClientHello` uzunlukları, HTTP header taşması veya bozuk SOCKS5 paketi. | `3, 8 ↔ 4` | `#![forbid(unsafe_code)]`, `unwrap` yasak, `16 KiB` peek sınırı, 4 `cargo-fuzz` hedefi, fail-open (`REQ-V2-F06`). | `POC-16`, `TEST-V2-F01..F04` | Yalnız ilgili tek bağlantı fail-open veya kapanır; süreç çökmez. |
| 10 | **Race conditions** | Çoklu `dpissoff run` aynı profili yarışla açar veya runtime JSON yarım yazılır. | `1, 2 ↔ 5` | Runtime JSON atomik `O_CREAT \| O_EXCL` / temp+rename yazımı ve profil lock kontrolü (`REQ-V2-F04`, `REQ-V2-F09`). | `POC-04`, `TEST-V2-I05` | Single-instance `/proc` taraması başlatma anı penceresini daraltır. |
| 11 | **PID reuse** | Çöken `dpissoff` veya uygulamanın PID'ini başka süreç alır; `dpissoff stop` yanlış süreci öldürür. | `2 ↔ 5` | `pidfd_open(2)` + `/proc/<pid>/stat` start-time ticks + scope unit adı eşleştirmesi (`REQ-V2-I03`). | `POC-03`, `POC-15`, `TEST-V2-E06` | Sıfıra yakın. |
| 12 | **Configuration tampering** | Başka yerel kullanıcının grup-yazılabilir config/profil dosyasına zararlı `exec` eklemesi. | `2 ↔ 6, 7` | Başlatmada/doctor'da config izinleri (`0o022`) denetlenir ve açık uyarı basılır (`REQ-V2-S05`). | `TEST-V2-I07` | Kullanıcının kendi `chmod` hatası uyarıyla bildirilir. |
| 13 | **Sensitive logging** | Parola, Discord token, cookie, HTTP gövdesi veya domain'lerin loglara sızması. | `3, 4 ↔ 2` | `INFO` domain/IP yazmaz; `TRACE` dahil payload/secret yasak; `DEBUG` uyarılı; `--redact` (`REQ-V2-S07`). | `TEST-V2-S08` | `DEBUG` açılırsa ziyaret edilen SNI/Host yerelde görünür (uyarılı). |
| 14 | **Supply chain attacks** | Zararlı Cargo crate, eski CVE veya uyumsuz lisans girişi. | `9 ↔ 4` | Minimal crate ayak izi, `Cargo.lock` `--locked`, `cargo-deny` CI kapısı (`REQ-V2-S08`). | `TEST-V2-S09` | Rust ekosisteminin genel sıfır-gün riski tamamen sıfırlanamaz. |

---

## 3. Saldırgan Sınıfları ve MVP Garanti Matrisi (5 Saldırgan Sınıfı)

| Saldırgan Sınıfı | Örnek Tehdit / Erişim Düzeyi | MVP Engellemeyi Hedefler mi? | MVP Önlemi ve Kanıt Durumu | Sağlanmayan Garanti (Açık Sınır) |
| :--- | :--- | :---: | :--- | :--- |
| **`Untrusted remote input`** | Bozuk TLS/HTTP yanıtı, aşırı uzun başlık, DNS rebinding, kara delik TCP sunucusu | **Evet** | `dpissoff-core` `#![forbid(unsafe_code)]`, `16 KiB` peek sınırı + `drop()`, 6 timeout, tek-çözümleme SSRF (`POC-06`, `10`, `11`, `12`, `16` `PASS`; üretim kodu fuzzing bekler) | İstemcinin kendi uygulama katmanı (Chromium/Electron JS motoru) açıkları |
| **`Different local UID`** | Aynı makinedeki başka yerel kullanıcı (`UID 1001`) `UID 1000` proxy/runtime verisine erişmeye çalışır | **Evet** *(Doğrulama Bekler)* | `0700`/`0600` izinler + `NETLINK_SOCK_DIAG` `idiag_uid == geteuid()` fail-closed (`POC-07` **PARTIAL** — Alpha öncesi **`TEST-V2-S02-VM` zorunludur**) | `UID 1001 vs 1000` + `hidepid=2` VM testi tamamlanana kadar kanıtlanmış sayılmaz |
| **`Same-UID process`** | Kullanıcının aynı `UID` altında çalıştırdığı başka bir süreç veya kötü amaçlı betik | **Hayır (Hasar Sınırlama Yalnız SSRF)** | SSRF CIDR + port allowlist (`REQ-V2-S03`) ve `max_connections` kotası (`POC-06`, `POC-07`) | Aynı `UID` sürecinin loopback portu görmesini/kullanmasını veya kotayı doldurmasını engellemez |
| **`Compromised target application`** | Hedef uygulama içindeki XSS/renderer açığı veya kötü eklenti | **Kısmi (SSRF / Shell Yok)** | Özel/yerel ağ hedeflerine SSRF (`0x02`) ve `sh -c` komutu engellenir (`REQ-V2-S03`, `S05`) | Uygulamanın kendi doğrudan açtığı soketler, UDP, Node.js modülleri veya profildeki `80/443` genel hedefler |
| **`Privileged local process`** | `root` (`UID 0`) veya `CAP_NET_ADMIN`/`CAP_SYS_PTRACE` sahibi yerel süreç | **Hayır (`OUT OF SCOPE`)** | Yok (root bellek/soket/ağ üzerinde mutlak yetkiye sahiptir) | Bellek okuma, `ptrace`, `nftables`/paket dinleme veya yerel kullanıcı izolasyonunu aşma |
