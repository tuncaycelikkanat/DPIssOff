# DPIssOff — Phase 1B Sonuç ve Değerlendirme Raporu (`PHASE_1B_RESULTS`)

Bu belge Faz 1B kapsamında yapılan ek PoC geliştirmelerini, çevrimdışı sandbox ile gerçek Arch Linux host ortamı arasındaki farkları, Rust benchmark ölçümlerini, `OQ-08` lisans önerisini ve Architecture Freeze hazırlık kararını belgeler.

---

## 1. Önceki (Phase 1) vs Phase 1B PoC Durumları

| PoC ID | Phase 1 Durumu | Phase 1B Sandbox Durumu | Host Üzerindeki Durum / Araç |
| :--- | :---: | :---: | :--- |
| `POC-01` | `PARTIAL` | `PARTIAL` (`systemd_scope_poc.py` → `BLOCKED` sandbox'ta) | `./research/run_phase1b.sh` ile gerçek hostta doğrulanacak |
| `POC-02` | `PARTIAL` | `PARTIAL` (`chromium_proxy_poc.py` → `BLOCKED` sandbox'ta, `rc=-5`) | Hostta gerçek `Chromium 158` ile doğrulanacak (Discord/Electron kurulu değil) |
| `POC-03` | `PARTIAL` | `PARTIAL` (`systemd_scope_poc.py` → `BLOCKED` sandbox'ta) | Hostta `systemd --user` + `cgroup.events` doğrulanacak |
| `POC-04` | `PASS` | **`PASS`** | Regresyonla korundu |
| `POC-05` | `PARTIAL` | `PARTIAL` (`netns_lab_poc.py` → `BLOCKED` sandbox'ta) | Hostta `unshare --user --net` ile doğrulanacak |
| `POC-06` | `PASS` | **`PASS`** | Regresyonla korundu |
| `POC-07` | `PARTIAL` | **`PARTIAL`** | Çok kullanıcılı VM gerektirir (`UID 1001 vs 1000` + `hidepid=2`) |
| `POC-08` | `PASS` | **`PASS`** | Regresyonla korundu |
| `POC-09` | `PARTIAL` | `PARTIAL` (`chromium_proxy_poc.py` → `BLOCKED` sandbox'ta) | Hostta Chromium `ATYP 0x03` remote DNS doğrulanacak |
| `POC-10` | `PASS` | **`PASS`** | Regresyonla korundu |
| `POC-11` | `PASS` | **`PASS`** | Regresyonla korundu |
| `POC-12` | `PASS` | **`PASS`** | Regresyonla korundu |
| `POC-13` | `PARTIAL` | **`PARTIAL`** (**Rust `std` bench `PASS`**; `tokio` çevrimdışı) | Hostta `rust_tokio_bench` ile `OQ-11` (`current_thread` + `max_blocking_threads(16)`) ölçülecek |
| `POC-14` | `PASS` | **`PASS`** | Regresyonla korundu |
| `POC-15` | `PASS` | **`PASS`** | Regresyonla korundu |
| `POC-16` | `PASS` | **`PASS`** | Regresyonla korundu |
| `POC-17` | `BLOCKED` | **`BLOCKED`** (`netns_lab_poc.py` sandbox'ta seccomp engelli) | Hostta `unshare --user --net` TCP laboratuvarı koşulacak |

---

## 2. Sandbox vs Gerçek Host Ortamı Farkları

| Özellik / Araç | Sandbox Ortamı (Gözlemlenen) | Gerçek Arch Linux Host (Kullanıcı Doğrulamalı) |
| :--- | :--- | :--- |
| **`rustc` / `cargo`** | `1.100.1` kurulu, **ancak ağ/crates.io önbelleği yok** (`~/.cargo/registry/cache` yok) | `1.100.1` + çevrimiçi `cargo` (Tokio çekebilir) |
| **`systemd --user`** | `$DBUS_SESSION_BUS_ADDRESS` ve `/run/user/1000` yok (`rc=1`) | Çalışıyor (`systemd-run --user --scope --slice=app.slice` `PASS`) |
| **`unshare --user --net`** | `Function not implemented` (seccomp) | `PASS` |
| **`Chromium 158.0.8127.107`** | Kurulu, fakat headless başlatma `userns` sandbox yüzünden `rc=-5` verdi | Başlatılabilir |
| **Discord / Electron** | Kurulu değil | `PATH` içinde yok |

---

## 3. Rust (`std`) vs Python (`asyncio`) Ölçümleri (`POC-13`)

Aşağıdaki değerler aynı makinede (`Linux 7.3.6-zen1-2-zen`, `x86_64`) **gerçekten çalıştırılarak** ölçülmüştür ([performance_limits.json](./results/performance_limits.json), [rust_std_bench.json](./results/rust_std_bench.json)):

| Metrik | Python `3.14 asyncio` PoC | Rust `1.100.1 std::net` (0 Bağımlılık, Thread-per-Conn) | Mimari Çıkarım |
| :--- | :---: | :---: | :--- |
| **Startup süresi (medyan)** | `55.19 ms` | **`1.49 ms`** | Rust başlangıcı `~37x` daha hızlı. |
| **Idle `VmRSS` / `VmHWM`** | `25.15 MiB` | **`2.44 MiB`** | Rust taban RSS hedefinin (`≤ 15 MiB`) çok altında. |
| **Connect latency (`p95`)** | `0.421 ms` | **`0.135 ms`** | Loopback proxy ek gecikmesi `< 0.2 ms` (hedef `≤ 2 ms`). |
| **256 bağlantıda `VmRSS`** | `29.93 MiB` | **`14.04 MiB`** | İki model de `≤ 35 MiB` altında. |
| **256 bağlantıda FD sayısı** | **`519`** (`7 + 2×256`) | **`1542`** (`6 + 6×256`, `try_clone` nedeniyle) | `std::net` + `try_clone()` 3 kat FD harcar! |
| **256 bağlantıda OS Thread** | **`1`** | **`769`** (`1 + 3×256`) | `thread-per-connection` `TasksMax=256`'yı 3x aşar; **Tokio `current_thread` şarttır!** |
| **16 MiB Yerel Throughput** | `3796.1 Mbps` (`%48.96`) | `6180.2 Mbps` (`%24.00`, direct `25.8 Gbps`) | Yerel loopback kopya tavanı; Rust `tokio` (`copy_bidirectional`) hostta ölçülecektir. |

**`rust_tokio_bench` Bağımlılık Gerekçesi:** Yalnızca `tokio = { version = "1", default-features = false, features = ["rt", "net", "io-util", "time", "sync", "macros", "signal"] }` (`MIT` lisansı) kullanır; `.max_blocking_threads(16)` sınırının 32 paralel `spawn_blocking` altında OS thread sayısını gerçekten `≤ 17` tuttuğunu ölçmek için hazırlanmıştır.

---

## 4. Kullanıcı Tarafından Gerçek Hostta Çalıştırılması Gereken Komut

Kök dizinde (sudo **olmadan**, sistem ayarlarına dokunmadan) şu komutu çalıştırın:

```bash
./research/run_phase1b.sh
```

Bu script sırasıyla `systemd_scope_poc.py`, `chromium_proxy_poc.py`, `netns_lab_poc.py`, `rust_std_bench`, `rust_tokio_bench` ve `run_all.py` regresyon paketini koşar, tüm sonuçları `research/results/*.json` içine kaydeder ve özet basar.

---

## 5. Kalan Güvenlik Sınırlamaları (`POC-07`)

- `NETLINK_SOCK_DIAG` (`127.0.0.1` ve `::1` için `idiag_uid=1000`) ve `/proc/net/tcp{,6}` fallback ile fail-closed mekanizması çalışmaktadır.
- **Ancak:**
  1. `UID` doğrulaması **uygulama kimliği değildir**.
  2. Ephemeral port **kimlik doğrulama değildir** (`POC-07`, aynı UID'deki başka bir sürecin `/proc/net/tcp` ile portu bulup bağlanabildiğini göstermiştir).
  3. Gerçek farklı kullanıcı (`UID 1001 vs 1000`) ve `hidepid=2` testi izole çok kullanıcılı VM gerektirir (`PARTIAL`).

---

## 6. Lisans Önerisi (`OQ-08`)

MVP (`v0.1`) kapsamından `libnftables` (`GPL-2.0-only`) çıkarıldığı için artık copyleft zorunluluğu yoktur (`ADR-V2-008`):
- **Aday Bağımlılık Lisansları:** `tokio` (`MIT`), `serde`/`toml`/`thiserror`/`clap`/`tracing`/`libc`/`rustix` (çoğunlukla `MIT OR Apache-2.0`).
- **Öneri:** Proje için **`MIT`** (öncelikli aday — sade, Rust/Zapret/ByeDPI ekosistemiyle %100 uyumlu, `cargo-deny` çakışması sıfır) veya Apache patent korumasını da dahil etmek için **`MIT OR Apache-2.0`**. *(Kullanıcı onayı olmadan `LICENSE` dosyası oluşturulmamış ve `ADR-V2-008` statüsü değiştirilmemiştir.)*

---

## 7. Nihai Karar ve Kalan Blokajların Sınıflandırılması

### Architecture Freeze Kararı: **`NO-GO`** *(Koşullu sonraki adım: `./research/run_phase1b.sh` + `OQ-08` onayı)*

1. **MVP mimarisini gerçekten engelleyen problemler:**
   - `OQ-08` açık kaynak lisansı kararı (proje sahibi onayı gerekir).
   - `rust_tokio_bench` (`OQ-11` / `max_blocking_threads(16)`), `systemd_scope_poc`, `chromium_proxy_poc` ve `netns_lab_poc` çıktılarının gerçek Arch hostta henüz koşulmamış olması.
2. **Ek test ortamı gerektiren doğrulamalar:**
   - Çok kullanıcılı VM (`UID 1001 vs 1000` ve `hidepid=2` altında `POC-07`).
   - Gerçek Discord / Electron istemcisiyle `POC-02` (Node updater kaçışı) ve `POC-09` (async DNS `OQ-12`) gözlemi.
   - `TEST-V2-E01` kabul kriterinin "%100 byte özdeşliği" yerine gerçekçi TCP/ClientHello kriterine güncellenmesi (Freeze öncesi `docs/` revizyonu).
3. **Kullanıcı tarafından kabul edilmesi gereken ürün sınırlamaları:**
   - Aynı UID altındaki başka yerel süreçler loopback SOCKS5 portunu keşfedip kullanabilir (SSRF filtresi hedefleri kısıtlasa da).
   - Node.js core modülleri, harici updater'lar, Firefox gibi proxy-flag'siz uygulamalar ve UDP ses/görüntü MVP kapsamı dışındadır.
   - Oturum proxy'si çökerse bağlı uygulama doğal fail-closed olur (yeniden başlatma gerekir).
4. **Gelecek sürümlere (Faz 7) ertelenebilecek problemler:**
   - `dpissoff-helper` (`CAP_NET_ADMIN`), `nftables` `flags owner` vs `flush ruleset` `EPERM`, `libnftables` vs saf Rust netlink, always-on daemon (`dpissoffd`), `dpissoff-ipc`, `UDP`/`NFQUEUE` (`A3`), GUI ve Global Mode.
