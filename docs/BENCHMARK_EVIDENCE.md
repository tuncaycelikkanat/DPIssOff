# DPIssOff — Kontrollü Loopback Pass-Through Benchmark Kanıtı

> [!IMPORTANT]
> **Kapsam ve Durum Sınırı:** Bu belge yalnızca `d5924b3` (`feature/tcp-relay-reliability`) üzerindeki mevcut genel amaçlı `LocalLoopbackProxy` + `NETLINK_SOCK_DIAG` + `BoundedResolver` + pass-through TCP relay altyapısının yerel loopback (`127.0.0.1`) ölçümlerini kaydeder. Aktif `tlsrec`/`split` trafik manipülasyonu, `systemd-run --user` başlatıcısı (`launcher.rs`), `testkit/lab` (`veth`) ve çok kullanıcılı Alpha güvenlik kapısı **`TEST-V2-S02-VM`** (`BLOCKED`) henüz tamamlanmadığından **Alpha: `NO-GO`** ve **Production Release: `NO-GO`** durumları geçerlidir.

---

## 1. Ölçüm Ortamı ve Tekrarlanabilir Yöntem

- **Git Temeli:** `feature/tcp-relay-reliability` @ `d5924b3` (`0.1.0-dev`, çalışma ağacı temiz)
- **Çekirdek & Mimari:** `Linux 7.3.7-zen1-1-zen x86_64`, `#![forbid(unsafe_code)]`, sıfır harici hedef (yalnızca `127.0.0.1` loopback)
- **Çalışma Profili:** `--release --offline` derlemesi; ayrılmış alt süreç (`--proxy <upstream_addr> <max_connections>`):
  - `LocalLoopbackProxy` (`127.0.0.1:0` ephemeral bind)
  - `LinuxPeerUidProvider` (canlı `NETLINK_SOCK_DIAG` peer-UID kontrolü)
  - `DestinationPolicy` (yalnız port `443` izin listesi) + `BoundedResolver` (`93.184.216.34:443` yönlendirmesi yerel mock loopback sunucuya bağlı)
  - `Tokio current_thread` + `max_blocking_threads(16)` + `RelayConfig::default()`
- **Örneklem Kaynağı:** Süreç metrikleri doğrudan çekirdek `/proc/<proxy_pid>/status` (`VmRSS`, `VmHWM`, `Threads`), `/proc/<proxy_pid>/fd` ve `/proc/<proxy_pid>/stat` (`utime + stime`, `CLK_TCK = 100`) alanlarından okundu.

Tekrarlanabilir harness kaynağı [tools/perf-bench/Cargo.toml](../tools/perf-bench/Cargo.toml) altındadır (`#![forbid(unsafe_code)]`, bağımsız kilitli crate):

```bash
cargo run --manifest-path tools/perf-bench/Cargo.toml --release --offline --locked
```

---

## 2. Ham Ölçüm Sonuçları ve Sınıflandırma

| Test ID | Senaryo / Metrik | Örneklem (`N`) | Kabul Eşiği (`ARCHITECTURE.md`) | Ham Ölçüm | Etiket / Durum |
| :--- | :--- | :---: | :---: | :--- | :---: |
| **`TEST-V2-P01`** | Idle RAM (`VmRSS`), `FD_base`, `Threads` | `N = 1` süreç | `≤ 15 MiB` (kapı `≤ 20 MiB`) | `VmRSS = 3.01 MiB` (`3080 KiB`), `VmHWM = 3.01 MiB`, `FD_base = 9`, `Threads = 2` | **`PASS`** |
| **`TEST-V2-P02`** | `256` Eşzamanlı Bağlantı + Kapanış Temizliği | `256/256` açık + kapanış | `≤ 25 MiB` (kapı `≤ 35 MiB`), `0` FD sızıntısı | `VmRSS = 11.65 MiB` (`11932 KiB`), `VmHWM = 11.65 MiB`, `peak_FD = 521`, `Threads = 15` · kapanış sonrası `FD = 9`, `VmRSS = 11.29 MiB` | **`PASS`** |
| **`TEST-V2-P02`** | `1024` Eşzamanlı Bağlantı + Kapanış Temizliği | `1024/1024` açık + kapanış | `≤ 45 MiB` (kapı `≤ 64 MiB`), `FD ≤ 2150`, `Threads ≤ 20` | `VmRSS = 37.38 MiB` (`38272 KiB`), `VmHWM = 37.38 MiB`, `peak_FD = 2057`, `Threads = 17` · kapanış sonrası `FD = 9`, `VmRSS = 37.01 MiB` | **`PASS`** |
| **`TEST-V2-P03`** | Ham Loopback Pass-Through Aktarımı & CPU Ticks | `N = 5 × 16 MiB` & `N = 5 × 64 MiB` | Doğrudan gözlem | `16 MiB`: doğrudan medyan `36338.7 Mbps`, proxy medyan `11697.1 Mbps` (`%32.2`), `4` tick (`0.040 s / 0.058 s`, burst `%69.1`) · `64 MiB`: doğrudan medyan `37831.6 Mbps`, proxy medyan `11848.0 Mbps` (`%31.3`), `14` tick (`0.140 s / 0.223 s`, burst `%62.7`) | **Doğrudan ham veri** |
| **`TEST-V2-P03`** | `@100 Mbit/s` CPU Tüketimi *(Projeksiyon)* | `5 × 16 MiB` / `5 × 64 MiB` verisinden türetilmiş | `≤ %10` CPU `@100 Mbit/s` (kapı `≤ %15`) | `16 MiB` burst → `%0.60` · `64 MiB` burst → `%0.52` | **`[ESTIMATE]`** *(doğrudan `100M` ölçümü değil)* |
| **`TEST-V2-P03`** | Şekillendirilmiş `100 Mbit/s` `veth` Baseline Oranı | — | `≥ %80` `@100 Mbit/s` (`testkit/lab`) | `testkit/lab` henüz implemente edilmedi | **`PENDING` / `BLOCKED`** |
| **`TEST-V2-P04`** | Bağlantı + SOCKS5 + `sock_diag` + 64B Echo RTT Gecikmesi | `N = 200` (`10` warmup sonrası) | Ek `p95 ≤ 2 ms` (kapı `≤ 3 ms`) | Doğrudan: `p50 = 0.049 ms`, `p95 = 0.061 ms`, `p99 = 0.067 ms` · Proxy: `p50 = 0.168 ms`, `p95 = 0.199 ms`, `p99 = 0.214 ms` · **Ek proxy yükü: `p50 = +0.119 ms`, `p95 = +0.137 ms`, `p99 = +0.147 ms`** | **`PASS`** |
| **`TEST-V2-P05`** | Yalnız `LocalLoopbackProxy` Süreç Başlatma / Kapanış | `N = 20` + final (`1024` sonrası) | `< 50 ms` başlatma, `< 1000 ms` kapanış | Startup: `p50 = 1.350 ms`, `p95 = 1.577 ms` · Shutdown: `p50 = 0.282 ms`, `p95 = 0.376 ms` · final shutdown `5.020 ms`, `0` artık süreç | **`PASS`** *(yalnız proxy; tam uygulama / `systemd-run` başlatma kapsam dışıdır)* |

---

## 3. Açık Sınırlar ve Zorunlu Kapılar

1. **`P03` CPU Sınıflandırması (`[ESTIMATE]`):** `%0.52`–`%0.60` değerleri, şerit sınırlamasız `~11.7–11.8 Gbps` burst koşumlarındaki `/proc/<pid>/stat` CPU tick sayılarının `100 Mbit/s` süreye doğrusal oranlanmasıdır; doğrudan `100 Mbit/s` şekillendirilmiş hat ölçümü `testkit/lab` ile M4/M7'de yapılmalıdır.
2. **`P05` Kapsam Sınırı:** `1.350 ms` / `1.577 ms` süresi yalnızca ayrık `LocalLoopbackProxy` sürecinin doğuş-kapanış süresidir; henüz uygulanmayan `launcher.rs` (`systemd-run --user --scope --slice=app.slice`) ve hedef uygulamanın açılış süresini temsil etmez.
3. **Çok Kullanıcılı VM Güvenlik Kapısı (`TEST-V2-S02-VM`):** Uygun çok kullanıcılı VM ortamı bulunmadığından **`BLOCKED`** durumundadır; tek-UID/mock testler VM doğrulaması yerine kabul edilmez.
4. **Sürüm Kapısı:** **Alpha = `NO-GO`**, **Production Release = `NO-GO`**.
