# DPIssOff — Phase 1B Gerçek Host Sonuçları ve Nihai Uzlaştırma Raporu (`PHASE_1B_RESULTS`)

Bu belge, gerçek Arch Linux host ortamında (`Linux 7.3.6-zen1-2-zen`, `x86_64`, `rustc 1.100.1`, `systemd --user`, `unshare`, `Chromium 158`, `tcpdump`) yürütülen Phase 1B PoC çalıştırmalarının nihai sonuçlarını ([research/results/host/](./results/host/)), merkezi doğrulama çıktısını ([aggregated_poc_status.json](./results/aggregated_poc_status.json)) ve iki bağımsız Rust benchmark çalıştırmasının karşılaştırmalı ölçümlerini belgeler.

---

## 1. Gerçek Host Ölçümleri: Rust `Tokio 1.54.1` (Run 1 & Run 2) vs `std::net` vs Python `asyncio`

### A. Rust/Tokio Prototip Ölçümleri (`current_thread` + `max_blocking_threads(16)`)

| Metrik | Host Run 1 (`006d872` öncesi) | Host Run 2 (Nihai Host) | Hedef (PoC Prototip) | Not |
| :--- | :---: | :---: | :---: | :--- |
| **Startup süresi (medyan)** | `0.73 ms` | `0.66 ms` | `< 50 ms` | Doğrulandı |
| **Shutdown süresi (medyan)** | `0.65 ms` | `0.85 ms` | `< 1000 ms` | `SIGTERM` kapanışı |
| **Idle `VmRSS` / `Base FDs` / Thread** | `2.83 MiB` / `10` / `1` | `2.82 MiB` / `10` / `1` | `≤ 15 MiB` | Doğrulandı |
| **256 bağlantı `opened_ok`** | `256 / 256` | `256 / 256` | `256 / 256` | Kararlı |
| **256 bağlantıda `VmRSS`** | `7.18 MiB` | `7.17 MiB` | `≤ 35 MiB` (MVP) | Üretimde parser/TLS/config eklenir |
| **256 bağlantıda aktif FD** | `522` | `522` | `FD_base + 2 × C` | `10 + 2×256 = 522` formülünü doğruladı |
| **Cleanup sonrası FD** | `10` | `10` | `== Base FDs` | Sıfır FD sızıntısı |
| **Normal / Peak Blocking Threads** | `1` / `17` | `1` / `17` | `1` / `≤ 17` | `32` paralel `spawn_blocking` altında |
| **Proxy `p95` gecikme** | `0.063 ms` | `0.385 ms` | `≤ 2 ms` | Host CPU/scheduler yüküne göre doğal varyans |
| **16 MiB Yerel Throughput** | `7503.0 Mbps` | `3292.8 Mbps` | Ölçüm | Scheduler/CPU frekansına bağlı doğal varyans |

*Önemli Ayrım:* Yukarıdaki değerler yalın prototip proxy ikilisi ölçümleridir (`FD_total = FD_base + 2 × concurrent_connections`); üretim ikilisinde (`dpissoff-cli`) profil yükleme, `NETLINK_SOCK_DIAG` ve `pidfd`/`cgroup.events` izlemesi ek kaynak tüketecektir. En yüksek throughput (`7503 Mbps`) veya en düşük latency (`0.063 ms`) sabit ürün garantisi olarak sunulmaz.

### B. `rust_std_bench` (Thread-per-Connection) ve Python `3.14.10 asyncio` Karşılaştırması

| Metrik | Rust `std::net` (Nihai Host) | Python `3.14.10 asyncio` (Nihai Host) | Mimari Çıkarım |
| :--- | :---: | :---: | :--- |
| **Startup / Idle `VmRSS`** | `0.38 ms` / `2.49 MiB` | `47.68 ms` / `26.62 MiB` | `tokio current_thread` startup'ta yakın, idle RAM'de ~9x daha hafiftir. |
| **256 bağlantı hedefi (`opened_ok`)** | **`169 / 256` (`PARTIAL`)** | `256 / 256` | `std::net` thread-per-connection `TasksMax`/thread patlamasıyla 256'ya ulaşamadı. |
| **Tepe FD / OS Thread** | `1018` FD / **`508` thread** | `519` FD / `1` thread | `Tokio` (`522` FD, `1` thread) mimarisi kesinleştirildi (`OQ-11` → `RESOLVED`). |

---

## 2. Düzeltme Sonrası Doğrulanan Host Deneyleri (`POC-03`, `POC-05`, `POC-17`)

- **`POC-03` ([systemd_scope_poc.json](./results/host/systemd_scope_poc.json)):** **`PASS`** — `in_app_slice = true`, `child_inherited_same_scope = true`, `populated_while_alive = "1"`, `child_alive_after_parent_exit = true`, `populated_right_after_parent_exit = "1"`, `populated_after_exit_or_collected = "collected"` (`cleanup_elapsed_ms = 2111.28 ms`), `independent_scope_b_unaffected = true`, `cgroup_depth_levels = 5`.
- **`POC-05` & `POC-17` ([netns_lab_poc.json](./results/host/netns_lab_poc.json)):** **`PASS`** — `unshare_user_net_ok = true`, `inner_rc = 0`, `lo_up_and_isolated = true`, `poc05_checks` (`app_a_via_proxy_a`, `app_b_unselected_direct_and_unaffected`, `app_c_via_proxy_c`, `no_global_proxy_env_set`) tümü `true`, `poc10 = "PASS"`, `poc11 = "PASS"`, `tcpdump_status = "captured"`, `tcpdump_in_userns_rc = 0`, `tcpdump_packets_captured = 4` (`238 packets received by filter`).
  - *Kapsam Notu:* `POC-17` kapsamında `lo` üzerinde `4` sentetik paketin yakalanması yalnızca izole laboratuvar içi gözlemlenebilirliği doğrular; fiziksel ağ davranışı, gerçek ISS altyapısı veya gerçek DPI etkinliği kanıtı değildir.
- **Gerçek `Chromium 158` ([chromium_proxy_poc.json](./results/host/chromium_proxy_poc.json)):** **`PASS`** — `chromium_dom_received_marker = true`, `chromium_delegated_dns_atyp_0x03 = true`, `proxy_parsed_http_host = true`, `unselected_direct_fetch_ok = true` (`11` proxy bağlantısı).

---

## 3. Kalan `PARTIAL` PoC'ların Nihai Durumu (`13 PASS / 4 PARTIAL / 0 FAIL`)

1. **`POC-01` (`DEFER TO APPLICATION INTEGRATION`):** `systemd --user` scope ve tek-örnek mantığı geçti; `/usr/bin/discord` hostta kurulu değil.
2. **`POC-02` (`DEFER TO APPLICATION INTEGRATION`):** Gerçek `Chromium 158` geçti; Discord/Electron Node/updater/UDP yığını Milestone 7'ye ertelendi.
3. **`POC-07` (`MANDATORY SECURITY GATE BEFORE ALPHA`):** Aynı-UID süreci `/proc/net/tcp` ile portu bulup bağlanabildi (`0500`); gerçek `UID 1001 vs UID 1000` ve `hidepid=2` VM doğrulaması Alpha öncesi zorunlu güvenlik kapısıdır.
4. **`POC-09` (`DEFER TO APPLICATION INTEGRATION`):** Mock DNS ve gerçek `Chromium 158` `ATYP 0x03` geçti; gerçek Electron async DNS testi Milestone 7'ye ertelendi.

---

## 4. Lisans Kararı (`OQ-08` Onaylandı) ve Architecture Freeze Geçiş Özeti

- **Benimsenen Lisans (`OQ-08` → `RESOLVED`):** Kullanıcı onayıyla **`MIT OR Apache-2.0`** çift lisansı benimsendi (`LICENSE-MIT`, `LICENSE-APACHE`, `ADR-V2-008` `ACCEPTED`; gelecek Cargo workspace SPDX değeri: `"MIT OR Apache-2.0"`). `tokio 1.54.1` dahil tüm `Cargo.lock` geçişli bağımlılıkları %100 uyumludur (copyleft çakışması `0`).
- **Kanonik Freeze Kararı:** Tüm kapı değerlendirmeleri, güvenlik sözleşmesi ve 8 milestone implementasyon planı [docs/ARCHITECTURE_FREEZE.md](../docs/ARCHITECTURE_FREEZE.md) içindedir.
