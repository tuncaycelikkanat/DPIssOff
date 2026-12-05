# DPIssOff — Phase 1B Gerçek Host Sonuçları ve Uzlaştırma Raporu (`PHASE_1B_RESULTS`)

Bu belge, gerçek Arch Linux host ortamında (`Linux 7.3.6-zen1-2-zen`, `x86_64`, `rustc 1.100.1`, `systemd --user`, `unshare`, `Chromium 158`) çalıştırılan Faz 1B testlerinin sonuçlarını ([research/results/host/](./results/host/)), merkezi doğrulama çıktısını ([aggregated_poc_status.json](./results/aggregated_poc_status.json)), tespit edilip düzeltilen 3 script hatasını (`POC-03`, `POC-05`, `POC-17`) ve Architecture Freeze (`G1`–`G6`) durumunu belgeler.

---

## 1. Gerçek Host Ölçümleri: Rust `Tokio 1.54.1` vs `std::net` vs Python `asyncio` (`POC-13` / `OQ-11`)

Aşağıdaki değerler gerçek Arch host JSON dosyalarından ([rust_tokio_bench.json](./results/host/rust_tokio_bench.json), [rust_std_bench.json](./results/host/rust_std_bench.json), [performance_limits.json](./results/host/performance_limits.json)) birebir alınmıştır:

| Metrik | Rust `Tokio 1.54.1` (`current_thread`) | Rust `std::net` (Thread-per-Conn) | Python `3.14.10 asyncio` PoC | Mimari Doğrulama (`OQ-11`) |
| :--- | :---: | :---: | :---: | :--- |
| **Çalışma modeli** | `current_thread` + `max_blocking_threads(16)` | İstemci başına OS thread + `try_clone()` | Tek thread `asyncio` | Tokio ikili crate (`dpissoff-cli`) onaylandı. |
| **Startup süresi (medyan)** | **`0.73 ms`** | `0.40 ms` | `43.18 ms` | `< 50 ms` hedefinin katbekat altında. |
| **Shutdown süresi (medyan)** | **`0.65 ms`** | — | `7.31 ms` | `SIGTERM` temiz kapanış `< 1 ms`. |
| **Idle `VmRSS` / `Base FDs` / Thread** | **`2.83 MiB` / `10` / `1`** | `2.49 MiB` / `4` / `1` | `25.16 MiB` / `7` / `1` | `≤ 15 MiB` hedefi fazlasıyla sağlandı. |
| **32 paralel blocking görevde tepe thread** | **`17`** (`1 + 16`) | — | — | `max_blocking_threads(16)` sınırı doğrulandı. |
| **256 bağlantı hedefi (`opened_ok`)** | **`256 / 256`** | **`169 / 256` (yetersiz)** | `256 / 256` | `std::net` 256'ya ulaşamadan tıkandı! |
| **256 bağlantıda `VmRSS` / FD / Thread** | **`7.18 MiB` / `522` / `1`** | `10.28 MiB` / `1018` / **`508`** | `29.95 MiB` / `519` / `1` | Tokio `≤ 35 MiB` hedefinin %20'sinde, sabit `1` thread ve `10 + 2×256 = 522` FD ile çalıştı. |
| **Bağlantı sonrası FD cleanup** | **`10` (`10 -> 10`)** | `4` (`4 -> 4`) | `7` (`7 -> 7`) | Sıfır FD sızıntısı. |
| **Connect latency (`p95`)** | **`0.063 ms`** (`direct: 0.018 ms`) | `0.132 ms` (`direct: 0.020 ms`) | `0.484 ms` (`direct: 0.155 ms`) | Hedef `≤ 2 ms` içinde (`+0.045 ms` ek yük). |
| **16 MiB Yerel Throughput (medyan)** | **`7503.0 Mbps`** (`%33.75`, `3` CPU tick) | `5376.6 Mbps` (`%20.13`, `8` tick) | `3401.7 Mbps` (`%46.18`, `9` tick) | Hem en hızlı proxy hem en düşük CPU maliyeti. |

---

## 2. Gerçek `Chromium 158` Sonuçları (`POC-02`, `POC-09`)

Host üzerindeki [chromium_proxy_poc.json](./results/host/chromium_proxy_poc.json) çıktısı:
- **Chromium başsız mod (`--proxy-server=socks5://127.0.0.1:<port>`):** `PASS` (`DPISSOFF_CHROMIUM_POC_OK` alındı, proxy `11` bağlantı kabul etti).
- **`ATYP 0x03` Remote DNS delegasyonu:** `chromium_delegated_dns_atyp_0x03 = true`, `proxy_parsed_http_host = true` (`POC-09 = PARTIAL`: Chromium geçti, gerçek Electron async DNS bekliyor).
- **Seçilmeyen istemci izolasyonu:** `unselected_direct_fetch_ok = true`.
- **Sınırlılık (`POC-02 = PARTIAL`):** Discord/Electron hostta kurulu olmadığı için yalnız Chromium yerel HTTP doğrulandı; Node.js çekirdek modülleri ve UDP ses bu deneyin dışındadır.

---

## 3. Hatalı 3 Host Deneyinin Kök Nedenleri ve Uygulanan Düzeltmeler

### A. `POC-03` (`systemd_scope_poc.py`) — Kök Neden ve Düzeltme
- **Gözlenen host hatası:** `in_app_slice = true`, `child_inherited_same_scope = true`, `populated_while_alive = 1`, `independent_scope_b_unaffected = true`, fakat **`populated_after_exit_or_collected = "1"`** → `FAIL`.
- **Kök neden:** `script_a`, `2.5 s` uyuyan arka plan alt süreci (`c`) başlatıp kendisi `0.4 s` sonra çıkmaktadır. `systemd-run --user --scope` ana süreç (`script_a`) bittiğinde döndüğü için (`t ≈ 0.4 s`), ardından yapılan `time.sleep(0.2)` sonrasında (`t ≈ 0.6 s`) alt süreç hâlâ `~1.9 s` daha canlıydı; cgroup kontrolü çok erken yapılmıştı.
- **Uygulanan düzeltme:** Kriterler gevşetilmeden, ana süreç çıktıktan sonra alt sürecin yaşadığı (`child_alive_after_parent_exit`) kaydedildi; ardından `6.0 s` zaman aşımlı `50 ms` adımlı bounded polling ile `cgroup.events` `populated == "0"` (veya `"collected"`) beklenir hale getirildi ve zaman aşımında kalan PID'ler `cgroup.procs`'tan raporlandı. Kapsam B bekleme süresi yarış oluşmaması için `10.0 s` yapıldı.

### B. `POC-05` & `POC-17` (`netns_lab_poc.py` + `netns_inner.py`) — Kök Neden ve Düzeltme
- **Gözlenen host hatası:** `unshare_user_net_ok = true`, fakat `lo_up_and_isolated = false`, `tcpdump_in_userns_rc = 124` ve `stderr: SyntaxError: unexpected character after line continuation character` → `POC-05 = FAIL`, `POC-17 = FAIL`.
- **Kök neden:** `netns_lab_poc.py` satır içi Python kodunu `json.dumps(inner_py)` ile `bash -c "... python3 -c ..."` içine gömdüğü için literal `\n` karakterleri `python3 -c` sözdizimi hatasına yol açtı. Python kodu anında çöktüğünden namespace içinde sıfır paket üretildi ve `timeout 6 tcpdump -i lo -c 4` paket bekleyerek `rc=124` ile zaman aşımına uğradı.
- **Uygulanan düzeltme:** Satır içi bash/Python gömmesi tamamen kaldırılarak okunabilir ve bağımsız `research/poc/netns_inner.py` oluşturuldu. `unshare --user --map-root-user --net -- python3 netns_inner.py` doğrudan çalıştırılır; `ip link set lo up` sonucu, `POC-05`/`POC-10`/`POC-11` çıktıları ve `tcpdump` çıkış kodu / stderr / yakalanan paket sayısı (`tcpdump -r`) ayrı ayrı sınıflandırılır (`rc=124` körü körüne `PASS` veya başka hata gibi maskelenmez).

### C. Sabit Kodlanmış Durum / Ortam Dizgeleri ve Merkezi Toplayıcı
- `launcher_lifecycle.py`, `proxy_isolation.py`, `tcp_protocol.py`, `performance_limits.py` ve `rust_std_bench`/`rust_tokio_bench` içindeki sabit `"unavailable in sandbox"`, `"blocked by unshare seccomp"`, `"rust_installed": false` ve `"status": "PASS"` dizgeleri kaldırıldı; hepsi çalışma zamanı kanıtından ve `common.detect_environment()` çıktısından dinamik türetildi.
- `research/aggregate_results.py` merkezi kanıt uzlaştırıcısı eklendi: `research/results/host/*.json` kanıtlarını önceliklendirir, sandbox koşularının host sonuçlarını ezmesini engeller ve her PoC için `required_checks` / `passed_checks` / `failed_checks` / `blocked_checks` kırılımıyla [aggregated_poc_status.json](./results/aggregated_poc_status.json) üretir (`10 PASS`, `4 PARTIAL`, `3 FAIL`).
- `research/run_phase1b.sh` sertleştirildi: kullanılmayan `CHILD_PIDS` kaldırıldı, her adım öncesi eski `.json` temizlenir, her adıma `timeout` konuldu, başarısız adımlar `FAILED_STEPS` içinde yakalanıp script çıkış koduna yansıtıldı ve `rust_tokio_bench` için `Cargo.lock` ile `--locked` derlemesi sağlandı.

---

## 4. Kullanıcı Tarafından Gerçek Hostta Yeniden Çalıştırılması Gereken Komut

Düzeltilen `POC-03`, `POC-05`, `POC-17` deneylerini ve güncel dinamik raporlamayı gerçek Arch hostunuzda doğrulamak için kök dizinde (sudo **olmadan**) şu komutu çalıştırın:

```bash
./research/run_phase1b.sh
```

Script tamamlandığında yeni host sonuçlarını `research/results/host/*.json` ve `research/results/aggregated_poc_status.json` içine yazacaktır.

---

## 5. Lisans Önerisi (`OQ-08`) ve Freeze Kararı

- **`OQ-08` Lisans Önerisi:** MVP kapsamından `libnftables` (`GPL-2.0-only`) çıkarıldığı için copyleft zorunluluğu yoktur (`ADR-V2-008`). Tüm Rust crate bağımlılıkları (`tokio 1.54.1` → `MIT`) ile %100 uyumlu olan **`MIT`** (veya **`MIT OR Apache-2.0`**) önerilir. *(Kullanıcı onayı olmadan `LICENSE` oluşturulmamış ve `ADR-V2-008` değiştirilmemiştir.)*
- **Mevcut Architecture Freeze Kararı:** **`NO-GO`** (`G3`: düzeltilen `POC-03`/`05`/`17` host tekrar koşumu bekleniyor; `G5`: `OQ-08` lisans onayı bekleniyor).
