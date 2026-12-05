# DPIssOff — Phase 1 & 1B PoC Sonuç Özeti ve Freeze Değerlendirmesi (`POC_SUMMARY`)

Bu belge `docs/POC_PLAN.md` içindeki 17 PoC deneyinin (`POC-01`..`POC-17`) gerçek Arch Linux host çıktılarıyla (`research/results/host/*.json`) uzlaştırılmış merkezi sonuçlarını ([aggregated_poc_status.json](./results/aggregated_poc_status.json)), `rust_tokio_bench` (`tokio 1.54.1`) vs `rust_std_bench` ölçümlerini, düzeltilen `POC-03`/`POC-05`/`POC-17` kök nedenlerini ve `docs/ARCHITECTURE_FREEZE.md` kapılarının güncel durumunu özetler.

**Kayıtlı Host Kanıtları Toplam Durumu (17 PoC):** **`10 PASS`**, **`4 PARTIAL`**, **`3 FAIL`**, **`0 BLOCKED`**, **`0 NOT RUN`**.  
*(Not: `POC-03`, `POC-05` ve `POC-17` hataları kod tarafında düzeltilmiştir; ancak bu üç deney gerçek hostta yeniden çalıştırılıp doğrulanana kadar kayıtlı host statüleri dürüst biçimde **`FAIL`** olarak korunmaktadır. Güncel host doğrulaması için bkz. [PHASE_1B_RESULTS.md](./PHASE_1B_RESULTS.md).)*

---

## 1. Merkezi PoC Sonuç Tablosu (`aggregated_poc_status.json`)

| PoC ID | Requirement | Final Status (Host) | Passed / Failed / Blocked | Evidence References | Remaining Limitations |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **`POC-01`** | `REQ-V2-F02`, `F09`, `S05` | **`PARTIAL`** | `4 / 0 / 1` | [launcher_lifecycle.json](./results/host/launcher_lifecycle.json), [systemd_scope_poc.json](./results/host/systemd_scope_poc.json) | `systemd-run --user --scope --slice=app.slice` ve 5 seviyeli cgroup doğrulandı; `/usr/bin/discord` hostta kurulu olmadığı için wrapper incelemesi sentetik ikili ile sınırlı kaldı. |
| **`POC-02`** | `REQ-V2-F02`, `I01` | **`PARTIAL`** | `4 / 0 / 1` | [proxy_isolation.json](./results/host/proxy_isolation.json), [chromium_proxy_poc.json](./results/host/chromium_proxy_poc.json) | Gerçek `Chromium 158` `--proxy-server=socks5://...` yerel HTTP'de doğrulandı (`11` bağlantı); kapalı kaynak Discord/Electron kurulu olmadığından canlı Discord istemcisi test edilmedi. |
| **`POC-03`** | `REQ-V2-F09`, `I03` | **`FAIL`** | `4 / 1 / 0` | [launcher_lifecycle.json](./results/host/launcher_lifecycle.json), [systemd_scope_poc.json](./results/host/systemd_scope_poc.json) | `pidfd_open` ve `/proc` `start_time` geçti; host koşumunda erken kontrol (`0.6 s`) nedeniyle `populated_after_exit_or_collected="1"` verdi. Bounded polling (`6.0 s`) düzeltmesi uygulandı; `./research/run_phase1b.sh` ile host yeniden doğrulaması bekleniyor. |
| **`POC-04`** | `REQ-V2-F03`, `F04` | **`PASS`** | `5 / 0 / 0` | [proxy_isolation.json](./results/host/proxy_isolation.json) | Ayrı `:0` ephemeral portlar, sıfır profil çapraz karışması, `max_connections` kotası, `0x07` komut reddi ve oturum A kapanışından sonra C sağlığı doğrulandı (Python test harness). |
| **`POC-05`** | `REQ-V2-I01` | **`FAIL`** | `4 / 1 / 0` | [proxy_isolation.json](./results/host/proxy_isolation.json), [netns_lab_poc.json](./results/host/netns_lab_poc.json) | Loopback 3-uygulama seçiciliği geçti; ancak `netns_lab_poc.py` inline `json.dumps` kaçış hatası yüzünden `SyntaxError` vererek `FAIL` oldu. Bağımsız `netns_inner.py` ile düzeltildi; hostta yeniden koşulması bekleniyor. |
| **`POC-06`** | `REQ-V2-S03` | **`PASS`** | `4 / 0 / 0` | [security_access.json](./results/host/security_access.json) | Loopback/RFC1918/CGNAT/ULA/`::ffff:`/izin-dışı port ve DNS rebinding hedefleri `0x02` aldı; `flip-rebind.test` yalnızca `1` kez çözüldü; bozuk SOCKS5 çökertmedi. |
| **`POC-07`** | `REQ-V2-S02`, `I02` | **`PARTIAL`** | `4 / 0 / 1` | [security_access.json](./results/host/security_access.json) | `NETLINK_SOCK_DIAG` (v4/v6), `/proc/net/tcp{,6}` fallback ve lookup hatasında fail-closed geçti; aynı UID'nin portu `/proc/net/tcp`'den bulabildiği ampirik doğrulandı. Çok kullanıcılı `UID 1001 vs 1000` + `hidepid=2` VM ortamı bulunmadığından bu kontrol `BLOCKED` kaldı. |
| **`POC-08`** | `REQ-V2-F05` | **`PASS`** | `2 / 0 / 0` | [ipv4_ipv6_dns.json](./results/host/ipv4_ipv6_dns.json) | Loopback dual-stack (`v4->v4`, `v4->v6`, `v6->v6`, `v6->v4`, `ATYP 0x03/04`) ve `::ffff:` kanonikleştirme doğrulandı. |
| **`POC-09`** | `REQ-V2-F08` | **`PARTIAL`** | `7 / 0 / 1` | [ipv4_ipv6_dns.json](./results/host/ipv4_ipv6_dns.json), [chromium_proxy_poc.json](./results/host/chromium_proxy_poc.json) | Mock DNS guardrails (`0x04`, multi-IP `0x02`) + gerçek `Chromium 158` `ATYP 0x03` delegasyonu doğrulandı; gerçek Electron async DNS UDP/53 kontrolü Electron istemcisi beklemektedir. |
| **`POC-10`** | `REQ-V2-F07`, `S06` | **`PASS`** | `3 / 0 / 0` | [tcp_protocol.json](./results/host/tcp_protocol.json) | İstemci `SHUT_WR` sonrası `4096 B` yanıt kayıpsız geldi; askıda half-close `351.87 ms`'de temizlendi; `0` FD sızıntısı (`9 -> 9`). |
| **`POC-11`** | `REQ-V2-F07` | **`PASS`** | `4 / 0 / 0` | [tcp_protocol.json](./results/host/tcp_protocol.json) | Server-speaks-first banner `0.06 ms`'de (`< 50 ms`) iletildi (`2000 ms` peek timeout beklenmedi). |
| **`POC-12`** | `REQ-V2-S06`, `F07` | **`PASS`** | `7 / 0 / 0` | [tcp_protocol.json](./results/host/tcp_protocol.json) | Handshake/idle timeout, upstream refused (`0x05`), partial R/W, `256 KiB` backpressure, TCP `RST` ve `0` FD sızıntısı (`9 -> 9`) doğrulandı. |
| **`POC-13`** | `REQ-V2-S06` | **`PASS`** | `6 / 0 / 0` | [performance_limits.json](./results/host/performance_limits.json), [rust_std_bench.json](./results/host/rust_std_bench.json), [rust_tokio_bench.json](./results/host/rust_tokio_bench.json) | **Tokio `1.54.1` `current_thread` + `max_blocking_threads(16)` (`OQ-11`)** gerçek Arch hostta doğrulandı: `0.73 ms` startup, `0.65 ms` shutdown, `2.83 MiB` idle RSS, `256/256` eşzamanlı bağlantı (`7.18 MiB` RSS, `522` FD, `1` OS thread), cleanup `10 -> 10` FD, `32` blocking görev altında tepe thread `17`, `0.063 ms` p95 gecikme, `7503.0 Mbps` yerel throughput. Karşılaştırma tabanı `rust_std_bench` (thread-per-conn) yalnızca `169/256` bağlantı ve `508` thread üretip `Tokio` seçimini kanıtladı. |
| **`POC-14`** | `REQ-V2-F10`, `I03` | **`PASS`** | `2 / 0 / 0` | [launcher_lifecycle.json](./results/host/launcher_lifecycle.json) | `SIGINT` (`15.33 ms`) ve `SIGTERM` (`15.47 ms`) dinleyiciyi kapattı, `0700`/`0600` izinlerini korudu ve session JSON'unu sildi. |
| **`POC-15`** | `REQ-V2-F10`, `I03` | **`PASS`** | `5 / 0 / 0` | [launcher_lifecycle.json](./results/host/launcher_lifecycle.json) | `SIGKILL` fail-closed, oturum B sağlıklı, stale ve sahte `start_time` PID-reuse JSON sıfır sahte sinyalle budandı. |
| **`POC-16`** | `REQ-V2-F06`, `F07` | **`PASS`** | `5 / 0 / 0` | [tcp_protocol.json](./results/host/tcp_protocol.json) | Sınırlı `<= 16 KiB` sentetik TLS SNI / HTTP Host parse, `200` bozuk girdide `0` istisna, SHA-256 özdeş fail-open relay doğrulandı (ISP DPI kanıtı değildir). |
| **`POC-17`** | `REQ-V2-F07`, `I01` | **`FAIL`** | `0 / 3 / 0` | [netns_lab_poc.json](./results/host/netns_lab_poc.json), [tcp_protocol.json](./results/host/tcp_protocol.json) | `unshare --user --map-root-user --net` çalıştı (`ok=true`), ancak `SyntaxError` nedeniyle `lo_up_and_isolated=false` ve `tcpdump` boş bekleyip `rc=124` ile zaman aşımına uğradı. `netns_inner.py` ile düzeltildi; hostta yeniden koşulması bekleniyor. |

---

## 2. PoC Planındaki Tutarsızlıklar ve Düzeltilen Script Hataları

1. **Test Runner & Durum Uzlaştırma Düzeltmeleri:**
   - `POC-03` (`systemd_scope_poc.py`): `systemd-run --scope` ana süreç (`0.4 s`) çıkar çıkmaz döndüğünden, `2.5 s` uyuyan forked alt süreç bitmeden `0.2 s` sonra `cgroup.events` okunuyordu (`populated=1`). Şimdi ebeveyn çıkışı sonrası alt sürecin hâlâ yaşadığı kaydedilip `6.0 s` üst sınırlı polling ve zaman aşımında `cgroup.procs` raporlamasıyla düzeltildi (kriter gevşetilmedi).
   - `POC-05` / `POC-17` (`netns_lab_poc.py` + `netns_inner.py`): `json.dumps(inner_py)` satır içi Python kodunda literal `\n` üreterek `SyntaxError` oluşturmuştu ve sıfır paket üretildiği için `tcpdump` `rc=124` vermişti. Bağımsız `research/poc/netns_inner.py` dosyasına taşındı ve gerçek `tcpdump` çıktı/paket sayısı ayrıştırıldı.
   - Sabit kodlanmış `sandbox` / `rust_installed: false` / `PASS` dizgeleri kaldırıldı; `common.detect_environment()` ve `rust_std_bench` / `rust_tokio_bench` dinamik kontrolü eklendi.
2. **Belge Revizyon Notları (`docs/` dondurulmadan önce):**
   - `TEST-V2-E01` / `POC-05`: "%100 byte özdeşliği" kriteri, TCP seq/port farkları nedeniyle yapısal bağlantı yolu + ClientHello bayt özdeşliği şeklinde revize edilmelidir.
   - `POC-07` vs `G3`: Çok kullanıcılı `UID 1001 vs 1000` + `hidepid=2` doğrulaması ayrı VM test boşluğu olarak sınıflandırılmalıdır.

---

## 3. Architecture Freeze Kapıları (`G1`–`G6`) Değerlendirmesi

| Kapı | Statü | Gerekçe |
| :---: | :---: | :--- |
| **`G1`** (MVP kapsam tutarlılığı) | **`SATISFIED`** | Kapsam belgeleri tutarlı (`TEST-V2-E01` kriter revizyon notu kayıtlı). |
| **`G2`** (Güvenlik sınırları açıklığı) | **`SATISFIED`** | `POC-06` ve `POC-07` güvenlik sınırlarını ve aynı-UID riskini deneysel olarak doğruladı. |
| **`G3`** (Kritik mimari varsayımlar) | **`PARTIALLY SATISFIED`** | `POC-13` (`tokio 1.54.1` `OQ-11`) ve `POC-09` (gerçek `Chromium 158`) gerçek hostta `PASS`; ancak düzeltilen `POC-03`, `POC-05` ve `POC-17` deneylerinin gerçek Arch hostta `./research/run_phase1b.sh` ile tekrar çalıştırılıp `PASS` kanıtı üretmesi gerekmektedir. |
| **`G4`** (Test edilebilirlik) | **`PARTIALLY SATISFIED`** | Sertleştirilmiş `run_phase1b.sh` ve merkezi `aggregate_results.py` hazır; `TEST-V2-E01` kriteri güncellenmeli. |
| **`G5`** (MVP blokajları & ürün kararları) | **`NOT SATISFIED`** | **`OQ-08` (MIT lisansı proje sahibi onayı)** henüz karara bağlanmadı (`OQ-11` kapandı). |
| **`G6`** (Kalan risklerin kabulü) | **`PARTIALLY SATISFIED`** | Riskler belgeli; son onay `G3` host tekrar koşumu ve `G5` (`OQ-08`) sonrası verilecektir. |

### Freeze Readiness Kararı: **`NO-GO`**
Architecture Freeze (`Faz 2`) için şu iki koşulun tamamlanması gerekir:
1. Kullanıcı gerçek Arch Linux hostunda `./research/run_phase1b.sh` komutunu yeniden çalıştırıp düzeltilen `POC-03`, `POC-05` ve `POC-17` sonuçlarını doğrular (`0 FAIL`).
2. `OQ-08` açık kaynak lisansı (`MIT` önerisi) kullanıcı tarafından onaylanır.
