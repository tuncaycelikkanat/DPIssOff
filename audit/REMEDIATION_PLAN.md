# DPIssOff — Düzeltme Planı (`REMEDIATION_PLAN`)

Bu plan, denetimde tespit edilen bulguların (`FINDINGS.md`) çözümü için önceliklendirilmiş (`P0`–`P3`), bağımlılık sıralı ve test edilebilir mühendislik görevlerini tanımlar.

## Bağımlılık Sırası

```mermaid
flowchart TD
    R01["REM-001: T0.1/T0.2 Hard Gate (ISP & Discord)"] --> R02["REM-002: Oturum Başına Ephemeral Port (ARCH-001)"]
    R01 --> R03["REM-003: MVP sock_diag + SSRF Filtresi (SEC-001)"]
    R04["REM-004: Saf Rust Netlink & ADR-0010 Lisans (ARCH-002)"] --> R05["REM-005: flags owner vs flush ruleset (COMPAT-001)"]
    R02 --> R06["REM-006: Scope --slice & Wrapper Single-Instance (ISO-01)"]
    R02 --> R07["REM-007: Test Kapısı Bölünmesi & Lab Tanımı (TEST-001)"]
    R03 --> R07
    R06 --> R08["REM-008: Executor Half-Close, Server-First & MSS (PROTO-001)"]
    R07 --> R08
    R08 --> R09["REM-009: Kaynak Bütçesi & TasksMax Uyumu (PERF-001)"]
    R09 --> R10["REM-010: PrivateTmp Kaldırma & Doc Senkronu (SEC-003, DOC-001)"]
    R05 --> R11["REM-011: Helper Port Inode & O_NOFOLLOW (SEC-002)"]
    R11 --> R12["REM-012: Fail-Open / Conntrack & Global Cgroup Doğrulaması (REL-001)"]
    R12 --> R13["REM-013: VM Uyumluluk Test Paketi (TEST-C-02b)"]
    R01 -.->|"MVP Sadeleştirme Kararı"| R14["REM-014: Daemonsuz MVP Değerlendirmesi (ARCH-003)"]
```

---

## P0 — Implementasyondan Önce Çözülmeli (Blokaj)

### `REM-001` — `T0.1` ve `T0.2`'yi Sert Mimari Go/No-Go Kapısına Dönüştür
- **Related findings:** `COMPAT-002`, `ISO-001`
- **Priority:** `P0`
- **Affected documents:** `docs/DEVELOPMENT_ROADMAP.md`, `docs/DISCORD_COMPATIBILITY.md`, `docs/adr/0005-stream-desync-first.md`
- **Required architectural decision:** `T0.1` ISP DNS/SNI/UDP ses ölçümü ve `T0.2` Discord stack analizi sonuçlarına göre ya TCP-only kapsamı netleştirilir ya da A3/UDP önceliği yeniden sıralanır.
- **Proposed change:** `DEVELOPMENT_ROADMAP.md` içinde `P0 → P1` geçişine açık karar kapısı ekleyin: `T0.1` UDP ses engeli gösterirse Discord ses desteğinin `v1.0`'da çözülemeyeceği ürün hedefine işlenir veya mimari A3 yönünde güncellenir; `T0.2` Node updater kaçışı gösterirse A1 MVP kapsamı güncellenir.
- **Dependencies:** Yok (ilk adım).
- **Risks:** Saha ölçümü gecikirse `P1` kodlaması ertelenir (ancak yanlış mimariyi kodlamaktan iyidir).
- **Acceptance criteria:** `docs/research/isp-measurements.md` ve `discord-network.md` `[VERIFIED]` bulgularıyla tamamlanır ve P1 başlangıç kararı yazılı onaylanır.
- **Required validation:** Kontrollü bağlantıda `dig`/`openssl`/`tcpdump` ve geçici test SOCKS5 dinleyicisi + `ss -tunp` gözlemi.
- **Estimated effort:** 2–3 gün

### `REM-002` — Paylaşılan Dinleyici Portunu Oturum Başına Ephemeral Porta Çevir
- **Related findings:** `ARCH-001`, `DOC-001`
- **Priority:** `P0`
- **Affected documents:** `docs/MVP_SPECIFICATION.md`, `docs/ARCHITECTURE.md`, `docs/APP_ISOLATION.md`, `docs/adr/0002-app-capture-mechanism.md`
- **Required architectural decision:** `ADR-0002` revizyonu — sabit `47010` / `47011` / `47012` yerine her aktif oturum için `127.0.0.1:0` ve `[::1]:0` ephemeral port tahsisi.
- **Proposed change:** `dpissoff run` sırasında profil bağlamı (`domains`, `strategies`, `ports`) doğrudan o oturumun dinleyici port çiftine bağlanır; A2 `AddScopeRule` mesajı da `(unit_name, port_v4, port_v6)` alır. `config.toml` içindeki tekil `listen_v4`/`listen_v6` yerine `bind_v4 = "127.0.0.1"` / `enable_ipv6 = true` tercihleri tutulur.
- **Dependencies:** `REM-001`.
- **Risks:** `dpissoff status` çıktısında aktif oturum başına port gösterilmesi gerekir; A2 helper `AddScopeRule` profil başına 2 port ister (`max_scopes` sınırı korunur).
- **Acceptance criteria:** İki farklı profil (`discord` farklı `domains` + `tlsrec`, `appB` farklı `domains` + `split`) eşzamanlı çalışırken birbirinin politikasına karışmaz.
- **Required validation:** `TEST-E-ISO-02` çoklu profil politikası ayrım testi.
- **Estimated effort:** 2–3 gün

### `REM-003` — MVP (`v0.1`) İçin `NETLINK_SOCK_DIAG` Peer UID Doğrulaması ve SSRF Filtresi Ekle
- **Related findings:** `SEC-001`
- **Priority:** `P0`
- **Affected documents:** `docs/REQUIREMENTS.md` (`REQ-S05`), `docs/MVP_SPECIFICATION.md`, `docs/SECURITY.md`, `docs/THREAT_MODEL.md`, `docs/TEST_STRATEGY.md`
- **Required architectural decision:** `ADR-0002` / `REQ-S05` güncellemesi — `sock_diag` UID doğrulaması Beta'dan **MVP MUST** seviyesine çekilir.
- **Proposed change:** (1) Her SOCKS5 bağlantısında `NETLINK_SOCK_DIAG` exact 4-tuple sorgusu (`/proc/net/tcp{,6}` fallback ile) çalıştırıp `idiag_uid == geteuid()` doğrula; (2) SOCKS5 `CONNECT` hem istekte hem DNS çözümlemesi sonrasında `127.0.0.0/8`, `::1`, `169.254.0.0/16`, RFC1918, ULA ve profil `ports` dışındaki portları reddet.
- **Dependencies:** `REM-002`.
- **Risks:** Çok kısa ömürlü bağlantılarda `sock_diag` sorgusu gecikirse reddetme (fail-closed bağlantı reddi) doğrulanmalıdır (`EXP-01` normal akışta çalıştığını kanıtladı).
- **Acceptance criteria:** Başka UID simülasyonu ve `127.0.0.1` / `169.254.169.254` SSRF hedefleri deterministik reddedilir.
- **Required validation:** `TEST-S-04` (MVP) ve yeni `TEST-S-11` (SSRF reddi).
- **Estimated effort:** 2–3 gün

### `REM-004` — `libnftables` C FFI'ını Kaldır, Saf Rust Netlink Seç ve `ADR-0010` Lisansını Kapat
- **Related findings:** `ARCH-002`, `SEC-002`
- **Priority:** `P0`
- **Affected documents:** `docs/adr/0003-privileged-helper-and-nft-access.md`, `docs/adr/0010-license.md`, `docs/LICENSE_ANALYSIS.md`, `docs/TECHNOLOGY_DECISIONS.md`
- **Required architectural decision:** `ADR-0003` ve `ADR-0010` revizyonu — `libnftables` (`GPL-2.0-only`) tamamen çıkarılır, saf Rust `NETLINK_NETFILTER` seçilir ve P1 öncesi kesin lisans (`MIT OR Apache-2.0` veya `GPL-3.0-or-later`) belirlenir.
- **Proposed change:** `dpissoff-helper` için `AF_NETLINK` (`NETLINK_NETFILTER`) tabanlı saf Rust netlink katmanı tasarlanır; `LICENSE` ve `Cargo.toml` lisansı `T0.6` ile kapatılır.
- **Dependencies:** Yok (`T0.4` / `T0.6`).
- **Risks:** Saf Rust netlink'te `nftables` `socket cgroupv2` expression netlink attribute kodlaması (`NFTA_SOCKET_KEY`, `NFTA_SOCKET_LEVEL`, `NFTA_SOCKET_CGROUPV2`) `T0.4` spike'ında doğrulanmalıdır.
- **Acceptance criteria:** C FFI olmadan saf Rust netlink PoC'u `inet dpissoff` tablosuna `socket cgroupv2` kuralı ekleyip siler; `cargo-deny check licenses` sıfır çakışma verir.
- **Required validation:** `T0.4` saf Rust PoC + `cargo-deny`.
- **Estimated effort:** 2–3 gün

### `REM-005` — `nftables` `flags owner` ile `flush ruleset` (`EPERM`) Çelişkisini Çöz
- **Related findings:** `COMPAT-001`, `SEC-002`
- **Priority:** `P0` (Beta mimarisi onayından önce karar verilmeli)
- **Affected documents:** `docs/APP_ISOLATION.md`, `docs/COMPATIBILITY.md`, `docs/RELEASE_PROCESS.md`, `docs/SECURITY.md`, `docs/adr/0003-privileged-helper-and-nft-access.md`
- **Required architectural decision:** `ADR-0003` revizyonu — `flags owner` kullanımı ya kaldırılıp `ExecStopPost` + helper/daemon yaşam döngüsü temizliğine geçilir ya da `flush ruleset` uyarısı ile sistem etkileri yeniden yazılır.
- **Proposed change:** Önerilen yol: `flags owner` olmadan `table inet dpissoff` + `dpissoff-helper.service` içinde `ExecStopPost=-/usr/bin/nft delete table inet dpissoff` + `dpissoffd` koptuğunda anlık kural silme + başlangıçta eski `inet dpissoff` tablosunu sıfırlama. Böylece root `systemctl reload nftables` ve `sudo nft delete table inet dpissoff` her zaman `EPERM` olmadan çalışır.
- **Dependencies:** `REM-004`.
- **Risks:** `SIGKILL` ile `dpissoff-helper` öldürülürse kernel tabloyu otomatik silmez — `systemd` `ExecStopPost` komutu `SIGKILL` sonrası da çalışır! Ancak helper tamamen sistem dışı kill edilirse `ExecStopPost` yine systemd tarafından tetiklenir; yalnızca tüm PID1/poweroff anında kurallar RAM'de kalır (reboot'ta sıfırlanır).
- **Acceptance criteria:** Helper aktifken `systemctl reload nftables` (`flush ruleset`) `EPERM` vermeden tamamlanır; helper `SIGKILL` aldığında `ExecStopPost` `≤ 1 s` içinde `inet dpissoff` tablosunu siler.
- **Required validation:** `TEST-C-02b` ve `TEST-R-02` Arch Linux VM üzerinde.
- **Estimated effort:** 2–4 gün

### `REM-006` — Zorunlu `--slice=app.slice`, A1 Doküman Netleştirmesi ve Wrapper/Symlink Single-Instance
- **Related findings:** `ISO-001`
- **Priority:** `P0`
- **Affected documents:** `README.md`, `docs/APP_ISOLATION.md`, `docs/MVP_SPECIFICATION.md`, `docs/adr/0004-launcher-and-scope-creation.md`
- **Required architectural decision:** `ADR-0004` ve `ADR-0002` netleştirmesi.
- **Proposed change:** (1) `systemd-run --user --scope --slice=app.slice --unit=...` zorunlu kılın; (2) single-instance taramasında `canonicalize(exec)` + wrapper/symlink durumları + `comm`/opsiyonel `lockfile` desteğini tanımlayın; (3) A1'in "scope ağ izolasyonu" değil "süreç grubu + proxy flag" olduğunu açıkça yazın.
- **Dependencies:** `REM-001`, `REM-002`.
- **Risks:** Arch `/usr/bin/discord` shell wrapper ise doğrudan `--proxy-server` argümanlarını iç binary'ye iletip iletmediği `T0.2` ile doğrulanmalıdır.
- **Acceptance criteria:** Symlink/wrapper arkasındaki çalışan Discord örneği `exit 6` ile yakalanır; cgroup path'i her zaman 5 seviye `app.slice` altında doğar.
- **Required validation:** `TEST-I-04` güncel senaryoları (`T0.2`/`T0.5` bulgularıyla).
- **Estimated effort:** 2 gün

### `REM-007` — MVP Kabul Kapısı Testlerini Rootless/VM Olarak Ayır ve Eksik Testleri Ekle
- **Related findings:** `TEST-001`
- **Priority:** `P0`
- **Affected documents:** `docs/MVP_SPECIFICATION.md`, `docs/TEST_STRATEGY.md`
- **Required architectural decision:** Test kapısı ayrımı.
- **Proposed change:** `TEST-S-01`, `TEST-S-05`, `TEST-E-ISO-06` testlerinin rootless unit/integration karşılıklarını MVP kapısına koyun; tam VM çok-kullanıcılı (`UID 1000` vs `1001`) ve PID wrap testlerini `P4` VM kapısına taşıyın. `TEST-S-11` (SSRF) ve `TEST-C-02b` (`flush ruleset`) ekleyin. CI runner'ın `unshare --user --net` gereksinimini belgeleyin.
- **Dependencies:** `REM-002`, `REM-003`, `REM-006`.
- **Risks:** Yok.
- **Acceptance criteria:** MVP (`v0.1`) kabul kapısındaki her test VM/root gerektirmeden CI'da çalıştırılabilir durumdadır.
- **Required validation:** Doküman ve `TEST_STRATEGY.md` matris denetimi.
- **Estimated effort:** 1 gün

---

## P1 — MVP (`v0.1`) Geliştirmesi Sırasında Çözülmeli

### `REM-008` — Executor Server-Speaks-First, Half-Close Timeout ve `mss` Öncelik Düşürme
- **Related findings:** `PROTO-001`
- **Priority:** `P1`
- **Affected documents:** `docs/REQUIREMENTS.md`, `docs/MVP_SPECIFICATION.md`, `docs/PROTOCOL_ANALYSIS.md`, `docs/adr/0005-stream-desync-first.md`
- **Required architectural decision:** `ADR-0005` & `REQ-F06` revizyonu.
- **Proposed change:** (1) `mss` stratejisini `MUST` -> `SHOULD` yapın; (2) handshake okumasında `tokio::select!` ile istemci verisi yanında upstream verisini de bekleyip server-speaks-first akışlarda `2 s` beklemeden passthrough'a geçin; (3) `half_close_timeout = 30s` ve yapılandırılabilir `idle_timeout` ekleyin.
- **Dependencies:** `REM-007`.
- **Risks:** `half_close_timeout` çok kısa tutulursa uzun RPC isteklerini kesebilir (`30s`–`60s` güvenli aralıktır).
- **Acceptance criteria:** Server-speaks-first mock `< 50 ms`'de ilk byte'ı geçirir; half-close soketler timeout sonunda kapanır.
- **Required validation:** `TEST-I-02` genişletilmiş testleri.
- **Estimated effort:** 2 gün

### `REM-009` — Kaynak Bütçelerini Matematiksel Olarak Uyumlu Hâle Getir (`FD`, `MemoryMax`, `TasksMax`)
- **Related findings:** `PERF-001`
- **Priority:** `P1`
- **Affected documents:** `docs/PERFORMANCE.md`, `docs/SECURITY.md`, `docs/MVP_SPECIFICATION.md`, `docs/TECHNOLOGY_DECISIONS.md`
- **Required architectural decision:** `ADR-0001` / `REQ-P02` bütçe revizyonu.
- **Proposed change:** `LimitNOFILE=16384`, `MemoryMax=256M` (veya `max_connections` üst sınırı `2048` + `MemoryMax=128M`), Tokio `max_blocking_threads(32)`, DNS sorgu `Semaphore(32)` ve handshake tamponunun handshake sonrası hemen serbest bırakılmasını spesifikasyona ekleyin.
- **Dependencies:** `REM-008`.
- **Risks:** Yok.
- **Acceptance criteria:** Tüm sınır formülleri (`max_connections * 2 + 256 <= LimitNOFILE`, tepe RAM < `MemoryMax`, blocking thread <= `TasksMax/4`) tutarlıdır.
- **Required validation:** `TEST-S-07` ve `TEST-P-02` yük testleri.
- **Estimated effort:** 1 gün

### `REM-010` — `PrivateTmp=yes` User Unit Kaldırması ve Çapraz Doküman Senkronizasyonu
- **Related findings:** `SEC-003`, `DOC-001`
- **Priority:** `P1`
- **Affected documents:** `docs/SECURITY.md`, `docs/MVP_SPECIFICATION.md`, `docs/RELEASE_PROCESS.md`, `docs/PERFORMANCE.md`, `docs/PROTOCOL_ANALYSIS.md`
- **Required architectural decision:** Yok.
- **Proposed change:** `dpissoffd.service` önerisinden `PrivateTmp=yes`'i kaldırın; `doctor --cleanup` tutarsızlığını, `listen_v4` çelişkisini ve standart dışı kanıt etiketlerini düzeltin.
- **Dependencies:** `REM-002`, `REM-009`.
- **Risks:** Yok.
- **Acceptance criteria:** Tüm dokümanlar arası port, CLI bayrağı ve etiketler %100 tutarlıdır.
- **Required validation:** `linux-hardened` / `unprivileged_userns_clone=0` altında `dpissoffd.service` başlatma testi.
- **Estimated effort:** 0.5–1 gün

---

## P2 — Beta (`v0.2`) Öncesinde Çözülmeli

### `REM-011` — Helper `O_NOFOLLOW`/`fstat`, Dinleyici Port `inode` Takibi ve `<1024` Port Reddi
- **Related findings:** `SEC-002`
- **Priority:** `P2`
- **Affected documents:** `docs/SECURITY.md`, `docs/THREAT_MODEL.md`, `docs/DEVELOPMENT_ROADMAP.md`
- **Required architectural decision:** `ADR-0003` güvenlik sertleştirmesi.
- **Proposed change:** Helper cgroup doğrulamasında `openat(O_DIRECTORY | O_NOFOLLOW)` + `fstat()` kullanın; hedef port `< 1024` reddedin; `AddScopeRule` anındaki dinleyici soket `inode` değerini kaydedip periyodik veya yaşam döngüsü kontrolünde değişiklik/kapanma varsa kuralı silin.
- **Dependencies:** `REM-005`.
- **Risks:** `ProtectControlGroups=yes` ve `SystemCallFilter=@system-service` altında bu çağrıların izni VM'de doğrulanmalıdır.
- **Acceptance criteria:** Symlink/traversal, `<1024` port ve kapanmış/el değiştirmiş port TOCTOU saldırı simülasyonları engellenir.
- **Required validation:** `TEST-S-02` ve `TEST-S-09` (VM).
- **Estimated effort:** 3 gün

### `REM-012` — Fail-Open Gerçeği, IPC Timeout ve Global Mode Dinamik Cgroup Koruması
- **Related findings:** `REL-001`
- **Priority:** `P2`
- **Affected documents:** `docs/LIFECYCLE.md`, `docs/SECURITY.md`, `docs/ARCHITECTURE.md`, `docs/adr/0007-fail-open-default.md`
- **Required architectural decision:** `ADR-0007` revizyonu.
- **Proposed change:** (1) `helper_client` tüm IPC isteklerine `2 s` timeout ve yarım scope temizliği ekleyin; (2) Global Mode'da hariç tutulan cgroup'u sabit `dpissoffd.service` adıyla değil `SO_PEERCRED` PID üzerinden helper'ın okuduğu gerçek `/proc/<pid>/cgroup` ile eşleyin (veya `dpissoffd`'nin `systemd` dışında Global Mode açmasını yasaklayın); (3) mevcut TCP bağlantılarının kesileceğini açıkça belgeleyin.
- **Dependencies:** `REM-011`.
- **Risks:** Yok.
- **Acceptance criteria:** Helper yanıt vermediğinde scope `≤ 2.5 s`'de temizlenir; terminalden başlatılan daemon Global Mode'da routing loop üretmez.
- **Required validation:** `TEST-R-01`, `TEST-R-02` ve `TEST-S-10`.
- **Estimated effort:** 2 gün

### `REM-013` — Arch VM Firewall & Systemd Sandbox Uyumluluk Test Paketi (`TEST-C-02b`)
- **Related findings:** `COMPAT-001`, `SEC-002`
- **Priority:** `P2`
- **Affected documents:** `docs/TEST_STRATEGY.md`, `docs/COMPATIBILITY.md`
- **Required architectural decision:** Yok.
- **Proposed change:** `virtme-ng` / QEMU Arch VM betiğine `systemctl reload nftables` (`flush ruleset`), `firewalld`, `UFW`, `SystemCallFilter=@system-service` ve `ExecStopPost` `SIGKILL` testlerini ekleyin.
- **Dependencies:** `REM-005`, `REM-012`.
- **Risks:** CI runner'da KVM yoksa yalnız lokal/release gate olarak koşar.
- **Acceptance criteria:** Tüm Beta VM testleri yeşil geçer.
- **Required validation:** VM koşu raporu.
- **Estimated effort:** 2 gün

---

## P3 — Gelecek / Mimari Sadeleştirme Opsiyonu

### `REM-014` — MVP (`v0.1`) İçin Daemonsuz 2-Crate Mimariye Geçiş Değerlendirmesi
- **Related findings:** `ARCH-003`, `ARCH-001`, `REL-001`
- **Priority:** `P3` (veya geliştirici tercih ederse `P0` alternatifi)
- **Affected documents:** `docs/ARCHITECTURE.md`, `docs/REPOSITORY_STRUCTURE.md`, `docs/DEVELOPMENT_ROADMAP.md`, `docs/adr/0006-ipc-protocol.md`
- **Required architectural decision:** `ADR-0006` ertelemesi (daemonsuz `v0.1`).
- **Proposed change:** `v0.1`'de `dpissoffd`, `dpissoff-ipc` ve `sessions.json` yerine tek `dpissoff` ikilisi (`dpissoff-core` + `dpissoff`) ile oturum-başına ephemeral SOCKS5 + `systemd-run --user --scope --slice=app.slice` uygulanır; daemon/IPC `v0.2` veya GUI aşamasına ertelenir.
- **Dependencies:** `REM-001`.
- **Risks:** `dpissoff status` ayrı süreç yerine `$XDG_RUNTIME_DIR/dpissoff/run-*.json` pidfile okumalıdır.
- **Acceptance criteria:** `v0.1` MVP geliştirme süresi yarıya iner ve `ARCH-001`/`REL-001` daemon çökmesi kaynaklı stale port problemi kökten yok olur.
- **Required validation:** Tüm MVP kabul testleri (`TEST-U-*`, `TEST-I-*`, `TEST-E-*`).
- **Estimated effort:** 2–3 gün (tasarım sadeleştirme)
