# DPIssOff — Repository Yapısı ve Modül Sınırları (`REPOSITORY_STRUCTURE`)

Bu belge Architecture V2'nin sadeleştirilmiş monorepo ve 2-crate Cargo workspace yapısını, her bileşenin sorumluluk/güvenlik/yaşam döngüsü sınırlarını ve bilinçli olarak hariç tutulan yapıları tanımlar.

---

## 1. Crate Sayısı Değerlendirmesi (1 vs 2 vs 5 Crate)

- **Neden 5 crate'ten vazgeçildi?** V1'deki `dpissoff-ipc`, `dpissoffd` ve `dpissoff-helper` crate'leri always-on daemon ve A2 helper varsayımına dayanıyordu. V2 MVP'de bunlar olmadığı için (`ARCH-003`) 5 crate gereksiz soyutlama ve derleme/bakım yükü üretir.
- **Neden 1 crate yerine 2 crate seçildi?** Tek crate içinde `#![forbid(unsafe_code)]` derleyici garantisini yalnız parser/politika katmanına kilitlemek ve I/O/Tokio olmadan milisaniyelik `cargo fuzz` + unit test koşturmak daha zordur (`AGENTS.md` §3).
- **Karar:** **2 crate (`dpissoff-core` + `dpissoff-cli`)** MVP için minimum yeterli ve en temiz sınırdır; Faz 7'de `dpissoff-helper` gerekirse sonradan yeni crate (ve yeni ADR) olarak eklenir.

---

## 2. Repository Ağacı (Planlanan Yapı)

*Not:* Şu anda depoda yalnızca dokümantasyon vardır; `Cargo.toml` ve `.rs` dosyaları **Faz 3'te** oluşturulacaktır.

```text
dpissoff/
├── Cargo.toml                  # Workspace (2 member: dpissoff-core, dpissoff-cli + testkit/dpi-sim)
├── Cargo.lock                  # --locked / --frozen CI zorunluluğu
├── rust-toolchain.toml         # Sabit stable MSRV
├── deny.toml                   # cargo-deny (advisories, licenses, bans, sources)
├── LICENSE-MIT                 # MIT License (SPDX: "MIT OR Apache-2.0")
├── LICENSE-APACHE              # Apache License 2.0 (SPDX: "MIT OR Apache-2.0")
├── README.md                   # Proje özeti (tarihsel/güncel giriş)
├── AGENTS.md                   # Geliştirici/ajan kuralları
├── CONTRIBUTING.md             # Katkı rehberi
├── crates/
│   ├── dpissoff-core/          # #![forbid(unsafe_code)], ZERO I/O, ZERO tokio
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── tls.rs          # TLS Record + ClientHello/SNI/ECH parser
│   │       ├── http.rs         # HTTP/1.x request-line + Host parser
│   │       ├── socks5.rs       # RFC 1928 handshake & CONNECT request parser
│   │       ├── ssrf.rs         # CIDR & IPv4-mapped IPv6 destination policy
│   │       ├── strategy.rs     # split / tlsrec (opsiyonel mss) write plan
│   │       ├── domain.rs       # Wildcard/tam domain eşleme politikası
│   │       └── config.rs       # config.toml & profile TOML şema doğrulama
│   └── dpissoff-cli/           # Tek "dpissoff" ikilisi (CLI + Launcher + Oturum Proxy)
│       ├── Cargo.toml
│       └── src/
│           ├── main.rs         # euid==0 kontrolü, CLI dispatch, çıkış kodları (0..6)
│           ├── cli.rs          # run, stop, status, profile, doctor argümanları
│           ├── session.rs      # Oturum orkestrasyonu, runtime JSON (0600), stale budama
│           ├── launcher.rs     # systemd-run --user --scope, single-instance, pidfd/cgroup
│           ├── proxy.rs        # Ephemeral loopback SOCKS5 dinleyici + kota/timeout
│           ├── executor.rs     # Desync yazma adımları, server-first select!, relay
│           ├── resolver.rs     # getaddrinfo + Semaphore(16) + post-DNS SSRF doğrulama
│           ├── doctor.rs       # Salt-okunur ortam tanılama + --redact
│           ├── log.rs          # Gizlilik korumalı tracing + DEBUG uyarısı + --redact
│           └── sys/            # Linux syscall adaptörleri (rustix güvenli API; her iki crate'te #![forbid(unsafe_code)])
│               ├── mod.rs
│               ├── sock_diag.rs # NETLINK_SOCK_DIAG peer UID + /proc/net/tcp{,6} fallback
│               ├── sockopt.rs   # TCP_NODELAY (opsiyonel TCP_MAXSEG)
│               └── pidfd.rs     # pidfd_open(2) & /proc/<pid>/stat start-time okuma
├── fuzz/                       # cargo-fuzz (workspace dışı ayrı paket)
│   ├── Cargo.toml
│   └── fuzz_targets/
│       ├── tls_client_hello.rs
│       ├── http_request.rs
│       ├── socks5_request.rs
│       └── config_toml.rs
├── testkit/
│   ├── dpi-sim/                # Yalnız test için AF_PACKET DPI simülatörü
│   └── lab/                    # Rootless userns + netns betikleri & izole test koşucuları
├── tests/
│   └── fixtures/               # Yalnız sentetik byte/TOML fixture'lar (gerçek pcap YASAK)
├── packaging/
│   ├── arch/                   # Yerel PKGBUILD (servis enable etmez)
│   └── profiles/               # Örnek discord.toml profili
├── audit/                      # Bağımsız denetim arşivi (SALT-OKUNUR)
└── docs/                       # Aktif Architecture V2 dokümantasyonu (tek kanonik kaynak)
```

---

## 3. Bağımlılık Yönü ve `unsafe` Sınırı

```mermaid
flowchart BT
    CORE["dpissoff-core (#![forbid(unsafe_code)], I/O yok)"]
    CLI["dpissoff-cli (dpissoff ikilisi)"]
    FUZZ["fuzz/ (4 hedef)"]
    SIM["testkit/dpi-sim"]

    CLI --> CORE
    FUZZ --> CORE
    SIM --> CORE
```

- **Katı Kural:** `dpissoff-core` hiçbir zaman `tokio`, `std::net`, `std::fs`, `libc` veya `rustix` içeremez.
- **`unsafe` Politikası:** Hem `dpissoff-core` hem `dpissoff-cli` üzerinde `#![forbid(unsafe_code)]` korunur. `crates/dpissoff-cli/src/sys/` altındaki Linux syscall adaptörleri (`NETLINK_SOCK_DIAG`, `pidfd_open`, `getrlimit`, opsiyonel `setsockopt`) proje kaynak kodundaki doğrudan `unsafe` ihtiyacını azaltmak için `rustix`'in güvenli API'lerini tercih eder; bu tercih bağımlılıkların kendi içlerinde `unsafe` içermediği garantisini vermez. `rustix` uyumsuz çıkarsa `libc` / `unsafe` seçeneğine otomatik geçiş yapılmaz; tam MSRV (`1.85.0`) ve `deny.toml` uyumluluğu M3 Part 2 bağımlılık entegrasyonunda doğrulanacaktır.

---

## 4. Bileşen Sorumluluk ve Davranış Sözleşmesi

| Bileşen / Modül | Tek ve Açık Sorumluluk | Güvenlik Sınırı | Bağımlılık Yönü | Test Edilebilirlik | Yaşam Döngüsü | Hata Davranışı |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`dpissoff-core`** | Saf byte ayrıştırma (`tls`, `http`, `socks5`), SSRF/domain/strateji kararı ve TOML şema doğrulama. | Güvenilmeyen giriş verisini `#![forbid(unsafe_code)]` altında işler; sıfır OS/ağ erişimi. | Yalnız saf `serde`/`toml`/`thiserror` (std). | `cargo test` + `cargo fuzz` ile I/O'suz milisaniyede. | Stateless (çağrı başına bellek içi). | Asla panic atmaz; `ParseError`/`FailOpen` veya `ValidationError` döner. |
| **`dpissoff-cli::main/cli`** | `euid == 0` reddi, `RLIMIT_NOFILE` kontrolü, CLI argüman yönlendirme. | Kullanıcı girişi (`--` sınırı) ve root reddi (`REQ-V2-S01`). | `dpissoff-core`, `clap`/`lexopt`. | `TEST-V2-S01`, `TEST-V2-I04`, `TEST-V2-S06`. | Komut süresi boyunca. | Deterministik çıkış kodları (`0`–`6`). |
| **`dpissoff-cli::launcher`** | Single-instance denetimi, `systemd-run --user --scope --slice=app.slice`, `pidfd` + `cgroup.events` izleme. | Shell yasak (`argv` exec); `--proxy-server` yalnız flag olarak enjekte edilir. | `sys::pidfd`, `std::process::Command`. | Mock binary + `systemd --user` `TEST-V2-I05`. | Oturum başlangıcından hedef çıkışına kadar. | Çakışmada çıkış `6`; `systemd` yoksa `3`; başlatma hatasında temizlik. |
| **`dpissoff-cli::proxy/resolver`** | Ephemeral `:0` loopback dinleyici, `sock_diag` UID doğrulaması, tek-çözümleme DNS + SSRF reddi, kota yönetimi. | Cross-UID reddi (`REQ-V2-S02`) ve SSRF/DNS rebinding önleme (`REQ-V2-S03`). | `dpissoff-core`, `tokio`, `sys::sock_diag`. | Localhost/multi-UID & SSRF entegrasyon testleri. | Oturum süresi boyunca. | `sock_diag` hatasında **fail-closed**; SSRF'te `0x02`; DNS hatasında `0x04`. |
| **`dpissoff-cli::executor`** | `tokio::select!` ilk veri okuma, `tlsrec`/`split` yazma, `copy_bidirectional` ve timeout yönetimi. | Sabit `16 KiB` tampon + `drop()`, `half_close`/`idle` timeout ile FD sızıntısı önleme. | `dpissoff-core`, `tokio`, `sys::sockopt`. | `TEST-V2-I02`, `TEST-V2-I03`, `TEST-V2-E01`. | Bağlantı başına tokio task'ı. | Parse/timeout hatasında **fail-open** relay; soket I/O hatasında temiz kapatma. |
| **`dpissoff-cli::session/doctor`** | `$XDG_RUNTIME_DIR/dpissoff/sessions/*.json` yazma/budama (`0600`), `stop`, `status`, salt-okunur `doctor`. | `0700`/`0600` izinleri + PID+start-time eşleşmesiyle PID reuse koruması (`REQ-V2-I03`). | `sys::pidfd`, `serde_json`. | `TEST-V2-R01..R05`, `TEST-V2-I07`. | Kalıcı olmayan runtime oturum ömrü. | Stale dosyayı güvenle siler; uyumsuzlukta sahte `SIGTERM` atmaz. |
| **`dpissoff-cli::sys`** | `NETLINK_SOCK_DIAG`, `/proc/net/tcp{,6}`, `pidfd_open`, `getrlimit`, opsiyonel `setsockopt` Linux syscall adaptörleri. | Her iki crate'te `#![forbid(unsafe_code)]` korunur; doğrudan `unsafe` ihtiyacını azaltmak için `rustix` güvenli API kullanılır (bağımlılık içi `unsafe` yokluğu garanti edilmez). | `rustix` (tercih edilen tek crate; uyumsuzlukta otomatik `libc` geçişi yok; MSRV/`deny` doğrulaması M3 Part 2'de). | Unit + entegrasyon + `EXP-01`/`POC-07`. | Çağrı süresince / `OwnedFd` ömrü. | Hata (`Errno`) döndürür; `sock_diag` hatası üstte fail-closed uygulanır. |

---

## 5. Bilinçli Olarak Olmayan Yapılar (MVP'de Yasak)

- `crates/dpissoffd/`, `crates/dpissoff-ipc/`, `crates/dpissoff-helper/` (Faz 7'ye kadar açılmaz).
- `crates/dpissoff-desktop/` (GUI ertelenmiştir).
- `rustls` / `openssl` / `native-tls` (MITM yasağı ve MVP'de DoH olmaması nedeniyle yasak).
- `zbus` (D-Bus bağımlılığı gereksizdir).
