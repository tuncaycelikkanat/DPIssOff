# ADR-V2-001: Programlama Dili ve Async Çalışma Zamanı

## Context
DPIssOff ağ ayrıştırıcıları (`ClientHello`, HTTP `Host`, SOCKS5) güvenilmeyen girdiyi işler; ayrıca düşük idle bellek ve düşük thread sayısı (`REQ-V2-S06`) ile tek geliştirici bakım hızı arasında denge kurulmalıdır. V1 tasarımı `tokio`'nun varsayılan `512` blocking thread havuzu sınırını hesaba katmamıştı (`PERF-001`).

## Decision
1. Ana dil olarak **Rust (stable, sabit MSRV)** ve 2-crate yapısı (`dpissoff-core` `#![forbid(unsafe_code)]` + `dpissoff-cli`) seçilir.
2. Async runtime olarak minimal feature setiyle (`rt`, `net`, `io-util`, `time`, `signal`, `macros`) **`tokio` (`current_thread`)** ve açıkça sınırlanmış **`.max_blocking_threads(16)`** kullanılır.
3. Linux düşük seviyeli çağrıları (`NETLINK_SOCK_DIAG`, `pidfd_open`, `setsockopt`) yalnızca `crates/dpissoff-cli/src/sys/` altında izole edilir.

## Alternatives
- **Go:** Daha hızlı derleme ve kolay eşzamanlılık, ancak GC RSS tabanı ve düşük seviyeli Linux soket/netlink kontrolünde `syscall` ergonomisi daha kısıtlı.
- **Düz `mio` (Tokio olmadan):** Daha az bağımlılık sunar ama SOCKS5 + `select!` + çift yönlü half-close zamanlayıcı durum makinesini elle yazmak tek geliştirici için hata riskini artırır.
- **C/C++:** Ağ parser'larında bellek güvenliği riski yüksek.

## Consequences
- **Olumlu:** `dpissoff-core` bellek güvenli, I/O'suz ve milisaniyede fuzz edilebilir; thread sayısı `≤ 20` içinde tutulur.
- **Olumsuz:** Derleme süresi ve Cargo supply chain disiplini (`cargo-deny`) sürekli takip gerektirir; RSS hedefi `POC-13` ile doğrulanana kadar `ASSUMPTION` olarak kalır.

## Security implications
`dpissoff-core` içinde `unsafe` tamamen yasaktır; `unwrap`/`expect` üretim yollarında yasaktır; `unsafe` yalnızca `sys/` altında `// SAFETY:` açıklamasıyla sınırlıdır.

## Experimental Evidence, Limitations & Dependencies
- **Deneysel Kanıt (`POC-13` `PASS`):** Gerçek Arch hostta `tokio 1.54.1` (`current_thread + max_blocking_threads(16)`) iki çalıştırmada `2.82–2.83 MiB` idle RSS, `256/256` bağlantı (`7.17–7.18 MiB` RSS, `522` FD, `1` normal / `17` peak blocking thread) verdi; buna karşın `std::net` thread-per-connection prototipi yalnızca `169/256` bağlantıda `508` thread ve `1018` FD'de tıkandı (`OQ-11` → `RESOLVED`).
- **Bilinen Sınırlamalar:** Ölçümler yalın prototip üzerindendir; tam `dpissoff-cli` ikilisinde parser, config ve `sock_diag` ek kaynak tüketecektir.
- **Bağımlılıklar & Geçerlilik Kapsamı:** `tokio` (minimal feature'lar), Arch Linux `x86_64` MVP (`v0.1`) kapsamında `dpissoff-core` + `dpissoff-cli` için geçerlidir; uygulama aşamasında `T-V2-3.1` (`fmt`/`clippy`/`cargo-deny`) uygulanacaktır.

## Status
**ACCEPTED** — `POC-13` (`OQ-11`) gerçek host benchmarkları ile doğrulandı.

## Amendment — M3 Güvenlik Karar Hizalaması (`97142fa` sonrası)
- **Gerekçe:** `rustix` (`net`, `process`), `NETLINK_SOCK_DIAG`, `getrlimit` ve `pidfd_open` gereksinimlerini güvenli Rust API'leriyle (`OwnedFd`, tip güvenli `Errno`) karşılayabildiği için `dpissoff-cli/src/sys/` içinde doğrudan `unsafe` yazma ihtiyacı ortadan kalkmaktadır.
- **`#![forbid(unsafe_code)]`:** Mevcut 2-crate yapısında `#![forbid(unsafe_code)]` hem `dpissoff-core` hem de `dpissoff-cli` üzerinde korunacaktır.
- **Bağımlılık Sınırı:** `rustix` tercihi yalnızca proje kaynak kodundaki doğrudan `unsafe` ihtiyacını azaltmayı amaçlar; üçüncü parti bağımlılıkların kendi içlerinde `unsafe` içermediği garantisini vermez.
- **Otomatik Fallback Yok:** `rustix` MSRV `1.85.0` veya `deny.toml` politikalarıyla uyumsuz çıkarsa `libc` / `unsafe` seçeneğine otomatik geçiş yapılmaz; yeni bir mimari/güvenlik kararı gerekir.
- **Doğrulama Durumu:** MSRV `1.85.0`, dual lisans (`MIT OR Apache-2.0`) ve `cargo deny check` uyumluluğu `Cargo.toml`/`Cargo.lock` üzerinden **henüz tam doğrulanmamıştır** (`rustix` henüz workspace'e eklenmemiştir; M3 Part 2 bağımlılık eklemesinde doğrulanacaktır).

## Supersedes
Revises archived V1 `ADR-0001` (`0001-language-rust.md`).
