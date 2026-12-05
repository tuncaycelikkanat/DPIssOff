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

## Validation requirements
- `POC-13`: `256` ve `1024` bağlantıda `VmHWM`, FD, thread sayısı (`≤ 20`) ölçümü (`OQ-11`).
- `T-V2-3.1`: `cargo fmt`, `clippy -D warnings`, `cargo deny check`.

## Status
**PROPOSED** — `POC-13` (`OQ-11`) ve `T-V2-3.1` doğrulamasını bekler.

## Supersedes
Revises archived V1 `ADR-0001` (`0001-language-rust.md`).
