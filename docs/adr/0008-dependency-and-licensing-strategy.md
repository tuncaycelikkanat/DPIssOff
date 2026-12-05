# ADR-V2-008: Bağımlılık ve Açık Kaynak Lisans Stratejisi

## Context
V1 `ADR-0010`, `libnftables`'ın `GPL-2.0-or-later` olabileceği hatalı varsayımıyla `GPL-3.0-or-later` seçeneğini önermişti. Oysa Netfilter resmi `COPYING` dosyası `nftables`/`libnftables`'ın **`GPL-2.0-only`** olduğunu gösterir (`VERIFIED BY SOURCE`, `ARCH-002`). Öte yandan V2 MVP (`v0.1`) daemonsuz/helpersiz olduğu için `libnftables`, `zbus`, `rustls` veya `openssl` bağımlılıklarını içermez (`ADR-V2-002`).

## Decision
1. **MVP (`v0.1`) Bağımlılık Politikası:** Minimum crate ayak izi, `Cargo.lock` (`--locked`), minimal feature'lar ve `cargo-deny check` (`advisories`, `licenses`, `bans`, `sources`) CI kapısı zorunludur (`REQ-V2-S08`). MVP ikililerinde `libnftables`, `zbus`, `rustls`, `openssl` bulunmaz.
2. **Lisans Seçimi (`OQ-08` — Kesinleşti):** `libnftables` kısıtı MVP'den kaldırıldığı ve proje sahibi onayladığı için DPIssOff **`MIT OR Apache-2.0`** çift lisanslama modelini benimser:
   - Kök dizinde resmî [LICENSE-MIT](../../LICENSE-MIT) (`Copyright (c) 2026 Tuncay Çelikkanat`) ve [LICENSE-APACHE](../../LICENSE-APACHE) metinleri bulundurulur.
   - Gelecekte oluşturulacak Cargo workspace `[workspace.package]` bölümünde `license = "MIT OR Apache-2.0"` SPDX ifadesi zorunlu tutulur.
   - Katkılar aksi açıkça belirtilmedikçe aynı **`MIT OR Apache-2.0`** çift lisansı altında kabul edilir ([CONTRIBUTING.md](../../CONTRIBUTING.md)).
3. **Faz 7 (`A2` Helper) Notu:** Faz 7'de `dpissoff-helper` eklenirse `libnftables` (`GPL-2.0-only`) ile lisans çakışması doğurmamak için saf Rust netlink veya ayrı süreç/lisans uyumu o fazda değerlendirilir (`T-V2-7.1`).

## Alternatives
- **Tüm projeyi `GPL-2.0-only` yapmak:** Standart `Apache-2.0` Rust crate'leriyle GPLv2-only uyumsuzluğu nedeniyle `cargo-deny` lisans çatışması üretir (`ARCH-002`).
- **MVP öncesinde saf Rust netlink zorunlu kılmak:** MVP'de netfilter kullanılmadığı için erken P0 blokajıdır.

## Consequences
- **Olumlu:** `T-V2-3.1` ve `cargo-deny` önündeki yapay `libnftables` blokajı kalkar; lisans seçimi teknik gerçekle uyumlu hale gelir.
- **Olumsuz:** `GPL-3.0-or-later` seçilmediği için kapalı kaynak fork'lar kısıtlanmaz; ileride Faz 7'de `GPL-2.0-only` `libnftables` gereksinimi doğarsa ayrı süreç veya lisans uyumu ayrıca değerlendirilir.

## Security implications
`cargo-deny` advisories/sources/bans denetimi ve minimal crate kuralı supply chain saldırı yüzeyini (`R-12`) daraltır.

## Dependency License Verification (`Cargo.lock`)
- `research/poc/rust_tokio_bench/Cargo.toml` ve `Cargo.lock` (`tokio 1.54.1`) geçişli bağımlılık analizi: `tokio` (`MIT`), `bytes` (`MIT`), `libc`/`mio`/`pin-project-lite`/`proc-macro2`/`quote`/`socket2`/`syn`/`signal-hook-registry`/`errno` (`MIT OR Apache-2.0`), `unicode-ident` (`(MIT OR Apache-2.0) AND Unicode-3.0`), hedef platform dışı koşullu `wasi` (`Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`) / `windows-*` (`MIT OR Apache-2.0`). Sıfır `GPL-2.0-only` / copyleft çakışması vardır.
- **`MIT OR Apache-2.0` Avantaj ve Yükümlülükleri:** Son kullanıcı ve katkı verenler iki izinli lisanstan birini seçebilir (`MIT` sadeliği + `Apache-2.0` açık patent lisansı ve katkı koruması); telif hakkı ve lisans metni koruması dışında copyleft zorunluluğu getirmez.

## Validation Requirements & Scope
- `T-V2-0.3` / `OQ-08`: **Tamamlandı** — Proje sahibi `MIT OR Apache-2.0` kararını onayladı; `LICENSE-MIT` ve `LICENSE-APACHE` kök dizine eklendi.
- `T-V2-3.1`: Workspace açılışında `license = "MIT OR Apache-2.0"` ve `cargo deny check` (`TEST-V2-S09`) uygulanacaktır.

## Status
**ACCEPTED** — `OQ-08` kullanıcı onayı alındı, `LICENSE-MIT` / `LICENSE-APACHE` oluşturuldu ve `Cargo.lock` geçişli bağımlılık uyumluluğu doğrulandı.

## Supersedes
Supersedes archived V1 `ADR-0010` (`0010-license.md`).
