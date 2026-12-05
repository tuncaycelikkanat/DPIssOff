# ADR-V2-008: Bağımlılık ve Açık Kaynak Lisans Stratejisi

## Context
V1 `ADR-0010`, `libnftables`'ın `GPL-2.0-or-later` olabileceği hatalı varsayımıyla `GPL-3.0-or-later` seçeneğini önermişti. Oysa Netfilter resmi `COPYING` dosyası `nftables`/`libnftables`'ın **`GPL-2.0-only`** olduğunu gösterir (`VERIFIED BY SOURCE`, `ARCH-002`). Öte yandan V2 MVP (`v0.1`) daemonsuz/helpersiz olduğu için `libnftables`, `zbus`, `rustls` veya `openssl` bağımlılıklarını içermez (`ADR-V2-002`).

## Decision
1. **MVP (`v0.1`) Bağımlılık Politikası:** Minimum crate ayak izi, `Cargo.lock` (`--locked`), minimal feature'lar ve `cargo-deny check` (`advisories`, `licenses`, `bans`, `sources`) CI kapısı zorunludur (`REQ-V2-S08`). MVP ikililerinde `libnftables`, `zbus`, `rustls`, `openssl` bulunmaz.
2. **Lisans Seçimi (`OQ-08`):** `libnftables` kısıtı MVP'den kaldırıldığı için proje sahibi Faz 2 Freeze (`T-V2-0.3`, `G5`) öncesinde şu iki geçerli seçenekten birini onaylayacaktır:
   - **Seçenek A (Önerilen Standart Rust):** `MIT OR Apache-2.0` (Rust crate ekosistemi ve `cargo-deny` ile en yüksek uyum; `dpissoff-core` yeniden kullanılabilir).
   - **Seçenek B (Güçlü Copyleft):** `GPL-3.0-or-later` (kapalı kaynak ticari fork'ları engeller; yalnız Faz 7'de `GPL-2.0-only` `libnftables`'a doğrudan bağlanamaz).
3. **Faz 7 (`A2` Helper) Notu:** Faz 7'de `dpissoff-helper` eklenirse `libnftables` (`GPL-2.0-only`) ile lisans çakışması doğurmamak için saf Rust netlink veya ayrı süreç/lisans uyumu o fazda değerlendirilir (`T-V2-7.1`).

## Alternatives
- **Tüm projeyi `GPL-2.0-only` yapmak:** Standart `Apache-2.0` Rust crate'leriyle GPLv2-only uyumsuzluğu nedeniyle `cargo-deny` lisans çatışması üretir (`ARCH-002`).
- **MVP öncesinde saf Rust netlink zorunlu kılmak:** MVP'de netfilter kullanılmadığı için erken P0 blokajıdır.

## Consequences
- **Olumlu:** `T-V2-3.1` ve `cargo-deny` önündeki yapay `libnftables` blokajı kalkar; lisans seçimi teknik gerçekle uyumlu hale gelir.
- **Olumsuz:** `OQ-08` proje sahibi kararını verene kadar `LICENSE` dosyası kesinleşmez (Faz 2 `G5` kapısında kapanmalıdır).

## Security implications
`cargo-deny` advisories/sources/bans denetimi ve minimal crate kuralı supply chain saldırı yüzeyini (`R-12`) daraltır.

## Dependency License Verification (`Cargo.lock`)
- `research/poc/rust_tokio_bench/Cargo.toml` ve `Cargo.lock` (`tokio 1.54.1`) geçişli bağımlılık analizi: `tokio` (`MIT`), `bytes` (`MIT`), `libc`/`mio`/`pin-project-lite`/`proc-macro2`/`quote`/`socket2`/`syn`/`signal-hook-registry`/`errno` (`MIT OR Apache-2.0`), `unicode-ident` (`(MIT OR Apache-2.0) AND Unicode-3.0`), hedef platform dışı koşullu `wasi` (`Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`) / `windows-*` (`MIT OR Apache-2.0`). Sıfır `GPL-2.0-only` / copyleft çakışması vardır.
- **`MIT OR Apache-2.0` Avantaj ve Yükümlülükleri:** Son kullanıcı ve katkı verenler iki izinli lisanstan birini seçebilir (`MIT` sadeliği + `Apache-2.0` açık patent lisansı ve katkı koruması); telif hakkı ve lisans metni koruması dışında copyleft zorunluluğu getirmez.

## Validation Requirements & Scope
- `T-V2-0.3` / `OQ-08`: **Kullanıcı lisans onayı beklenmektedir (`REQUIRES USER DECISION`)** — onay gelene kadar `LICENSE-MIT` / `LICENSE-APACHE` dosyaları oluşturulmaz.
- `T-V2-3.1`: Workspace açılışında `cargo deny check` (`TEST-V2-S09`) uygulanacaktır.

## Status
**PROPOSED** — Teknik lisans uyumluluğu (`Cargo.lock`) doğrulanmış olup **`OQ-08` (`MIT OR Apache-2.0`) için kullanıcı onayı (`REQUIRES USER DECISION`) beklenmektedir.**

## Supersedes
Supersedes archived V1 `ADR-0010` (`0010-license.md`).
