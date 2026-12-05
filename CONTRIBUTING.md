# DPIssOff'a Katkıda Bulunma Rehberi

**Amaç:** DPIssOff geliştirme ortamını, derleme ve test iş akışını, kod stili ve commit kurallarını, katkı lisanslama sürecini ve güvenlik bildirimi yönlendirmesini özetler.  
**Proje Durumu:** Phase 2 Architecture Freeze (`CONDITIONAL GO` — host PoC'ları tamamlandı, `OQ-08` kullanıcı lisans onayı bekleniyor; üretim kodu henüz yoktur).

## İçindekiler
- [1. Geliştirme Ortamı](#1-geliştirme-ortamı)
- [2. Derleme ve Test İş Akışı](#2-derleme-ve-test-iş-akışı)
- [3. Kod Stili ve Commit Kuralları](#3-kod-stili-ve-commit-kuralları)
- [4. Katkı Lisanslaması ve Güvenlik Bildirimi](#4-katkı-lisanslaması-ve-güvenlik-bildirimi)

---

## 1. Geliştirme Ortamı

DPIssOff birincil olarak **Arch Linux (`x86_64`)** üzerinde geliştirilir:
- **Gerekli Araçlar (Faz 3+ kodlama başladığında):** `rustup` / `rust` (stable toolchain, `rust-toolchain.toml` ile sabitlenir), `systemd` + `cgroup v2`.
- **Opsiyonel Test Araçları (yalnız test lab/CI için):** `iproute2`, `tcpdump`, `openssl`, `cargo-deny`, `cargo-fuzz` (nightly yalnız fuzzing için).
- Rootless MVP testleri sistem ayarlarını veya firewall'u değiştirmez. İsteğe bağlı çok kullanıcılı (`UID 1000 vs 1001`) veya ilerideki Faz 7 testleri yerel sistem yerine izole bir VM (QEMU / `virtme-ng`) içinde çalıştırılmalıdır.

---

## 2. Derleme ve Test İş Akışı

*(Not: Depo Phase 2 Architecture Freeze aşamasındadır; `OQ-08` kullanıcı onayı sonrası `Milestone 1` `feature/workspace-foundation` ile `Cargo.toml` oluşturulduğunda aşağıdaki komutlar geçerli olacaktır.)*

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

Rootless ağ izolasyon testleri için (`T-V2-3.7`):
```bash
./testkit/lab/run-isolation-tests.sh
```

---

## 3. Git İş Akışı, Kod Stili ve Commit Kuralları

- Tüm katkılar [AGENTS.md](./AGENTS.md) içindeki güvenlik, 2-crate sınırı (`dpissoff-core` + `dpissoff-cli`) ve süreç kurallarına uymak zorundadır.
- Tek aktif mimari kaynağı [docs/](./docs/README.md) dizinidir; [audit/](./audit/AUDIT_REPORT.md) yalnızca tarihsel referanstır.
- **Branch Stratejisi:** Kalıcı branch'ler `main` ve `develop`'tır. Yeni çalışmalar `develop` üzerinden `research/<topic>`, `feature/<feature-name>`, `fix/<issue-name>`, `refactor/<component>` veya `docs/<topic>` olarak açılır ve inceleme + test kapısı sonrası `develop` ile birleştirilir. `release/<version>` ve `hotfix/<issue-name>` değişiklikleri hem `main` hem `develop` üzerinde korunur.
- **Tarihçe ve Force-Push Koruması:** `main` ve `develop` branch'lerinde `--force` push ve commit geçmişini yeniden yazma yasaktır. Sürümler Semantic Versioning (`v0.1.0` vb.) ile etiketlenir.
- **Atomic & Conventional Commits 1.0.0:** Desteklenen tipler `feat`, `fix`, `docs`, `refactor`, `test`, `perf`, `build`, `ci`, `chore`, `revert`. Mesajlar İngilizce ve imperative mood olmalıdır; commit öncesi staged diff içinde gizli veri, anahtar veya `pcap` bulunmadığı doğrulanmalıdır:
  - `feat(core): add TLS ClientHello SNI parser`
  - `fix(proxy): enforce fail-closed NETLINK_SOCK_DIAG UID check`
  - `docs(adr): update ADR-V2-003 after POC-01`
  - `test(lab): add TEST-V2-E01 pcap isolation comparison`
- Mevcut DPI atlatma araçlarından (GoodbyeDPI, Zapret, ByeDPI, SpoofDPI) doğrudan kod kopyalamayın; fikir esinlenmelerini referanslayın.

---

## 4. Katkı Lisanslaması ve Güvenlik Bildirimi

- **Lisans & DCO:** Proje lisansı (`OQ-08`, [docs/adr/0008-dependency-and-licensing-strategy.md](./docs/adr/0008-dependency-and-licensing-strategy.md)) için **`MIT OR Apache-2.0`** önerilmiştir ve kullanıcı onayı (`REQUIRES USER DECISION`) beklenmektedir. Ağır bir CLA yerine hafif **Developer Certificate of Origin (`Signed-off-by`)** modeli planlanmaktadır.
- **Güvenlik Açıkları:** Güvenlik açıklarını herkese açık GitHub issue'su olarak **açmayın**. Süreç için [docs/SECURITY.md](./docs/SECURITY.md#6-ölçülebilir-güvenlik-garantileri-ve-bildirim-politikası) bölümünü izleyin.
- **Davranış Kuralları:** Teknik eleştiriler fikirlere ve koda yönelik olmalı, kişisel saldırı içermemelidir.
