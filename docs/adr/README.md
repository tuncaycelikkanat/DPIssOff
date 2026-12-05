# DPIssOff Architecture V2 — Mimari Karar Kayıtları (`adr/`)

Bu dizin Architecture V2'ye ait mimari karar kayıtlarını (`ADR-V2-001`..`009`) ve ilk tasarımdaki (`ADR-0001`..`ADR-0011`, aktif repository dışında arşivlenmiştir) eski ADR'lerin kesin değerlendirmesini içerir.

> [!NOTE]
> Phase 1B gerçek Arch host doğrulaması (`13 PASS`, `4 PARTIAL`, `0 FAIL`) sonrasında V2 ADR statüleri güncellenmiştir. Yalnız `ADR-V2-008` kullanıcı lisans onayı (`OQ-08`) beklediği için **`PROPOSED`** (`REQUIRES USER DECISION`) durumundadır. Desteklenen statüler: `ACCEPTED`, `ACCEPTED WITH LIMITATIONS`, `PROPOSED`, `DEFERRED`, `SUPERSEDED`.

---

## 1. Eski Tasarım ADR'lerinin Değerlendirmesi (`ADR-0001`..`ADR-0011`)

| Eski ADR | Başlık | V2 Kararı | Kısa Gerekçe ve V2 Karşılığı |
| :--- | :--- | :---: | :--- |
| `ADR-0001` | Programlama Dili Olarak Rust Seçimi | **REVISE** | Rust ve `#![forbid(unsafe_code)]` korunur; `libnftables` C FFI gerekçesi çıkarılır, `tokio` `max_blocking_threads(16)` sınırı eklenir → `ADR-V2-001`. |
| `ADR-0002` | Uygulama Yakalama Mekanizması | **SUPERSEDE** | Paylaşılan portlu A1+A2 yerine MVP için daemonsuz oturum-başına ephemeral SOCKS5 seçildi; izolasyon sınırları yeniden yazıldı → `ADR-V2-002`, `ADR-V2-006`. |
| `ADR-0003` | Privileged Helper ve `nft` Erişimi | **DEFER** | `v0.1` MVP'den helper ve `nftables` tamamen çıkarıldı; `flags owner` (`COMPAT-001`) ve `libnftables` (`ARCH-002`) Faz 7'de yeniden tasarlanacaktır → `ADR-V2-002`. |
| `ADR-0004` | Launcher-Only Başlatma ve Scope | **REVISE** | Launcher-first korunur; `--slice=app.slice`, wrapper/symlink `canonicalize()` single-instance, `pidfd`+`cgroup.events` ve `zbus`'sız yapı eklendi → `ADR-V2-003`. |
| `ADR-0005` | Stream Düzeyi Desync Önceliği | **REVISE** | `mss` (`TCP_MAXSEG`) `MUST`'tan `COULD`'a düşürüldü; server-speaks-first `select!`, `half_close=30s` ve wire `tcpdump` doğrulama şartı eklendi → `ADR-V2-004`. |
| `ADR-0006` | IPC Protokolü ve Çerçeveleme | **DEFER** | MVP daemonsuz olduğu için `control.sock`/`helper.sock` ve `dpissoff-ipc` Faz 7'ye ertelendi → `ADR-V2-002`. |
| `ADR-0007` | Varsayılan Fail-Open Davranışı | **REVISE** | Parser/timeout fail-open ile oturum çökmesi doğal fail-closed ayrımı netleştirildi; daemon restart yanılgısı kaldırıldı → `ADR-V2-007`. |
| `ADR-0008` | DNS Çözümleme Stratejisi | **KEEP** | MVP sistem `getaddrinfo` remote DNS ve sistem DNS'ine dokunmama kararı korundu (V2 içinde `ADR-V2-004` kapsamına alındı; Beta DoH Faz 7'ye ertelendi). |
| `ADR-0009` | GUI'nin Ertelenmesi | **KEEP** | CLI-first ve GUI'nin `v1.0` sonrasına ertelenmesi korundu (`--json` sözleşmesi sürdürülür) → `ADR-V2-009` / yol haritası Faz 7. |
| `ADR-0010` | Açık Kaynak Lisans Seçimi | **SUPERSEDE** | `libnftables`'ın `GPLv2+` olabileceği hatalı öncülü düzeltildi (`GPL-2.0-only`); MVP netlink'e bağımlı olmadığı için `OQ-08` kararı sadeleştirildi → `ADR-V2-008`. |
| `ADR-0011` | MITM Yok ve Sıfır Telemetri | **KEEP** | Değişmez temel ilke olarak aynen korundu → `ADR-V2-009`. |

*Not:* V1 ADR'leri içinde doğrudan `REJECT` kararı yalnızca `ADR-0003` içindeki `libnftables` C FFI öncülü ve `ADR-0002` içindeki sabit paylaşılan port için alt karar düzeyinde geçerlidir; genel çerçeveleri `DEFER` veya `SUPERSEDE` ile kayıt altına alınmıştır.

---

## 2. V2 Mimari Karar Kayıtları (`ADR-V2-001`..`ADR-V2-009`)

| ID | Başlık | Statü | Bağlantı |
| :--- | :--- | :---: | :--- |
| `ADR-V2-001` | Programlama Dili ve Async Çalışma Zamanı | **`ACCEPTED`** | [0001-programming-language-and-runtime.md](./0001-programming-language-and-runtime.md) |
| `ADR-V2-002` | Daemonsuz, Rootless ve Oturum Tabanlı MVP Mimarisi | **`ACCEPTED`** | [0002-daemonless-rootless-mvp-architecture.md](./0002-daemonless-rootless-mvp-architecture.md) |
| `ADR-V2-003` | Uygulama Yaşam Döngüsü ve Güvenli Launcher | **`ACCEPTED WITH LIMITATIONS`** | [0003-application-lifecycle-and-launcher.md](./0003-application-lifecycle-and-launcher.md) |
| `ADR-V2-004` | Oturum Modeli, Stream Desync ve DNS Stratejisi | **`ACCEPTED WITH LIMITATIONS`** | [0004-session-model-and-stream-desync.md](./0004-session-model-and-stream-desync.md) |
| `ADR-V2-005` | Yerel Proxy Güvenlik Modeli (`sock_diag` + SSRF) | **`ACCEPTED WITH LIMITATIONS`** | [0005-local-proxy-security-model.md](./0005-local-proxy-security-model.md) |
| `ADR-V2-006` | Uygulama İzolasyonu Garantileri ve Sınırları | **`ACCEPTED WITH LIMITATIONS`** | [0006-application-isolation-guarantees.md](./0006-application-isolation-guarantees.md) |
| `ADR-V2-007` | Hata ve Çökme Semantiği (`Fail-Open` vs `Fail-Closed`) | **`ACCEPTED`** | [0007-failure-semantics.md](./0007-failure-semantics.md) |
| `ADR-V2-008` | Bağımlılık ve Açık Kaynak Lisans Stratejisi | **`PROPOSED`** *(User Decision)* | [0008-dependency-and-licensing-strategy.md](./0008-dependency-and-licensing-strategy.md) |
| `ADR-V2-009` | No-MITM, Sıfır Telemetri ve CLI-First İlkesi | **`ACCEPTED`** | [0009-no-mitm-zero-telemetry.md](./0009-no-mitm-zero-telemetry.md) |
