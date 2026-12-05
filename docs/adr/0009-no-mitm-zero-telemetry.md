# ADR-V2-009: No-MITM, Sıfır Telemetri ve CLI-First İlkesi

## Context
DPI atlatma araçları yerel ağ trafiğine temas ettikleri için kullanıcı gizliliği ve güveni projenin temel varlık koşuludur. Ayrıca erken aşamada GUI geliştirmek tek geliştirici için bakım yükünü artırır.

## Decision
1. **TLS MITM Yasaktır (`REQ-V2-S04`):** DPIssOff hiçbir zaman yerel CA sertifikası üretmez, sistem/tarayıcı güven deposuna sertifika yüklemez, şifreli TLS trafiğini çözmez ve istemcinin ürettiği kriptografik parametreleri/ECH anahtarlarını değiştirmez. Yalnızca `ClientHello`/HTTP istek çerçevelemesi düzenlenir.
2. **Sıfır Telemetri ve Dış Sunucu Yok (`REQ-V2-S04`):** Hiçbir kullanım metriği, crash raporu, domain listesi veya trafik bilgisi dış sunucuya gönderilmez; varsayılan dış ağ bağlantısı (otomatik güncelleme, varsayılan DoH) yoktur.
3. **Gizlilik Odaklı Loglama (`REQ-V2-S07`):** Varsayılan `INFO` loglarında domain ve IP bulunmaz; `TRACE` dahil parola, token, cookie veya payload loglanmaz; `--redact` desteklenir.
4. **CLI-First (`ADR-0009` Korunur):** `v0.1` MVP yalnızca CLI (`dpissoff`) sunar; `--json` çıktı sözleşmesi korunur, GUI Faz 7'ye (`v1.0` sonrası) bırakılır.

## Alternatives
- **Yerel MITM TLS Proxy:** Tam HTTP/2 içerik inceleme sunar ancak gizlilik, sertifika güvenliği ve uyumluluk açısından kabul edilemez.
- **Erken Masaüstü GUI:** Çekirdek motor ve güvenlik testleri olgunlaşmadan tek geliştirici odağını dağıtır.

## Consequences
- **Olumlu:** Maksimum kullanıcı gizliliği; MVP ikililerinde TLS kütüphanesi (`rustls`/`openssl`) taşıma ihtiyacı sıfırlanır.
- **Olumsuz:** ECH enjeksiyonu veya şifreli HTTP/2 başlık manipülasyonu yapılamaz; son kullanıcı `v0.1`'de CLI kullanır.

## Security implications
En güçlü gizlilik garantisidir; kullanıcı kimlik bilgileri ve mesaj içerikleri okunamaz (`REQ-V2-S04`, `REQ-V2-S07`).

## Validation requirements
- `TEST-V2-S08` (loglarda hassas veri/payload yokluğu) ve `TEST-V2-S09` (`cargo-deny` ile TLS/telemetri crate yasağı).

## Status
**ACCEPTED** — Projenin deneysel doğrulamaya bağlı olmayan değişmez temel ilkesidir (`ADR-V2-009`; `TEST-V2-S08` ve `TEST-V2-S09` ile CI'da korunur).

## Limitations & Scope
Yalnızca TLS `ClientHello`/HTTP başlık çerçevelemesi düzenlenir; ECH anahtar değişimi veya şifreli HTTP/2 içerik müdahalesi kapsam dışıdır. İlk arayüz CLI'dır; GUI Faz 7'ye ertelenmiştir.

## Supersedes
Keeps archived V1 `ADR-0011` (`0011-no-mitm-no-telemetry.md`) and `ADR-0009` (`0009-gui-deferred.md`).
