# ADR-V2-007: Hata ve Çökme Semantiği (`Fail-Open` vs `Fail-Closed`)

## Context
V1 `ADR-0007` "fail-open default" ilkesini genel bir garanti gibi sunarken, A1'de `dpissoffd` çöktüğünde uygulamanın doğal fail-closed kaldığı ve ephemeral portlu restart'ın çalışan uygulamayı kurtaramadığı gerçeğini net ayırmamıştı (`REL-001`). Ayrıca `dpissoff` oturumu veya hedef uygulama çöktüğünde stale runtime verisi ve PID reuse riski yönetilmelidir.

## Decision
1. **Veri Yolu / Parser Katmanı — Zorunlu `Fail-Open`:** `dpissoff-core` parse hatasında, TLS/HTTP dışı protokolde, domain eşleşmediğinde veya `2 s` peek timeout'unda (ve `select!` server-speaks-first durumunda) okunan ham byte'lar **değiştirilmeden** upstream'e relay edilir (`REQ-V2-F07`).
2. **Oturum Süreci Çökmesi — Dürüst `Doğal Fail-Closed`:** `dpissoff` oturum süreci çökerse (veya `SIGKILL` alırsa) `--proxy-server` ile bağlı uygulama yeni bağlantılarda `ECONNREFUSED` alır; canlı oturum taşıması veya arka plan port devri yapılmaz (kullanıcı uygulamayı yeniden başlatır).
3. **Kapanış ve Stale Temizliği:** `SIGTERM`/`SIGINT`/`stop` `1 s` drain grace sonrası scope'u kapatıp runtime JSON'unu siler; `SIGKILL` sonrası bir sonraki `status`/`stop` komutu PID + `start_time` doğrulamasıyla stale JSON'u budar (`REQ-V2-F10`, `REQ-V2-I03`).
4. **Ağ Bağlantısı / `sock_diag` Hatası:** Upstream ağ hataları SOCKS5 koduna çevrilir; **`NETLINK_SOCK_DIAG` UID doğrulama hatası güvenlik nedeniyle `Fail-Closed` kalır** (`REQ-V2-S02`).

## Alternatives
- **Parse hatasında bağlantıyı kapatmak (veri yolu fail-closed):** SSH, özel ikili protokoller veya beklenmedik TLS uzantılarında uygulamanın bağlantısını sebepsiz kırar.
- **V1'deki gibi arka plan daemon restart ile kurtarma iddiası:** Ephemeral port ve kopan `conntrack`/TCP soketleri nedeniyle kullanıcıyı yanıltır.

## Consequences
- **Olumlu:** Veri yolunda TLS dışı protokoller bozulmaz; oturum çökmesinde sahte fail-open vaadi verilmez ve stale state birikmez.
- **Olumsuz:** `dpissoff` çökerse açık hedef uygulama oturumu yeniden başlatılana kadar ağa çıkamaz.

## Security implications
`NETLINK_SOCK_DIAG` fail-closed politikası (`REQ-V2-S02`) kernel/proc okuma arızasında başka kullanıcıların proxy'ye sızmasını önler; `start_time` kontrolü PID reuse kaynaklı yanlış `SIGTERM`'i engeller.

## Validation requirements
- `POC-11` (server-first passthrough), `POC-14` (`SIGTERM`/`stop`), `POC-15` (`SIGKILL` + PID reuse), `POC-16` (parse fail-open).

## Status
**PROPOSED** — `POC-11`, `POC-14`, `POC-15`, `POC-16` doğrulamasını bekler.

## Supersedes
Supersedes/Revises archived V1 `ADR-0007` (`0007-fail-open-default.md`).
