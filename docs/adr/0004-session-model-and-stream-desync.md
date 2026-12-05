# ADR-V2-004: Oturum Modeli, Stream Desync ve DNS Stratejisi

## Context
V1'de `TCP_MAXSEG` (`mss`) MVP `MUST` kapsamındaydı, ilk okumada yalnız istemci bekleniyordu (server-speaks-first protokollerde `2 s` donma) ve half-close/idle timeout tanımlanmamıştı (`PROTO-001`). Ayrıca `EXP-03` yalnızca loopback `recv()` birleşimini göstermişti; wire segmentasyonu kanıtlanmamıştı.

## Decision
1. **Stream Desync (`REQ-V2-F07`):** MVP `MUST` stratejileri **`tlsrec`** (RFC 8446 §5.1 bayt-deterministik record bölme) ve **`split`** (`TCP_NODELAY=1`) olarak belirlenir; **`mss` (`TCP_MAXSEG`) `COULD` seviyesine indirilir** ve varsayılan kapalıdır.
2. **Server-Speaks-First & Zaman Aşımları:** İlk veri aşamasında `tokio::select!` ile istemci ve upstream eşzamanlı beklenir; upstream önce konuşursa anında fail-open relay'e geçilir. `half_close_timeout = 30s` ve `idle_timeout = 300s` zorunludur.
3. **DNS Stratejisi (`ADR-0008` Korunur):** SOCKS5 `ATYP 0x03` hostname'leri sistem `getaddrinfo` (`Semaphore(16)`) ile çözülür; sistem DNS dosyaları değiştirilmez. DoH/DoT Faz 7'ye ertelenir.

## Alternatives
- **`NFQUEUE` Paket Motoru (`A3`) ile Başlamak:** `CAP_NET_ADMIN` + `CAP_NET_RAW` ve karmaşık paket yeniden üretimi gerektirir; rootless MVP hedefini bozar.
- **Gömülü Varsayılan DoH:** Üçüncü taraf sunucuya otomatik trafik gönderme yasağına (`ADR-V2-009`) ve minimal bağımlılık ilkesine aykırıdır.

## Consequences
- **Olumlu:** Büyük indirme/yüklemelerde kalıcı `MSS` hız kaybı yaşanmaz; SSH/SMTP benzeri banner akışları `< 50 ms`'de geçer; yarı açık FD sızıntısı önlenir.
- **Olumsuz:** UDP medya (Discord ses/görüntü) ve stateful/TLS-record-aware DPI karşısında stream desync yetersiz kalabilir (`COMPAT-002`); ISP DNS zehirlemesi varsa kullanıcı sistem DoT ayarlamalıdır.

## Security implications
`16 KiB` peek tamponu handshake sonrası hemen `drop()` edilir (`REQ-V2-S06`); DNS çözümleme tek seferde yapılıp SSRF filtresinden geçirilir (`REQ-V2-S03`).

## Experimental Evidence, Limitations & Dependencies
- **Deneysel Kanıt:** `POC-10` (`PASS` — half-close 0 kayıp/0 FD sızıntısı), `POC-11` (`PASS` — server-first `< 50 ms`), `POC-12` (`PASS` — 6 timeout/RST/backpressure), `POC-16` (`PASS` — 16 KiB sınır & fail-open), `POC-17` (`PASS` — izole `netns` `tcpdump` 4 loopback paketi) ve `POC-09` (`Chromium 158` `ATYP 0x03` + mock DNS).
- **Bilinen Sınırlamalar:** `POC-17` yalnızca izole loopback laboratuvar gözlemidir (fiziksel ağ / gerçek ISS DPI etkinliği kanıtı değildir); Discord/Electron async DNS (`POC-09` `PARTIAL`) Milestone 7'ye ertelenmiştir.
- **Bağımlılıklar & Geçerlilik Kapsamı:** `dpissoff-core` + `dpissoff-cli::executor` TCP/HTTP/TLS akışları (MVP `v0.1`); UDP Faz 7'ye ertelenmiştir.

## Status
**ACCEPTED WITH LIMITATIONS** — Protokol mekaniği ve Chromium DNS delegasyonu doğrulandı; gerçek Electron async DNS ve gerçek ISS DPI etkinliği henüz doğrulanmadı.

## Supersedes
Supersedes/Revises archived V1 `ADR-0005` (`0005-stream-desync-first.md`) and incorporates archived V1 `ADR-0008` (`0008-dns-strategy.md`) for MVP.
