# ADR-V2-006: Uygulama İzolasyonu Garantileri ve Sınırları

## Context
V1 dokümanları (özellikle `README.md` ve `APP_ISOLATION.md`) A1 `systemd` scope'unun tam ağ izolasyonu sağladığı izlenimini veriyordu (`ISO-01`). Oysa `systemd` scope yalnızca süreç grubudur; ağ yönlendirmesi yalnız `--proxy-server` flag'i ile yapılır ve seçilen uygulamanın Node.js/native UDP/system DNS akışları flag'i atlayabilir.

## Decision
1. MVP (`v0.1`) izolasyon garantisi iki kesin önermeye ayrılır:
   - **Garanti Edilen:** Seçilmeyen uygulamaların ağ ayarları, ortam değişkenleri (`ALL_PROXY` yok) ve paket düzeyindeki trafiği değiştirilmez (`REQ-V2-I01`).
   - **Garanti Edilmeyen (Açık Sınır):** Seçilen uygulamanın `--proxy-server` flag'ini yok sayan alt süreçleri (Node core, harici updater, native UDP) ve aynı UID altındaki süreçlerin loopback erişimi MVP'de engellenmez.
2. Süreç grubu izolasyonu (`systemd-run --user --scope --slice=app.slice`) ile gerçek ağ yönlendirmesi belgelerde kesin olarak ayrılır; tam TCP yakalama gereksinimi yalnız Faz 7 (`A2` transparent `nftables socket cgroupv2`) kapsamında değerlendirilir.

## Alternatives
- **Per-app `netns` + `veth` (veya `pasta`):** X11/LAN/mDNS kırılması, root gereksinimi veya `pasta`'nın TCP segment sınırlarını bozması nedeniyle MVP ve `v1.0` için reddedilmiştir.
- **V1'deki gibi A1'i "izole ağ scope'u" olarak sunmak:** Yanlış güvenlik hissi yaratır (`ISO-01`).

## Consequences
- **Olumlu:** Kullanıcı beklentileri ve güvenlik dokümanları gerçek Linux davranışıyla %100 uyumludur; `TEST-V2-E01` seçilmeyen uygulamaların dokunulmadığını `pcap` ile kanıtlar.
- **Olumsuz:** Firefox gibi CLI proxy flag'i almayan uygulamalar ve Discord UDP/Node kaçışları MVP kapsamı dışındadır.

## Security implications
`ALL_PROXY`/`HTTPS_PROXY` ortam değişkenlerinin yasaklanması sayesinde uygulamadan `xdg-open` ile tetiklenen mevcut tarayıcıya proxy sızıntısı önlenir.

## Validation requirements
- `POC-02` (Discord stack dağılımı), `POC-05` (seçilmeyen uygulama `pcap`), `TEST-V2-E01`, `TEST-V2-E02`.

## Status
**PROPOSED** — `POC-02` ve `POC-05` doğrulamasını bekler.

## Supersedes
Supersedes the A1 isolation claims in archived V1 `ADR-0002` (`0002-app-capture-mechanism.md`).
