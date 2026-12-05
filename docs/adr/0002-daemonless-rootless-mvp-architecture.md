# ADR-V2-002: Daemonsuz, Rootless ve Oturum Tabanlı MVP Mimarisi

## Context
V1 tasarımı `v0.1` MVP için 5 crate, always-on `dpissoffd` daemon'u, `dpissoff-ipc`, `sessions.json` crash reconciliation ve sabit dinleyici portları (`47010`) öngörüyordu. Bağımsız denetim bunun `ARCH-001` (çoklu profil kırılması), `REL-001` (stale port/reconciliation), `SEC-003` (`PrivateTmp` `226/NAMESPACE`) ve `ARCH-003` (aşırı mühendislik) sorunlarına yol açtığını ortaya koydu. Ayrıca helper/nftables sorunları (`COMPAT-001`, `SEC-002`, `ARCH-002`) MVP öncesi erken karmaşıklık yaratmaktadır.

## Decision
1. MVP (`v0.1`) **daemonsuz, rootless ve oturum tabanlı** tasarlanır: tek `dpissoff` ikilisi her `dpissoff run <profile>` çağrısında kendi ephemeral loopback SOCKS5 dinleyicisini (`127.0.0.1:0`, opsiyonel `[::1]:0`) açar.
2. Always-on `dpissoffd`, `dpissoff-ipc`, `dpissoff-helper`, `nftables`, `Global Mode`, `eBPF` ve `NFQUEUE` MVP kapsamından çıkarılıp **Faz 7 (Future Architecture)** aşamasına ertelenir.
3. Her oturum yalnızca kendi ömrü boyunca aktiftir ve meta verisini `$XDG_RUNTIME_DIR/dpissoff/sessions/<id>.json` (`0700`/`0600`) içinde tutar.

## Alternatives
- **Düzeltilmiş Always-On Daemon (`dpissoffd`) + IPC:** Ephemeral portlarla çoklu profili çözebilir ancak MVP için ekstra `dpissoff-ipc`, `control.sock`, systemd user unit ve crash reconciliation maliyeti getirir.
- **Erken `A2` (`dpissoff-helper` + `nftables`) ile Başlamak:** `CAP_NET_ADMIN`, `flags owner` vs `flush ruleset` ve lisans uyumu (`libnftables` vs netlink) çözülmeden tek geliştirici MVP hızını kilitler.

## Consequences
- **Olumlu:** `ARCH-001` ve `SEC-003` kökten ortadan kalkar; boşta daemon olmadığı için idle RAM `0 MiB`'dir; kod yüzeyi yarıya iner.
- **Olumsuz:** Proxy bayrağını yok sayan süreçler (Node updater, Firefox) MVP'de kapsanamaz; ileride GUI veya transparent yakalama eklenirse Faz 7'de daemon/helper katmanı eklenmesi gerekir.

## Security implications
Sıfır root, sıfır capability, sıfır firewall/DNS değişikliği ve sıfır IPC soketi saldırı yüzeyi (`REQ-V2-S01`). Ephemeral port tek başına kimlik doğrulama değildir (`ADR-V2-005`).

## Experimental Evidence, Limitations & Dependencies
- **Deneysel Kanıt:** `POC-03` (`PASS`), `POC-04` (`PASS` — ayrı `:0` portlar, sıfır cross-talk, `0x07` reddi), `POC-14` (`PASS`), `POC-15` (`PASS`) oturum bazlı daemonsuz modeli doğruladı.
- **Bilinen Sınırlamalar:** Proxy bayrağını yok sayan süreçler ve UDP ses MVP dışındadır; kalıcı daemon/helper/IPC/`nftables`/GUI Faz 7'ye ertelenmiştir.
- **Bağımlılıklar & Geçerlilik Kapsamı:** `ADR-V2-001`, `ADR-V2-003`, `ADR-V2-005` ile birlikte MVP (`v0.1`) için geçerlidir.

## Status
**ACCEPTED** — `POC-03`, `POC-04`, `POC-14` ve `POC-15` gerçek host doğrulamalarıyla onaylandı.

## Supersedes
Supersedes archived V1 `ADR-0002` (`0002-app-capture-mechanism.md`) and defers archived V1 `ADR-0003` (`0003-privileged-helper-and-nft-access.md`) & `ADR-0006` (`0006-ipc-protocol.md`) to Phase 7.
