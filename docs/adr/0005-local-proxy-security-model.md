# ADR-V2-005: Yerel Proxy Güvenlik Modeli (`sock_diag` + SSRF)

## Context
`EXP-02` ile doğrulandığı üzere `AF_INET` loopback soketlerinde `SO_PEERCRED` `pid=0, uid=-1` döner ve Chromium `--proxy-server=socks5://` kullanıcı adı/parola kimlik doğrulamasını desteklemez (`VERIFIED BY SOURCE`). V1 tasarımı `NO AUTH` sabit `47010` portu ve SSRF filtresiz `CONNECT` ile başka kullanıcıların kullanımına ve yerel servis SSRF'sine açıktı (`SEC-001`). Aynı zamanda `NETLINK_SOCK_DIAG` UID kontrolünün uygulama kimliği sanılmaması gerekir (`AUDIT_REMEDIATION.md` §1.1).

## Decision
1. Her oturum yalnızca loopback (`127.0.0.1:0`, opsiyonel `[::1]:0`) üzerinde dinler (`0.0.0.0`/`::` reddedilir).
2. Her gelen bağlantıda `NETLINK_SOCK_DIAG` exact 4-tuple sorgusu (`/proc/net/tcp{,6}` fallback ile) çalıştırılır; **`idiag_uid == geteuid()` doğrulanamazsa bağlantı fail-closed kapatılır**.
3. SSRF ve DNS rebinding koruması zorunludur (`REQ-V2-S03`): profil `ports` allowlist'i, `allow_private_destinations = false`, `::ffff:0:0/96` IPv4-mapped IPv6 unwrapping ve tek `getaddrinfo` çözümlemesi sonrası doğrulanan tek IP'ye `connect()`.
4. Aynı Linux `UID`'si altındaki başka süreçlerin loopback portu görmesini/kullanmasını engellemek **OUT OF SCOPE** olarak açıkça belgelenir.

## Alternatives
- **HTTP `CONNECT` Proxy + Kullanıcı/Parola Auth:** Chromium HTTP proxy auth destekler; ancak SOCKS5 kadar genel UDP-red/binary el sıkışma sadeliği sunmaz ve aynı-UID başka yerel süreçler `/proc/<pid>/cmdline` içinden şifreli flag'i yine okuyabilir. (Yalnız `POC-07` `sock_diag`'ı imkânsız bulursa yedek plandır.)
- **Kimliksiz Loopback + Sadece Ephemeral Port:** Çok kullanıcılı sistemlerde `UID 1001` tarafından kolayca keşfedilip istismar edilebilir.

## Consequences
- **Olumlu:** Cross-user proxy istismarı (`REQ-V2-I02`), localhost SSH/Redis/metadata SSRF ve DNS rebinding kapatılır.
- **Olumsuz:** Çok kullanıcılı sistemde `hidepid=2` + seccomp netlink'i kapatırsa oturum fail-closed nedeniyle bağlantıları reddeder (VM ile `POC-07`'de test edilir).

## Security implications
`NETLINK_SOCK_DIAG` yalnız `UID` sınırıdır; uygulama kimliği değildir. Aynı UID içinde zararlı kod varsa hasar yalnızca SSRF ve port allowlist ile sınırlandırılabilir.

## Validation requirements
- `POC-06` (SSRF, `::ffff:127.0.0.1`, DNS rebinding), `POC-07` (multi-UID `UID 1000 vs 1001` & `hidepid=2` VM).

## Status
**PROPOSED** — `POC-06` ve `POC-07` doğrulamasını bekler.

## Supersedes
None (New Architecture V2 ADR; addresses `SEC-001` and audit §6.1).
