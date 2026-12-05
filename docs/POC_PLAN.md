# DPIssOff — Proof of Concept (PoC) Planı (`POC_PLAN`)

Bu belge Faz 1 kapsamında gerçekleştirilecek **17 bağımsız ve güvenli doğrulama deneyini (`POC-01`..`POC-17`)** tanımlar.

> [!IMPORTANT]
> **Mevcut Durum:** Bu aşamada **hiçbir PoC kodu yazılmamıştır ve hiçbir PoC çalıştırılmamıştır**. PoC aşaması üretim implementasyonu değildir; tüm deneyler proje dizini dışında izole geçici dizinde, localhost, mock servisler, sentetik trafik ve izinli/kontrollü laboratuvar ortamlarında yürütülecektir.

---

## PoC Kataloğu (`POC-01`..`POC-17`)

### `POC-01` — Rootless Launcher Davranışı ve Arch Discord Wrapper İncelemesi
- **PoC ID:** `POC-01`
- **Doğrulanacak hipotez:** `systemd-run --user --scope --slice=app.slice --unit=...` root olmadan tutarlı 5 seviyeli cgroup üretir; Arch `/usr/bin/discord` ikilisi/betiği `--proxy-server` argümanlarını iç Electron binary'sine iletir ve `canonicalize`/lockfile ile çalışan örnek tespit edilir.
- **İlgili requirement:** `REQ-V2-F02`, `REQ-V2-F09`
- **İlgili audit finding:** `ISO-001`
- **Gerekli ortam:** Arch Linux `x86_64` masaüstü (`systemd --user`, `cgroup v2`), geçici test ikilisi ve (kuruluysa) `/usr/bin/discord` salt-okunur incelemesi (`file`/`head`).
- **Gerekli yetkiler:** Yetkisiz kullanıcı (`UID=1000`).
- **Test metodolojisi:** Geçici sentetik alt süreçler + `systemd-run --user --scope --slice=app.slice` çağrısı ile `/proc/<pid>/cgroup` yolu incelenir; `/usr/bin/discord` wrapper/ELF yapısı okunur; çalışan örnekte `/proc/*/exe`, `cmdline` ve `SingletonLock` eşleşmesi denenir.
- **Beklenen sonuç:** Cgroup yolu her zaman `user.slice/.../app.slice/dpissoff-*.scope` altında doğar; argüman geçişi shell olmadan çalışır.
- **PASS kriteri:** Tüm alt süreçler aynı scope'ta doğar; `canonicalize`+`cmdline`/lockfile mevcut çalışan örneği %100 yakalar.
- **FAIL kriteri:** Wrapper betik argümanları yutarsa veya `systemd --user` scope açmazsa.
- **Başarısızlık halinde alınacak mimari karar:** Wrapper argüman yutuyorsa profil şemasına doğrudan iç ELF ikili yolu veya `--` argüman kuralları zorunlu kılınır; `systemd --user` yoksa doğrudan alt süreç fallback gereksinimi `ADR-V2-003`'te yeniden değerlendirilir.

### `POC-02` — Uygulamaya Özel Proxy Yapılandırması ve Discord Ağ Yığını Dağılımı
- **PoC ID:** `POC-02`
- **Doğrulanacak hipotez:** Chromium/Electron `--proxy-server=socks5://127.0.0.1:<port>` ile açıldığında HTTPS/WSS istekleri SOCKS5'e düşer; ancak Node.js core modülleri veya native UDP modülleri kaçabilir (`OQ-02`).
- **İlgili requirement:** `REQ-V2-F02`, `REQ-V2-I01`
- **İlgili audit finding:** `ISO-001`, `COMPAT-002`
- **Gerekli ortam:** İzole test SOCKS5 dinleyicisi (yalnız domain/port sayacı kaydeder, payload kaydetmez) + Electron/Chromium test uygulaması (ve izinli Discord oturumu).
- **Gerekli yetkiler:** Yetkisiz kullanıcı.
- **Test metodolojisi:** Hedef uygulama yalnız `--proxy-server` ile başlatılır (env proxy yok); `ss -tunp` ve dinleyici sayaçlarıyla hangi bağlantıların SOCKS5'e girdiği, hangilerinin doğrudan çıktığı gözlemlenir.
- **Beklenen sonuç:** Chromium HTTPS/WSS SOCKS5'ten geçer; Node updater/UDP ses varsa doğrudan çıkış olarak gözlemlenir.
- **PASS kriteri:** Chromium trafiği proxy'ye girer ve `DISCORD_COMPATIBILITY.md` tablosu gerçek ölçüme göre güncellenir.
- **FAIL kriteri:** Discord çekirdek giriş/Gateway bileşenleri dahi `--proxy-server`'ı yok sayarsa.
- **Başarısızlık halinde alınacak mimari karar:** MVP için Discord birincil uygulanabilir hedef olmaktan çıkarılır ve Faz 7 `A2` transparent yakalama önceliklendirilir.

### `POC-03` — Oturum Kaynaklarının Yaşam Döngüsü (`pidfd` + `cgroup.events`)
- **PoC ID:** `POC-03`
- **Doğrulanacak hipotez:** Ana PID ölse bile arka planda yaşayan alt süreç (veya kendi kendini yeniden başlatan Electron) varken `cgroup.events` (`populated=1`) oturumu hayatta tutar; son süreç çıkınca `populated=0` tetiklenir ve `pidfd` PID reuse'a karşı güvenlidir.
- **İlgili requirement:** `REQ-V2-F09`, `REQ-V2-I03`
- **İlgili audit finding:** `ISO-001`, `REL-001`
- **Gerekli ortam:** Arch Linux `systemd --user` + `cgroup v2`, Python/Rust geçici test harness'i (fork edip ana PID'i hemen çıkan sentetik test ikilisi).
- **Gerekli yetkiler:** Yetkisiz kullanıcı.
- **Test metodolojisi:** `pidfd_open(2)` ve scope `cgroup.events` (`inotify`) birlikte izlenir; ana süreç alt süreç bırakıp çıkar, ardından alt süreç sonlandırılır.
- **Beklenen sonuç:** `pidfd` ana PID çıkışını görse bile `cgroup.events` `populated=0` olana kadar proxy dinleyicisi kapanmaz.
- **PASS kriteri:** Alt süreç yaşarken proxy açık kalır; alt süreç çıkınca `≤ 500 ms` içinde temizlenir.
- **FAIL kriteri:** Kullanıcı cgroup dizini `cgroup.events` okunamaz veya `inotify` tetiklenmezse.
- **Başarısızlık halinde alınacak mimari karar:** `systemd` `UnitRemoved` veya hafif `/sys/fs/cgroup/.../cgroup.procs` polling fallback'i `ADR-V2-003`'e eklenir.

### `POC-04` — Birden Fazla Bağımsız Eşzamanlı Oturum
- **PoC ID:** `POC-04`
- **Doğrulanacak hipotez:** İki paralel oturum (`profilA` `tlsrec:1+sni` ve `profilB` `split:2`) kendi `:0` ephemeral port çiftleriyle çakışmadan ve politikaları karıştırmadan çalışır.
- **İlgili requirement:** `REQ-V2-F03`, `REQ-V2-F04`
- **İlgili audit finding:** `ARCH-001`
- **Gerekli ortam:** Localhost mock TLS sunucusu ve iki paralel geçici proxy/istemci örneği.
- **Gerekli yetkiler:** Yetkisiz kullanıcı.
- **Test metodolojisi:** İki oturum farklı `domains` ve stratejilerle paralel başlatılır, aynı hedef localhost portuna istek atılır ve runtime `sessions/*.json` dosyaları kontrol edilir.
- **Beklenen sonuç:** Her oturum yalnız kendi profilinin stratejisini ve domain listesini uygular.
- **PASS kriteri:** Sıfır port/dosya çakışması ve %100 politika ayrımı.
- **FAIL kriteri:** Runtime meta veri kilidi veya port paylaşımında yarış gözlenirse.
- **Başarısızlık halinde alınacak mimari karar:** Oturum ID üretimi ve atomik dosya kilidi (`flock`/temp-rename) zorunlu revize edilir.

### `POC-05` — Seçilmeyen Uygulamaların Etkilenmemesi
- **PoC ID:** `POC-05`
- **Doğrulanacak hipotez:** `dpissoff` oturumu açıkken aynı hosttaki seçilmeyen bir istemcinin (`curl` / ayrı Chromium profili) ağ bağlantıları paket düzeyinde tamamen dokunulmaz kalır.
- **İlgili requirement:** `REQ-V2-I01`
- **İlgili audit finding:** `ISO-001`, `SEC-001`
- **Gerekli ortam:** `unshare --user --map-root-user --net` 3'lü `netns` lab (veya VM) + `tcpdump`.
- **Gerekli yetkiler:** Yetkisiz kullanıcı (`userns` açık host).
- **Test metodolojisi:** Bir oturum `sim-app` ile çalışırken eşzamanlı `sim-unselected` aynı yerel TLS sunucusuna bağlanır; `pcap` çıktısı baseline ile karşılaştırılır.
- **Beklenen sonuç:** `sim-unselected` akışı baseline ile birebir özdeştir.
- **PASS kriteri:** Segment sayısı, uzunlukları, TCP options ve `ClientHello` SHA-256 baseline ile %100 aynı.
- **FAIL kriteri:** Herhangi bir env sızıntısı veya yanlış yönlendirme gözlenirse.
- **Başarısızlık halinde alınacak mimari karar:** Ortam temizleme (`env_clear` / whitelist) güçlendirilir.

### `POC-06` — Yerel Proxy SSRF ve DNS Rebinding Koruması
- **PoC ID:** `POC-06`
- **Doğrulanacak hipotez:** Pre/post-DNS filtresi `127.0.0.1`, `::1`, `169.254.169.254`, RFC1918, `::ffff:127.0.0.1` ve izin verilmeyen portları (örn. `22`) ile DNS rebinding'i (`TTL=0` ilk yanıt public, ikinci yanıt `127.0.0.1`) kesin reddeder.
- **İlgili requirement:** `REQ-V2-S03`
- **İlgili audit finding:** `SEC-001`
- **Gerekli ortam:** Localhost mock DNS (rebinding simülatörü) ve localhost hedef port dinleyicisi.
- **Gerekli yetkiler:** Yetkisiz kullanıcı.
- **Test metodolojisi:** SOCKS5 `CONNECT` ile doğrudan özel IP'ler, `::ffff:7f00:1`, port `22` ve rebinding domain'i gönderilir.
- **Beklenen sonuç:** Tüm yasaklı hedefler SOCKS5 `0x02` ile reddedilir; hedef porta TCP `SYN` gitmez.
- **PASS kriteri:** %100 reddetme ve sıfır yerel bağlantı.
- **FAIL kriteri:** Herhangi bir IPv4-mapped formatı veya ikinci çözümleme atlatması gerçekleşirse.
- **Başarısızlık halinde alınacak mimari karar:** `IpAddr::to_canonical()` zorunlu kullanımı ve tek-IP `connect()` katılaştırılır.

### `POC-07` — Aynı UID ve Farklı UID Davranışları (`NETLINK_SOCK_DIAG` Çoklu Kullanıcı)
- **PoC ID:** `POC-07`
- **Doğrulanacak hipotez:** `NETLINK_SOCK_DIAG` (`EXP-01`'in devamı) farklı bir kullanıcının (`UID 1001`) `UID 1000` loopback dinleyicisine açtığı sokette `idiag_uid == 1001` döndürür ve reddedilir; aynı UID (`1000`) geçer; `hidepid=2` ortamında netlink vs `/proc/net/tcp` davranışı gözlemlenir.
- **İlgili requirement:** `REQ-V2-S02`, `REQ-V2-I02`
- **İlgili audit finding:** `SEC-001`
- **Gerekli ortam:** İki yerel kullanıcı (`UID 1000` ve `UID 1001`) içeren izole QEMU/Arch VM (ve `hidepid=2` testi).
- **Gerekli yetkiler:** Yalnız VM test ortamı içinde iki ayrı test kullanıcısı.
- **Test metodolojisi:** `UID 1000` loopback `:0` dinleyicisi açar; `UID 1001` bağlanmayı dener; sunucu `NETLINK_SOCK_DIAG` ve `/proc/net/tcp` yanıtlarını kaydeder.
- **Beklenen sonuç:** `UID 1001` soketi `idiag_uid=1001 != 1000` ile yakalanıp reddedilir.
- **PASS kriteri:** `UID 1001` bağlantıları %100 fail-closed düşürülür; `hidepid=2` altında bile netlink çalışır.
- **FAIL kriteri:** Kernel politikası (seccomp/LSM) netlink'i ve `/proc/net/tcp`'yi engellerse fail-closed davranışı doğrulanır, ancak kullanıcı ortamında proxy çalışamaz.
- **Başarısızlık halinde alınacak mimari karar:** Eğer `NETLINK_SOCK_DIAG` hedef Arch kurulumlarında engellenirse HTTP CONNECT proxy (`user:pass` destekli) alternatifi `ADR-V2-005`'te devreye alınır.

### `POC-08` — IPv4 ve IPv6 Çift Yığın (Dual-Stack) Eşdeğerliği
- **PoC ID:** `POC-08`
- **Doğrulanacak hipotez:** `127.0.0.1:0` ve `[::1]:0` dinleyicileri SOCKS5 `ATYP 0x01`, `0x03`, `0x04` ve `NETLINK_SOCK_DIAG` (`AF_INET` + `AF_INET6`) ile eşdeğer çalışır; IPv6 kapalı hostlarda zarif düşüş sağlanır.
- **İlgili requirement:** `REQ-V2-F05`
- **İlgili audit finding:** `ARCH-001`, `SEC-001`
- **Gerekli ortam:** IPv6 aktif `netns` lab ve IPv6 devre dışı (`disable_ipv6=1`) lab.
- **Gerekli yetkiler:** Yetkisiz kullanıcı (`userns`).
- **Test metodolojisi:** IPv4-only, IPv6-only ve dual-stack hedeflere SOCKS5 istekleri atılır.
- **Beklenen sonuç:** İki ailede de `sock_diag` UID eşleşir ve upstream bağlantı kurulur.
- **PASS kriteri:** Hem `10.200.x` hem `fd00:x` üzerinden handshake ve `tlsrec` geçer; IPv6 kapalıyken IPv4 oturumu çökmeden başlar.
- **FAIL kriteri:** IPv6 `::1` bind hatası tüm oturumu düşürürse veya `AF_INET6` `sock_diag` başarısız olursa.
- **Başarısızlık halinde alınacak mimari karar:** `enable_ipv6 = "auto"` graceful fallback eklenir.

### `POC-09` — DNS Davranışı ve Chromium Async DNS (`OQ-12`)
- **PoC ID:** `POC-09`
- **Doğrulanacak hipotez:** Chromium/Electron `--proxy-server=socks5://...` ile çalışırken DNS sorgusunu yerel UDP/53'e değil SOCKS5 `ATYP 0x03` hostname olarak proxy'ye gönderir (`getaddrinfo` ile çözülür).
- **İlgili requirement:** `REQ-V2-F08`
- **İlgili audit finding:** `ISO-001`
- **Gerekli ortam:** Localhost SOCKS5 dinleyicisi + UDP/53 izleyen `netns` `tcpdump` + Electron/Chromium testi.
- **Gerekli yetkiler:** Yetkisiz kullanıcı (`userns`).
- **Test metodolojisi:** `--proxy-server` ile Chromium açılıp `ATYP 0x03` vs `ATYP 0x01` dağılımı ve yerel UDP/53 trafiği izlenir.
- **Beklenen sonuç:** Hostname `ATYP 0x03` ile gelir, yerel UDP/53 sızıntısı olmaz.
- **PASS kriteri:** Tüm Chromium domain istekleri `ATYP 0x03` olarak gözlenir.
- **FAIL kriteri:** Chromium built-in async DNS UDP/53 sızdırırsa (`OQ-12`).
- **Başarısızlık halinde alınacak mimari karar:** Başlatıcı flag'lerine `--host-resolver-rules` veya ilgili Chromium DNS politikası değerlendirmesi eklenir.

### `POC-10` — TCP Half-Close (`SHUT_WR`) Davranışı
- **PoC ID:** `POC-10`
- **Doğrulanacak hipotez:** İstemci `shutdown(Write)` gönderdikten sonra sunucunun son yanıtını alıp `half_close_timeout = 30s` içinde FD'yi kapatmadan veri kaybı yaşanmaz; takılan yarı-açık bağlantılar 30s'de temizlenir.
- **İlgili requirement:** `REQ-V2-F07`, `REQ-V2-S06`
- **İlgili audit finding:** `PROTO-001`
- **Gerekli ortam:** Localhost TCP mock sunucu ve istemci (biri erken `SHUT_WR` yapar, diğeri yanıtı geciktirir veya hiç `FIN` atmaz).
- **Gerekli yetkiler:** Yetkisiz kullanıcı.
- **Test metodolojisi:** (a) İstemci `FIN` atar, sunucu 200 ms sonra 4 KiB yanıt gönderip `FIN` atar; (b) Sunucu hiç `FIN` atmaz, `half_close_timeout` ölçülür.
- **Beklenen sonuç:** (a) Tüm 4 KiB eksiksiz iletilir; (b) `30 s` sonunda FD serbest kalır.
- **PASS kriteri:** Veri kaybı `0`; asılı yarı-açık FD `0`.
- **FAIL kriteri:** `copy_bidirectional` iki yönü de erken kapatırsa veya sonsuza kadar asılı kalırsa.
- **Başarısızlık halinde alınacak mimari karar:** `tokio::io::split` ile özel yarı-açık zamanlayıcılı çift yönlü pompa yazılır.

### `POC-11` — Server-Speaks-First Anlık Passthrough
- **PoC ID:** `POC-11`
- **Doğrulanacak hipotez:** Upstream bağlanır bağlanmaz sunucu banner gönderirse (SSH/SMTP benzeri), `tokio::select!` ilk `initial_peek_timeout` (`2 s`) dolmadan banner'ı istemciye geçirip fail-open relay'e geçer.
- **İlgili requirement:** `REQ-V2-F07`
- **İlgili audit finding:** `PROTO-001`
- **Gerekli ortam:** Localhost TCP mock sunucu (connect sonrası anında `"220 BANNER\r\n"` gönderen).
- **Gerekli yetkiler:** Yetkisiz kullanıcı.
- **Test metodolojisi:** İstemci SOCKS5 `CONNECT` sonrası hiçbir byte göndermeden bekler; sunucudan gelen banner'ın istemciye ulaşma süresi ölçülür.
- **Beklenen sonuç:** Banner `2 s` beklemeden anında istemciye ulaşır.
- **PASS kriteri:** İlk byte gecikmesi `< 50 ms`.
- **FAIL kriteri:** `2000 ms` timeout beklenirse.
- **Başarısızlık halinde alınacak mimari karar:** `executor` el sıkışma okuma döngüsü tasarım hatası olarak düzeltilir.

### `POC-12` — Bağlantı Zaman Aşımları (6 Timeout Doğrulaması)
- **PoC ID:** `POC-12`
- **Doğrulanacak hipotez:** Yavaş/sessiz SOCKS5 istemcisi (`5s`), yavaş DNS (`5s`), kara delik upstream IP (`10s`), boş TCP istemcisi (`2s` fail-open) ve uzun süre hareketsiz relay (`idle_timeout`) beklenildiği gibi temiz sonlanır.
- **İlgili requirement:** `REQ-V2-S06`, `REQ-V2-F07`
- **İlgili audit finding:** `PROTO-001`, `PERF-001`
- **Gerekli ortam:** Localhost mock blackhole / tarpit dinleyicileri (kısa test eşikleriyle ölçeklenmiş).
- **Gerekli yetkiler:** Yetkisiz kullanıcı.
- **Test metodolojisi:** Her 5 timeout senaryosu (plus `POC-10` half-close) ayrı ayrı tetiklenir ve `/proc/<pid>/fd` sayısı başlangıç/bitişte ölçülür.
- **Beklenen sonuç:** Timeout sonrası bağlantı ve FD sızıntısız kapanır; yalnız `initial_peek_timeout` fail-open relay'e geçer.
- **PASS kriteri:** Tüm soket FD'leri kapanıştan sonra başlangıç sayısına döner.
- **FAIL kriteri:** FD sızıntısı veya `spawn_blocking` DNS görevinin takılı kalması.
- **Başarısızlık halinde alınacak mimari karar:** DNS bloklama görevi `Semaphore` ve timeout sonrası kaynak bırakma davranışı sıkılaştırılır.

### `POC-13` — Kaynak Limitleri, Tokio `max_blocking_threads` ve RSS/FD Bütçesi (`OQ-11`)
- **PoC ID:** `POC-13`
- **Doğrulanacak hipotez:** `tokio` `current_thread` + `max_blocking_threads(16)` + `Semaphore(16)` + `max_handshakes=64` + relay öncesi `16 KiB` `drop()` ile `256` ve `1024` bağlantıda FD, thread ve RAM bütçeleri ([ARCHITECTURE.md](./ARCHITECTURE.md) §4) tutar.
- **İlgili requirement:** `REQ-V2-S06`
- **İlgili audit finding:** `PERF-001`
- **Gerekli ortam:** Localhost yük üreteci + düşük `ulimit -n` (örn. `512`) testi.
- **Gerekli yetkiler:** Yetkisiz kullanıcı.
- **Test metodolojisi:** `256` ve `1024` eşzamanlı bağlantı açılır; ayrıca `ulimit -n 512` ile `RLIMIT_NOFILE` clamp testi ve yoğun paralel DNS yükü altında thread sayısı (`/proc/<pid>/status`) ölçülür.
- **Beklenen sonuç:** Thread sayısı `≤ 20`, RSS bütçe altında, düşük `ulimit -n`'de `EMFILE` çökmesi yok.
- **PASS kriteri:** `Threads ≤ 20`, `256` bağlantıda `VmHWM ≤ 35 MiB`, `1024` bağlantıda `≤ 64 MiB` ve `EMFILE` sıfır.
- **FAIL kriteri:** `tokio` bellek/RSS bütçeyi aşarsa (`OQ-11`).
- **Başarısızlık halinde alınacak mimari karar:** `copy_bidirectional_with_sizes(4096, 4096)` veya `mio` tabanlı döngü değerlendirilir (`ADR-V2-001`).

### `POC-14` — Düzenli Kapatma (`SIGTERM`, `SIGINT`, `dpissoff stop`)
- **PoC ID:** `POC-14`
- **Doğrulanacak hipotez:** `SIGTERM`, `SIGINT` ve `dpissoff stop` akışında yeni bağlantılar reddedilir, açık bağlantılara `1 s` grace tanınır, scope durdurulur ve runtime JSON silinir.
- **İlgili requirement:** `REQ-V2-F10`, `REQ-V2-I03`
- **İlgili audit finding:** `REL-001`
- **Gerekli ortam:** `systemd --user` altında sahte uygulama scope'u + aktif localhost TCP akışları.
- **Gerekli yetkiler:** Yetkisiz kullanıcı.
- **Test metodolojisi:** `dpissoff run` arka planda veya ön planda çalışırken `SIGINT`, `SIGTERM` ve `stop` gönderilir.
- **Beklenen sonuç:** `≤ 1.5 s` içinde scope, dinleyici ve `$XDG_RUNTIME_DIR/dpissoff/sessions/<id>.json` temizlenir.
- **PASS kriteri:** Kalan yetim süreç veya dosya yok; sonraki yeni bağlantı doğrudan normale döner.
- **FAIL kriteri:** Uzun ömürlü WebSocket grace süresini bloklarsa.
- **Başarısızlık halinde alınacak mimari karar:** Grace süresi dolumunda `AbortHandle` + `systemctl --user stop` zorunlu sonlandırma eklenir.

### `POC-15` — Beklenmedik Sonlanma (`SIGKILL`, Uygulama Çökmesi, Stale Budama)
- **PoC ID:** `POC-15`
- **Doğrulanacak hipotez:** `dpissoff` `SIGKILL` ile ölse bile runtime JSON'daki `dpissoff_pid` + `start_time` kontrolü bir sonraki `status`/`stop` çağrısında stale kaydı güvenle temizler ve PID reuse olsa bile alakasız sürece sinyal atmaz.
- **İlgili requirement:** `REQ-V2-F10`, `REQ-V2-I03`
- **İlgili audit finding:** `REL-001`, `ISO-001`
- **Gerekli ortam:** `systemd --user` + yapay stale JSON (başka canlı sürecin PID'i ama farklı `start_time` yazılmış senaryo).
- **Gerekli yetkiler:** Yetkisiz kullanıcı.
- **Test metodolojisi:** `kill -9` ve sahte PID-reuse JSON dosyası sonrası `dpissoff status` / `stop` çalıştırılır.
- **Beklenen sonuç:** Stale dosya temizlenir; farklı `start_time`'a sahip canlı sürece asla dokunulmaz.
- **PASS kriteri:** Stale kayıt silinir, masum süreç hayatta kalır (`0` yanlış sinyal).
- **FAIL kriteri:** Start-time okuma hatasında yanlışlıkla PID sinyallenirse.
- **Başarısızlık halinde alınacak mimari karar:** `pidfd` / `start_time` doğrulaması geçemeyen her durumda sinyal göndermeme (fail-safe) zorunlu tutulur.

### `POC-16` — Protokol Ayrıştırma (`TLS`/`HTTP`/`SOCKS5`) ve Fail-Open Relay
- **PoC ID:** `POC-16`
- **Doğrulanacak hipotez:** `tlsrec` geçerli `ClientHello` SNI orta noktasından `RFC 8446 §5.1` uyumlu 2 `TLSPlaintext` kaydı üretir (gerçek `openssl s_server` tarafından kabul edilir); bozuk/bilinmeyen payload'lar (`SSH`, rastgele bayt, `>16 KiB` parçalı header) 1 byte bile bozulmadan fail-open geçer.
- **İlgili requirement:** `REQ-V2-F06`, `REQ-V2-F07`
- **İlgili audit finding:** `PROTO-001`, `REL-001`
- **Gerekli ortam:** Localhost `openssl s_server` (TLS 1.2 & 1.3) + ham echo sunucusu.
- **Gerekli yetkiler:** Yetkisiz kullanıcı.
- **Test metodolojisi:** Geçerli TLS 1.2/1.3, ECH mock, HTTP/1.1, SSH ve bozuk byte dizileri proxy'den geçirilir.
- **Beklenen sonuç:** `openssl s_server` `tlsrec` ile bölünmüş `ClientHello`'yu hatasız tamamlar; bozuk akışlarda byte-exact echo alınır.
- **PASS kriteri:** TLS el sıkışma %100 başarılı; TLS dışı veride SHA-256 özeti %100 korunur.
- **FAIL kriteri:** `tlsrec` başlık uzunluk hesabı veya padding/legacy version hatasıyla TLS el sıkışmayı bozarsa.
- **Başarısızlık halinde alınacak mimari karar:** `tlsrec` sadece handshake frame uzunluğunu koruyacak biçimde revize edilir.

### `POC-17` — Kontrollü Yerel Ağ Gözlemleri (`veth` + `tcpdump` Wire Segment & `dpi-sim`)
- **PoC ID:** `POC-17`
- **Doğrulanacak hipotez:** `EXP-03`'ün ölçemediği gerçek wire TCP segment sınırları `veth` üzerinde `tcpdump` ile gözlenir: `tlsrec` her koşulda birden fazla TLS record üretir; `split` + `TCP_NODELAY=1` + küçük flush/gecikme `veth` üzerinde 2 TCP segmenti üretip üretmediğini doğrular (`stateless` DPI simülasyonu karşısında). *(Opsiyonel izinli kullanıcı ağında `OQ-01`/`OQ-03` kontrolü de bu metodolojiyle ayrıştırılabilir.)*
- **İlgili requirement:** `REQ-V2-F07`, `REQ-V2-I01`
- **İlgili audit finding:** `PROTO-001`, `COMPAT-002`
- **Gerekli ortam:** `unshare --user --map-root-user --net` 3'lü `netns` lab (`veth-cr`, `veth-rs`), `tcpdump`, `openssl s_server`, basit `stateless` DPI simülatörü.
- **Gerekli yetkiler:** Yetkisiz kullanıcı (`userns` açık host; GSO/TSO kapalı veya varsayılan `veth`).
- **Test metodolojisi:** `ns-router` üzerinde `tcpdump` yakalarken (a) `tlsrec`, (b) `split` (`0 ms`, `2 ms` gecikme), (c) `tlsrec+split` çalıştırılır ve paket sayıları ile `dpi-sim` RST davranışı ölçülür.
- **Beklenen sonuç:** `tlsrec` `tcpdump` payload'unda 2 record gösterir; `split`'in wire segment üretme oranı/gecikme ihtiyacı ölçülür.
- **PASS kriteri:** En az bir MVP stratejisi (`tlsrec` veya `tlsrec+split`) `stateless` simülatörü %100 aşar ve wire davranışı sayısal olarak kaydedilir.
- **FAIL kriteri:** `veth` kernel birleştirmesi yüzünden `split` tek segmentte birleşiyorsa ve `tlsrec` de yetersiz kalıyorsa.
- **Başarısızlık halinde alınacak mimari karar:** `split` stratejisi tek başına güvenilir sayılmaz, `tlsrec` varsayılan birincil strateji yapılır; gerekirse gecikme parametresi (`split:N+delay`) veya Faz 7 `disorder`/`NFQUEUE` değerlendirilir.
