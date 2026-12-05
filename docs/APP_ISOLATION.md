# DPIssOff — Uygulama İzolasyonu ve Yaşam Döngüsü (`APP_ISOLATION`)

Bu belge V2 MVP'nin gerçekten sağlayabildiği ve sağlayamadığı izolasyon garantilerini, süreç gruplandırması ile ağ yakalama arasındaki farkı ve 15 yaşam döngüsü senaryosundaki kesin davranışı tanımlar.

---

## 1. Süreç Gruplandırması vs Ağ İzolasyonu (Temel Ayrım)

> [!IMPORTANT]
> **`systemd` scope ağ izolasyonu sağlamaz (`ISO-01`, `VERIFIED BY SOURCE` / `VERIFIED BY EXPERIMENT` `EXP-04`).**  
> MVP (`v0.1`) kapsamında `systemd-run --user --scope --slice=app.slice` yalnızca hedef uygulamanın ve `fork`/`clone` ile türettiği alt süreçlerin **süreç grubunu** yönetir (toplu `stop`, kaynak izleme, süreç ağacı). Trafiğin SOCKS5 proxy'ye yönlendirilmesini yalnızca `--proxy-server` CLI flag'i sağlar; bu flag'i yok sayan her alt süreç doğrudan kernel ağına çıkar.

### 5 Garantinin MVP Durumu (`AUDIT_REMEDIATION.md` §1.1 ile Tutarlı)

| Garanti | MVP V2 Durumu | Teknik Dayanak ve PoC Kanıtı |
| :--- | :---: | :--- |
| 1. Seçilmeyen uygulamaların ağ ayarlarının değiştirilmemesi (`REQ-V2-I01`) | **SAĞLANIR** | Sistem proxy, `ALL_PROXY`/`HTTPS_PROXY` env, `/etc/resolv.conf`, firewall değişmez (`POC-05` `PASS`). *(Ancak seçilmeyen aynı-UID sürecin portu bulup proxy'ye bağlanamaması garanti edilmez; bkz. [SECURITY.md](./SECURITY.md).)* |
| 2. Seçilen uygulamanın desteklenen bağlantılarının işlenmesi (`REQ-V2-F02`, `REQ-V2-F07`) | **KOŞULLU** | Yalnız Chromium/Electron ağ yığını `--proxy-server` flag'ini kullanır (`Chromium 158` `POC-02`/`09`'da doğrulandı; canlı Discord Milestone 7'ye ertelendi). |
| 3. Diğer kullanıcıların proxy erişiminin engellenmesi (`REQ-V2-I02`) | **TASARIMDA SAĞLANIR (ALPHA ÖNCESİ ZORUNLU VM KAPISI)** | `NETLINK_SOCK_DIAG` (`idiag_uid == geteuid()`) + `/proc` fallback + fail-closed. Tek-kullanıcılı hostta (`POC-07` `PARTIAL`) çok kullanıcılı VM doğrulaması eksiktir; Alpha öncesi `TEST-V2-S02-VM` zorunludur. |
| 4. Aynı kullanıcıya ait diğer süreçlerin proxy erişiminin engellenmesi | **SAĞLANAMAZ** | Aynı UID süreçleri `/proc/net/tcp` üzerinden loopback portu keşfedip bağlanabilir (`POC-07`'de ampirik doğrulandı, `OUT OF SCOPE`). |
| 5. Seçilen uygulamanın bütün ağ trafiğinin kapsanması | **SAĞLANAMAZ** | Node.js core modülleri, harici updater ikilileri, native UDP medya ve `--proxy-server`'ı yok sayan bağlantılar kapsam dışıdır. |

---

## 2. Güvenli Başlatma, `app.slice` ve Single-Instance Tespiti

1. **Launcher Komutu (`REQ-V2-F02`, `REQ-V2-F09`):**
   - Shell (`sh -c`) kesinlikle kullanılmaz.
   - `systemd-run --user --scope --slice=app.slice --unit=dpissoff-<profile>-<8hex>.scope -- <exec> [--proxy-server=socks5://...] [--proxy-bypass-list=...] <args...>` doğrudan `argv` ile çalıştırılır.
   - `WAYLAND_DISPLAY`, `DISPLAY`, `DBUS_SESSION_BUS_ADDRESS`, `XDG_RUNTIME_DIR` korunur; `ALL_PROXY`/`HTTPS_PROXY` **asla** set edilmez.
2. **Single-Instance Tespiti (`REQ-V2-F09`):**
   - Arch paketlerinde `/usr/bin/discord` gibi hedefler symlink veya küçük launcher wrapper betiği olabilir (`ISO-01`).
   - Bu yüzden başlatma öncesi kullanıcının kendi UID'sindeki süreçler şu üç katmanla taranır:
     1. Profil `exec` yolunun `std::fs::canonicalize()` sonucu ile `/proc/<pid>/exe` karşılaştırması.
     2. `/proc/<pid>/cmdline` (`argv[0]`/`argv[1]`) ve script `exec` hedefi eşleşmesi (`T0.2` / `POC-01` bulgusuna göre ayarlanır).
     3. Profilde tanımlıysa opsiyonel `lockfile` (örn. `$XDG_CONFIG_HOME/discord/SingletonLock` symlink hedef PID/canlılık kontrolü).
   - Aktif harici örnek bulunursa **çıkış kodu `6`** ile başlatma reddedilir; çünkü önceden açılmış bağlantılar taşınamaz.

---

## 3. Uygulama Yaşam Döngüsü Senaryoları (15 Senaryo)

*Değişmez İlke:* Linux'ta kurulmuş bir TCP/UDP soketi yaratılış anında (`sk_cgrp_data` / `connect()`) bağlanır (`VERIFIED BY SOURCE`). **Önceden açılmış bağlantılar sonradan başka bir proxy'ye veya ağ mekanizmasına taşınamaz.**

| # | Senaryo | V2 MVP Davranışı | Kullanıcıya Uyarı / Çıkış |
| :-: | :--- | :--- | :--- |
| 1 | **Uygulamanın ilk başlatılması** | Ephemeral SOCKS5 açılır → runtime JSON yazılır → `systemd-run --user --scope --slice=app.slice` ile uygulama başlar. | Başarılıysa ön planda bekler veya `--detach` ile oturum ID + port yazıp döner (`0`). |
| 2 | **Uygulamanın zaten çalışıyor olması** | Single-instance taraması mevcut harici süreci tespit eder; yeni proxy/scope başlatılmaz. | **Çıkış kodu `6`:** *"Hedef uygulama zaten çalışıyor; mevcut bağlantılar taşınamaz. Kapatıp `dpissoff run` ile başlatın."* |
| 3 | **Single-instance uygulamalar (Electron/Firefox)** | İkinci kez masaüstünden açılan pencere mevcut korumalı örneğe yönlenir (iyi), ama tersi durumda sessiz kaçış olur. | Zaten çalışan korumalı DPIssOff oturumu varsa yeni `dpissoff run` yine `exit 6` ile reddedilir. |
| 4 | **Electron alt süreçleri (`renderer`/`GPU`/`zygote`/`Node`)** | Chromium `main` süreci `--proxy-server` flag'ini Chromium network service'e aktarır (`VERIFIED BY SOURCE`). Node/updater alt süreçleri flag'i yok sayabilir. | Bilinen sınır; `doctor` / belgede Node/updater kaçış olasılığı açıklanır (`POC-02`). |
| 5 | **Birden fazla eşzamanlı oturum** | Örn. `dpissoff run discord` ve `dpissoff run appB` iki bağımsız `dpissoff` süreci, iki ayrı ephemeral port çifti ve iki ayrı scope açar (`REQ-V2-F04`). | Tamamen izole; `dpissoff status` ikisini ayrı satırda gösterir. |
| 6 | **Profil çakışmaları** | Aynı `<profile>` adıyla ikinci kez `dpissoff run` çağrılırsa `sessions/*.json` + canlılık kontrolü çakışmayı yakalar. | **Çıkış kodu `6`:** *"Profil '<name>' zaten aktif (session <id>)."* |
| 7 | **Kullanıcı tarafından uygulamanın kapatılması** | `pidfd` + `cgroup.events` (`populated=0`) çıkışı algılar → dinleyici kapanır (`1 s` drain grace) → runtime JSON silinir. | `dpissoff run` temiz `0` ile çıkar; sistem normale döner (`REQ-V2-I03`). |
| 8 | **Uygulamanın çökmesi** | `cgroup.events` `populated=0` olunca (veya `pidfd` kapanıp alt süreç kalmayınca) oturum tüm portları/runtime dosyasını temizler. | Uyarı logu (`WARN`) basılır ve temiz kapatılır. |
| 9 | **DPIssOff oturumunun çökmesi** | Proxy dinleyicisi ölür; uygulama `--proxy-server` ile bağlı olduğu için **doğal fail-closed** olur (`ADR-V2-007`). Yeni akışlar `ECONNREFUSED` alır. | Bir sonraki `dpissoff status`/`run`/`stop` stale runtime JSON'unu temizler (`REQ-V2-F10`). |
| 10 | **`SIGTERM` (veya `dpissoff stop`)** | Dinleyici yeni bağlantı kabulünü durdurur, açık relay'lere `1 s` drain grace tanır, hedef uygulamaya `SIGTERM` (kalırsa `systemctl --user stop <unit>`) yollar ve JSON'u siler. | Temiz kapanış (`0`). |
| 11 | **`SIGINT` (`Ctrl+C`)** | Ön plandaki `dpissoff run` üzerinde `SIGTERM` ile aynı düzenli kapatma sekansını tetikler (`REQ-V2-F10`). | Temiz kapanış (`0` veya sinyal çıkış kodu). |
| 12 | **`SIGKILL` (`kill -9`)** | `dpissoff` temizlik kodu çalıştıramaz; kernel dinleyici portunu kapatır, hedef uygulama scope'ta yaşarsa fail-closed kalır. | Bir sonraki `dpissoff status`/`stop` PID+start-time doğrulamasıyla stale JSON'u budar ve kalan scope'u `stop` ile kapatabilir. |
| 13 | **Ağ bağlantısı kaybı** | Upstream TCP `ENETUNREACH`/`ETIMEDOUT` alır; SOCKS5 `0x04`/`0x05` döner, mevcut akışlar kopar. Yerel dinleyici ayakta kalır. | Ağ geri geldiğinde uygulamanın yeni bağlantıları yeniden çalışır. |
| 14 | **Suspend / Resume** | Uyku sırasında uzak sunucu/NAT akışları düşer; uyanınca eski soketler timeout/RST alır (`idle_timeout` temizler). Yerel loopback dinleyici etkilenmez. | Uygulama yeni bağlantı açtığında desync normal devam eder. |
| 15 | **Sistem kapanması** | `systemd` kullanıcı oturumunu sonlandırır (`SIGTERM` -> `SIGKILL`). Tüm portlar ve `$XDG_RUNTIME_DIR` tmpfs dosyaları silinir; diskte kalıcı firewall/ağ ayarı yoktur. | Sıfır kalıcı sistem izi (`REQ-V2-S01`). |

---

## 4. Bilinen Kenar Durumlar ve Desteklenmeyen Senaryolar

- **`xdg-open` / Dış Linkler:** Hedef uygulama dışından zaten açık bir tarayıcı varsa `xdg-open` D-Bus ile ona ulaşır ve tarayıcı etkilenmez. Tarayıcı hiç açık değilse ve D-Bus aktivasyonu yerine Discord'un alt süreci olarak spawn edilirse (`R-06`), `ALL_PROXY` set edilmediği için A1'de tarayıcı kendi normal bağlantısını kullanır; ancak scope içinde doğmuş olur (Faz 7 A2'de yakalanır).
- **Flatpak:** Kendi transient `app-flatpak-*` scope'unu yaratabildiği ve `--proxy-server` / sandbox dosya erişimi farklı olduğu için **MVP kapsamı dışındadır** (`DEFERRED`); kullanıcı `exec` olarak `flatpak` seçerse `doctor`/uyarı bilgilendirir.
- **AppImage:** FUSE `/tmp/.mount_*` yolu sebebiyle `/proc/<pid>/exe` karşılaştırması kırılabilir (`ISO-01`); `cmdline` eşleşmesi veya `lockfile` gerekir.
- **Wayland & X11:** `netns` izolasyonu seçilmediği için `WAYLAND_DISPLAY` ve `DISPLAY` abstract Unix soketleri bozulmadan çalışır (`VERIFIED BY SOURCE`).
