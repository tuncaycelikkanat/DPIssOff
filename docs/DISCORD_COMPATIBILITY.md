# DPIssOff — Discord Uyumluluk Sözleşmesi (`DISCORD_COMPATIBILITY`)

Bu belge Discord Linux masaüstü istemcisini birincil kullanım senaryosu olarak değerlendirir; ancak TCP/SOCKS5 desteğini tam Discord uyumluluğuyla eşitlemez ve doğrulanmamış hiçbir özelliği desteklenmiş gibi sunmaz (`COMPAT-002`).

---

## 1. İzin Verilen Uyumluluk Statüleri

| Statü | Anlam |
| :--- | :--- |
| **`VERIFIED SUPPORTED`** | Yalnızca kontrollü deney/PoC çıktısıyla kanıtlanmış davranışlar *(yalnızca yerel HTTP üzerinde gerçek `Chromium 158` `--proxy-server=socks5://...` + `ATYP 0x03` delegasyonu `POC-02`/`09`'da doğrulandı; Discord istemcisi henüz **`UNKNOWN`**'dır)*. |
| **`EXPECTED SUPPORTED`** | Chromium/Electron resmi belgelerine dayanarak MVP `--proxy-server` ile çalışması beklenen TCP bileşeni. |
| **`PARTIALLY SUPPORTED`** | Yalnızca belirli alt bileşeni veya koşulu (ör. ISP UDP engeli yoksa) çalışır; tam garanti verilmez. |
| **`NOT SUPPORTED`** | Mimari olarak MVP (`v0.1`) tarafından ele alınmaz veya engelli ağda çalışmaz. |
| **`UNKNOWN`** | Kapalı kaynaklı istemci veya canlı ISP davranışı ölçülmediği için bilinmiyor (`POC-01`, `POC-02`, `POC-09`, `POC-17` bekler). |

---

## 2. Discord'un Üç Farklı Ağ Yığını

Kapalı kaynaklı Discord Linux masaüstü istemcisi tek bir ağ kütüphanesi kullanmaz:
1. **Chromium Network Stack (`network.mojom`):** Pencere arayüzü, webview, REST ve WebSocket bağlantılarında kullanılır. `--proxy-server=socks5://...` bayrağını onurlandırır, remote DNS gönderir ve HTTP/3 QUIC'i kapatır (`VERIFIED BY SOURCE` — Chromium `net/docs/proxy.md`).
2. **Node.js Çekirdek Modülleri (`http`, `https`, `net`) / Harici İkililer:** Electron resmi belgelerine göre Node.js çekirdek ağ modülleri `--proxy-server` flag'ini **kullanmaz** (`VERIFIED BY SOURCE` — Electron `net` docs). Discord'un host/module updater mekanizmasının Electron `net` mi yoksa Node `https` mi kullandığı henüz **`UNKNOWN`**'dır (`POC-02`).
3. **Native C++ Medya Modülü (Voice / Video):** Sesli görüşme, görüntülü görüşme ve ekran paylaşımı medyası Chromium WebRTC yerine native UDP soketleri (`STUN`/`DTLS-SRTP`/`RTP`) kullanır (`ASSUMPTION`). `--force-webrtc-ip-handling-policy` native modülü zorlamaz; SOCKS5 `CONNECT` UDP taşımaz.

---

## 3. Özellik Bazlı Discord Uyumluluk Tablosu (11 Özellik)

| # | Discord Özelliği | Protokol / Beklenen Yığın | MVP V2 Statüsü | Kanıt Statüsü | Sınır ve Not |
| :-: | :--- | :--- | :---: | :---: | :--- |
| 1 | **Login** | HTTPS (TLS + Captcha webview, Chromium) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | ISP DNS zehirlemesi yoksa ve `tlsrec`/`split` ISP DPI'ını aşıyorsa (`POC-02`, `POC-17`). |
| 2 | **REST API** | HTTPS (`discord.com:443`, Chromium) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | `--proxy-server` HTTP/3 QUIC'i devre dışı bırakır (`VERIFIED BY SOURCE`). |
| 3 | **WebSocket** | WSS (`443`, Chromium) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | Uzun ömürlü bağlantı; `dpissoff` oturumu çökerse kopar (doğal fail-closed). |
| 4 | **Gateway** | WSS (`gateway.discord.gg:443`, Chromium) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | İlk ClientHello desync sonrası normal relay edilir. |
| 5 | **Text messaging** | REST + Gateway WSS (TCP 443) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | Stream desync ISP'de yeterliyse çalışır. |
| 6 | **CDN** | HTTPS (`cdn.discordapp.com`, `media.discordapp.net`) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | `domains` eşleşmesiyle açılır; büyük akışlarda hız oranı `TEST-V2-P03` ile ölçülecektir. |
| 7 | **File transfers** | HTTPS upload/download (`443`) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | `mss` varsayılan kapalı olduğu için kalıcı throughput düşüşü yoktur (`PROTO-001`). |
| 8 | **Voice calls** | Voice WS (TCP 443) + UDP (`STUN`/`RTP`/`DTLS-SRTP`) | **`PARTIALLY SUPPORTED`** (engelli ağda **`NOT SUPPORTED`**) | `UNKNOWN` | TCP proxy UDP sesi işlemez. ISP UDP'yi engellemiyorsa çalışır; engelliyorsa MVP çözemez (`COMPAT-002`). |
| 9 | **Video calls** | UDP (`SRTP`/`RTP`) + kontrol WS | **`PARTIALLY SUPPORTED`** (engelli ağda **`NOT SUPPORTED`**) | `UNKNOWN` | Native medya UDP akışı doğrudan kernelden gider. |
| 10 | **Screen sharing** | Yüksek bant genişlikli UDP + kontrol WS | **`PARTIALLY SUPPORTED`** (engelli ağda **`NOT SUPPORTED`**) | `UNKNOWN` | Native medya UDP akışı proxy'ye girmez. |
| 11 | **Updates (Host/Module)** | HTTPS (`discord.com`) | **`UNKNOWN`** | `UNKNOWN` | Electron `net` kullanıyorsa proxy'ye girer; Node `https` kullanıyorsa kaçar (`POC-02`). Arch'ta `SKIP_HOST_UPDATE` da `POC-01`'de kontrol edilir. |

*Ek Not (Arch Paketi, DNS & Milestone 7 Ertelemesi):* Gerçek `Chromium 158` ile `--proxy-server=socks5://...` ve `ATYP 0x03` remote DNS davranışı yerel mock HTTP üzerinde doğrulanmıştır (`POC-02`/`POC-09` `PARTIAL`). Ancak `/usr/bin/discord` sistemde kurulu olmadığı için gerçek Arch wrapper betiği (`POC-01`), Discord Electron/Node/updater dağılımı (`POC-02`) ve Discord Electron async DNS (`POC-09`) kontrolleri **`DEFER TO APPLICATION INTEGRATION` (Milestone 7)** kararıyla ertelenmiştir; canlı Discord veya gerçek ISP DPI etkinliği doğrulanmış ürün özelliği olarak sunulmaz.

---

## 4. MVP Teslim Kriteri ve Dürüst İletişim Kuralı

1. **MVP Çekirdek Geliştirmesinden Ayrım:** Kapalı kaynaklı Discord istemcisinin iç updater veya Node.js modül davranışı Phase 2 Architecture Freeze veya Milestone 1–6 çekirdek geliştirmesini **bloke etmez** (`DEFER TO APPLICATION INTEGRATION` → Milestone 7). Ancak Release (`v0.1`) öncesinde Milestone 7'de test edilip bu belgedeki sınırlar netleştirilir.
2. **İddia Yasağı:** Milestone 7'deki canlı uygulama ve saha gözlemleri tamamlanmadan `README.md`, release notları veya belgelerde *"Discord tam desteklenir"*, *"Discord sesli görüşme çalışır"* veya *"Gerçek ISS DPI engellerini kesin aşar"* ifadeleri **kesinlikle kullanılmaz**. Kullanıcıya açıkça *"MVP TCP/TLS odaklıdır; UDP ses/görüntü ve `--proxy-server`'ı yok sayan alt süreç trafiğini kapsamaz"* bilgisi verilir.
3. **UDP / Faz 7 Yönlendirmesi:** Eğer `POC-02`/`POC-17` hedef ortamda UDP ses engeli gösterirse, UDP desteği erken `v0.1` yaması olarak değil Faz 7 (`A3` / `NFQUEUE`) tasarım kararı olarak değerlendirilir.
