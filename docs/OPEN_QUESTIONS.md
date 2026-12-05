# DPIssOff — Açık Sorular (`OPEN_QUESTIONS`)

Bu belge eski V1 `OPEN_QUESTIONS.md` (arşivlendi) içindeki 15 soruyu (`OQ-01`..`OQ-15`) ve V2 mimarisinde ortaya çıkan 3 yeni soruyu (`OQ-V2-16`..`OQ-V2-18`) 6 kesin kategoriye ayırır. **MVP'yi etkilemeyen sorular implementasyon blokajı olarak gösterilmez; PoC gerektiren sorular yapay olarak kapatılmaz.**

---

## Kategorizasyon Özeti

1. **`Answered by documentation`:** V2 tasarım belgeleri tarafından yanıtlandı.
2. **`Answered by authoritative source`:** Birincil kaynaklar (`COPYING`, `systemd.exec(5)`, Chromium/Electron docs, `nf_tables_api.c`) tarafından yanıtlandı.
3. **`Requires PoC`:** Faz 1 PoC deneyleri (`POC-01`..`POC-17`) tamamlanmadan çözülemez.
4. **`Requires product decision`:** Teknik değil proje sahibi kararı gerektirir (`OQ-08`).
5. **`Deferred to future release`:** MVP (`v0.1`) kapsamı dışında olup Faz 7'ye ertelenmiştir (MVP blokajı değildir).
6. **`No longer relevant`:** V2 mimari sadeleştirmesiyle geçerliliğini yitirmiştir.

---

## Açık Sorular Tablosu

| ID | Soru Özeti | Kategori | MVP Blokajı mı? | Bağlı PoC / Görev | Açıklama / Karar |
| :--- | :--- | :--- | :---: | :--- | :--- |
| `OQ-01` | Hedef ISP'deki gerçek DPI/engelleme mekanizması nedir? | **`Requires PoC`** | Kısmi (İsteğe Bağlı Saha) | `POC-17` | Sentetik `dpi-sim` + wire segment testi `POC-17` ile MVP'de zorunludur; canlı ISP saha kontrolü izinli kullanıcı ağında ürün etkinliğini ölçer. |
| `OQ-02` | Discord bileşenlerinden hangileri `--proxy-server`'ı kullanıyor? | **`Requires PoC`** | **Evet (Discord uyumu için)** | `POC-02` | `VERIFIED BY SOURCE`: Chromium kullanır, Node core kullanmaz. Discord'un updater/alt bileşen dağılımı `POC-02` ile ölçülene kadar `UNKNOWN`. |
| `OQ-03` | Discord ses/görüntü (UDP) hedef ağda engelli mi? | **`Deferred to future release`** (`Requires PoC` saha gözlemi) | **Hayır** | `POC-02`, `T-V2-7.5` | MVP açıkça TCP-only olarak tanımlandı (`COMPAT-002`); UDP çözümü Faz 7'ye ertelendi. |
| `OQ-04` | `libnftables` (`nft_ctx`) soket ömrü `flags owner` ile uyumlu mu? | **`Deferred to future release`** | **Hayır** | `T-V2-7.1` | MVP'de `dpissoff-helper` ve `nftables` yoktur (`ADR-V2-002`). |
| `OQ-05` | Rootless `userns + netns` içinde `nft socket cgroupv2` çalışıyor mu? | **`Deferred to future release`** | **Hayır** | `T-V2-7.1` | MVP `netns` lab'ında yalnızca `tcpdump` + `dpi-sim` kullanılır; `nft socket cgroupv2` Faz 7'dedir. |
| `OQ-06` | `dpissoff-helper` erişiminde grup mu, `polkit` mi? | **`Deferred to future release`** | **Hayır** | `T-V2-7.2` | Helper Faz 7'ye ertelenmiştir. |
| `OQ-07` | Flatpak uygulamaları transient scope'a kaçıyor mu? | **`Deferred to future release`** | **Hayır** | `T-V2-7.3` | Flatpak MVP'de açıkça kapsam dışıdır (`APP_ISOLATION.md`). |
| `OQ-08` | Kesin açık kaynak lisansı ne olmalıdır? (`MIT OR Apache-2.0` vs `GPL-3.0-or-later`) | **`Requires product decision`** | **Evet (Faz 2 Freeze `G5`)** | `T-V2-0.3`, `ADR-V2-008` | `libnftables` `GPL-2.0-only` gerçeği `VERIFIED BY SOURCE` ile çözüldü; MVP netlink'e bağımlı olmadığı için nihai lisans seçimi proje sahibinin kararına kaldı. |
| `OQ-09` | `userns + netns + pasta` alternatifi uygulanabilir mi? | **`Answered by authoritative source`** (`Deferred`) | **Hayır** | — | `pasta` L4 TCP splice segment sınırlarını bozduğu için reddedildi (`TECHNICAL_RESEARCH.md`); yalnızca Future araştırma notudur. |
| `OQ-10` | Daemon IPC serileştirme formatı JSON mu `postcard` mı olmalı? | **`No longer relevant`** (MVP) / **`Deferred`** | **Hayır** | — | V2 MVP daemonsuz ve IPC'sizdir (`ARCH-003`); Faz 7'de daemon gerekirse tekrar açılır. |
| `OQ-11` | `tokio` (`current_thread`) yerine `mio` mu kullanılmalı? | **`Requires PoC`** | **Evet (Faz 1)** | `POC-13` | `tokio` `current_thread` + `max_blocking_threads(16)` V2 adayıdır (`ADR-V2-001`); RSS/FD/thread bütçesi `POC-13`'te doğrulanacaktır. |
| `OQ-12` | Discord Electron sürümünde async DNS resolver UDP/53 sızdırıyor mu? | **`Requires PoC`** | **Evet (Faz 1)** | `POC-09` | Chromium varsayılan SOCKS5'te remote DNS gönderir, ancak Discord'un kendi Electron sürümü `POC-09` ile doğrulanacaktır. |
| `OQ-13` | Arch `/usr/bin/discord` wrapper betiği mi ve `SKIP_HOST_UPDATE` nasıl davranıyor? | **`Requires PoC`** | **Evet (Faz 1)** | `POC-01` | `POC-01` ile Arch paket yapısı incelenecek ve single-instance + flag geçişi kesinleştirilecektir. |
| `OQ-14` | Kernel 7.x üzerinde unprivileged `IP_TTL` (`fake_ttl`) davranışı nedir? | **`Deferred to future release`** | **Hayır** | `T-V2-7.4` | `fake_ttl` MVP kapsamı dışındadır. |
| `OQ-15` | Hedef yargı alanında yerel hukuki sorumluluk metni nasıl olmalı? | **`Answered by documentation`** | **Hayır** | `T-V2-6.2` | Hukuki danışmanlık kapsam dışı; kullanıcı sorumluluk beyanı (`README.md`) sürdürülür. |
| `OQ-V2-16` | `hidepid=2` veya sertleştirilmiş Arch ortamlarında `NETLINK_SOCK_DIAG` kısıtlanıyor mu? | **`Requires PoC`** | **Evet (Faz 1)** | `POC-07` | Multi-UID ve `hidepid=2` ortamında `NETLINK_SOCK_DIAG` davranışı `POC-07` ile VM'de doğrulanacaktır. |
| `OQ-V2-17` | Gerçek `veth` arayüzünde `split` stratejisi `tcpdump` üzerinde birden fazla TCP segmenti üretiyor mu? | **`Requires PoC`** | **Evet (Faz 1)** | `POC-17` | `EXP-03` yalnızca loopback `recv()` gösterdi; gerçek wire segment davranışı `POC-17` ile ölçülecektir. |
| `OQ-V2-18` | `systemd --user` scope altında ana PID ölünce alt süreçler yaşarken `cgroup.events` (`populated=0`) sorunsuz okunabiliyor mu? | **`Requires PoC`** | **Evet (Faz 1)** | `POC-03` | Electron/wrapper yeniden başlatmasında erken kapanmayı önlemek için `POC-03` doğrulanacaktır. |
