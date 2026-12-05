# DPIssOff — PoC Test Ortamı ve Kısıtları (`ENVIRONMENT`)

Bu belge Faz 1 & Faz 1B PoC deneylerinin çalıştırıldığı iki ortamın (ilk çevrimdışı sandbox ve gerçek Arch Linux host) doğrulanmış teknik envanterini ve kalan ortam boşluklarını kaydeder.

## 1. Gerçek Arch Linux Host Envanteri (Nihai Phase 1B Koşumu)

`research/results/host/*.json` (`environment.kind = "host"`) üzerinden doğrudan doğrulanmıştır:

| Bileşen | Gerçek Host Değeri | Durum / Not |
| :--- | :--- | :--- |
| **İşletim Sistemi / Çekirdek** | Arch Linux (`x86_64`), `Linux 7.3.6-zen1-2-zen` | `18` CPU çekirdeği, `cgroup v2` aktif |
| **Çalışma Kimliği** | Yetkisiz kullanıcı (`UID=1000`) | Root/`sudo` sıfır |
| **Rust / Cargo** | `rustc 1.100.1 (20ddd0171 2026-11-25)` | `rust_std_bench` + `rust_tokio_bench` (`tokio 1.54.1`) derlenip koşuldu |
| **Python** | `Python 3.14.10` | Tüm PoC harness ve aggregator script'leri |
| **`systemd --user` (`app.slice`)** | **Aktif** (`systemd_user_available = true`) | `POC-01` / `POC-03` (`collected` / `2111.28 ms`) doğrulandı |
| **`unshare --user --net` + `tcpdump`** | **Aktif** (`userns_available = true`) | `POC-05` / `POC-17` (`4` sentetik loopback paketi) doğrulandı |
| **`Chromium`** | **Kurulu** (`chromium_available = true`, v158) | `POC-02` / `POC-09` (`--proxy-server=socks5://` + `ATYP 0x03`) doğrulandı |
| **`/usr/bin/discord`** | **Kurulu değil** (`usr_bin_discord_present = false`) | Canlı Discord/Electron testleri Milestone 7'ye ertelendi (`POC-01`, `02`, `09`) |
| **Çok Kullanıcılı VM (`UID 1001`)** | **Mevcut değil** (`cross_user_multi_uid_vm_tested = false`) | `POC-07` Alpha öncesi zorunlu VM güvenlik kapısına bırakıldı |

## 2. Çevrimdışı Sandbox vs Host Farkı

Çevrimdışı sandbox ortamında `$DBUS_SESSION_BUS_ADDRESS` yokluğu (`systemd-run --user` `rc=1`), seccomp (`unshare` `Function not implemented`) ve Chromium userns sandbox kısıtı (`rc=-5`) nedeniyle söz konusu deneyler sandbox'ta `BLOCKED` kalmakta; `research/aggregate_results.py` gerçek `host` kanıtlarının sandbox çıktılarıyla ezilmesini engellemektedir.

## 3. Orijinal Dosya Bütünlüğü

`audit/` (7 dosya) üzerindeki salt-okunur tarihsel denetim belgeleri hiçbir fazda değiştirilmez ve SHA-256 doğrulamasına tabidir.
