# DPIssOff — PoC Test Ortamı ve Kısıtları (`ENVIRONMENT`)

Bu belge Faz 1 PoC deneylerinin çalıştırıldığı yerel ortamın salt-okunur tespitlerini ve deney kapsamını etkileyen kısıtları kaydeder.

## 1. Sistem ve Araç Envanteri

| Bileşen | Tespit Edilen Değer | Not |
| :--- | :--- | :--- |
| **İşletim Sistemi / Çekirdek** | Arch Linux (`x86_64`), `Linux 7.3.6-zen1-2-zen` | Standart `cgroup v2` aktif |
| **Çalışma Kimliği** | Yetkisiz kullanıcı (`euid == 1000`) | Root/`sudo` kullanılmadı |
| **Rust / Cargo** | **Kurulu değil** (`rustc` ve `cargo` PATH ve `~/.cargo/bin` altında yok) | Rust/Tokio özel RSS ve `max_blocking_threads(16)` ölçümü (`OQ-11`) bu ortamda yapılamaz (`PARTIAL`) |
| **Python** | `Python 3.14.10` (`/usr/bin/python3`) | `asyncio`, `os.pidfd_open`, `AF_NETLINK` (`NETLINK_SOCK_DIAG`), `AF_INET`, `AF_INET6` destekli |
| **`openssl`** | Mevcut (`/usr/bin/openssl`) | Sentetik testler için kullanılabilir |
| **`systemd-run` / `unshare` / `tcpdump` / `ip`** | İkililer mevcut, ancak **sandbox kısıtlı** | Aşağıdaki kısıtlar tablosuna bkz. |
| **IPv4 / IPv6 Loopback** | **Her ikisi de aktif** (`127.0.0.1:0` ve `[::1]:0` bind başarılı) | Dual-stack yerel testler çalıştırılabilir |
| **`cgroup v2`** | Aktif (`/sys/fs/cgroup/cgroup.controllers`: `cpuset cpu io memory hugetlb pids rdma misc dmem`) | `/proc/self/cgroup` 5 seviyeli `app.slice` hiyerarşisini gösterir |
| **Resource Limitleri** | `ulimit -n = 524288`, `ulimit -u = 61752` | Sistem limitleri değiştirilmedi |
| **`/usr/bin/discord`** | Kurulu değil | Gerçek Discord wrapper/stack incelemesi (`POC-01` Discord kısmı, `POC-02` canlı Discord) bu ortamda `PARTIAL` |

## 2. Ortam / Sandbox Kısıtları ve PoC Etkisi

| Kısıt | Gözlemlenen Hata / Durum | Etkilenen PoC'lar |
| :--- | :--- | :--- |
| **User D-Bus / `XDG_RUNTIME_DIR` erişimi yok** | `systemd-run --user --scope --slice=app.slice -- true` → `$DBUS_SESSION_BUS_ADDRESS` ve `$XDG_RUNTIME_DIR` tanımsız, `/run/user/<UID>` erişilemiyor | `POC-01` (`systemd-run` kısmı), `POC-03` (`cgroup.events` kısmı) → `PARTIAL` |
| **`unshare --user --net` kapalı (seccomp)** | `unshare: unshare failed: Function not implemented` | `POC-05` (`netns`/`pcap` kısmı), `POC-17` (`veth` + `tcpdump` wire gözlemi) → `PARTIAL` / `BLOCKED` |
| **Çok kullanıcılı VM yok** | Tek `UID` (`1000`), yeni kullanıcı açılması yasak | `POC-07` (`UID 1001 -> UID 1000` gerçek cross-UID ve `hidepid=2`) → `PARTIAL` |
| **Rust/Cargo kurulu değil** | `rustc: command not found` | `POC-13` (`OQ-11` Tokio runtime RSS / `max_blocking_threads` Rust ölçümü) → `PARTIAL` |
| **Discord kurulu değil / canlı oturum yasak** | `/usr/bin/discord` yok; gerçek kullanıcı oturumu kapsam dışı | `POC-01` (Discord wrapper), `POC-02` (canlı Discord), `POC-09` (gerçek Electron async DNS) → `PARTIAL` |

## 3. Orijinal Dosya Bütünlüğü

Deneyler başlamadan önce `docs/` (26 dosya), `audit/` (7 dosya) ve kök belgelerin (`README.md`, `AGENTS.md`, `CONTRIBUTING.md`) toplam **36 dosyalık** SHA-256 manifesti `/tmp/dpissoff_poc_baseline.sha256` içine kaydedilmiştir; çalışma sonunda birebir doğrulanacaktır.
