# ADR-V2-003: Uygulama Yaşam Döngüsü ve Güvenli Launcher

## Context
Linux kernel'de soketler yaratılış anında `sk_cgrp_data`'ya bağlandığı için (`VERIFIED BY SOURCE`) çalışan bir uygulamaya sonradan `attach` yapmak mevcut bağlantıları kapsamaz. Ayrıca V1 tasarımında `systemd-run --user --scope` çağrısında `--slice=app.slice` eksikti ve `/proc/*/exe` kontrolü symlink/wrapper betiklerde başarısız olabiliyordu (`ISO-001`).

## Decision
1. **Launcher-first:** Yalnızca `dpissoff run <profile>` ile başlatılan oturumlar yönetilir; canlı `attach` `OUT OF SCOPE` tutulur.
2. **Scope Oluşturma:** `systemd-run --user --scope --slice=app.slice --unit=dpissoff-<profile>-<8hex>.scope -- <exec> ...` doğrudan `argv` ile çalıştırılır (`sh -c` ve `zbus` yok).
3. **Yaşam Döngüsü İzleme:** Hem `pidfd_open(2)` hem `/sys/fs/cgroup/.../cgroup.events` (`populated=0`) birlikte izlenir; PID reuse'a karşı runtime JSON içinde `start_time` ticks doğrulanır.
4. **Single-Instance Tespiti:** `std::fs::canonicalize(exec)`, `/proc/<pid>/cmdline` ve opsiyonel profil `lockfile` kontrolü birleştirilir; çakışmada çıkış kodu `6` verilir.

## Alternatives
- **`zbus` ile D-Bus `StartTransientUnit`:** Onlarca ek crate getirir; A1'de exec gate gerekmediğinden `systemd-run` daha sadedir.
- **Yalnızca `Command::spawn()` (scope olmadan):** Alt süreçlerin (`fork`/`clone`) toplu takibi ve `dpissoff stop` ile temizlenmesi zorlaşır.

## Consequences
- **Olumlu:** Electron alt süreç ağaçları `app.slice` altında düzenli gruplanır; `WAYLAND_DISPLAY`/`DISPLAY` korunur; wrapper betikler kaçırılmaz.
- **Olumsuz:** `systemd --user` ve `cgroup v2` olmayan ortamlarda çalışmaz (çıkış kodu `3`); `xdg-open` veya Flatpak kendi scope'una geçebilir.

## Security implications
`sh -c` yasaktır (`REQ-V2-S05`); `--` argüman sınırı zorunludur; `ALL_PROXY`/`HTTPS_PROXY` env enjekte edilmediği için dış süreçlere sızmaz.

## Validation requirements
- `POC-01` (wrapper + `--slice=app.slice`), `POC-03` (`pidfd` + `cgroup.events`), `POC-14`/`POC-15` (kapatma & PID reuse).

## Status
**PROPOSED** — `POC-01` ve `POC-03` doğrulamasını bekler.

## Supersedes
Supersedes/Revises archived V1 `ADR-0004` (`0004-launcher-and-scope-creation.md`).
