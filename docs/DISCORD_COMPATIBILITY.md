# DPIssOff — Discord Compatibility Contract (`DISCORD_COMPATIBILITY`)

This document evaluates the Discord Linux desktop client as the primary initial use case, without equating TCP/SOCKS5 support with full Discord compatibility or presenting any unverified feature as supported (`COMPAT-002`).

---

## 1. Permitted Compatibility Statuses

| Status | Meaning |
| :--- | :--- |
| **`VERIFIED SUPPORTED`** | Behaviors proven solely by controlled experiment/PoC output *(only real `Chromium 158` `--proxy-server=socks5://...` + `ATYP 0x03` delegation over local HTTP was verified in `POC-02`/`09`; the Discord client itself remains **`UNKNOWN`**)*. |
| **`EXPECTED SUPPORTED`** | TCP component expected to work with MVP `--proxy-server` based on official Chromium/Electron documentation. |
| **`PARTIALLY SUPPORTED`** | Works only for a specific sub-component or condition (e.g., when ISP UDP blocking is absent); no full guarantee is given. |
| **`NOT SUPPORTED`** | Architecturally not handled by the MVP (`v0.1`) or does not work on a blocked network. |
| **`UNKNOWN`** | Unknown because the closed-source client or live ISP behavior has not yet been measured (awaits `POC-01`, `POC-02`, `POC-09`, `POC-17`). |

---

## 2. Discord's Three Distinct Network Stacks

The closed-source Discord Linux desktop client does not use a single networking library:
1. **Chromium Network Stack (`network.mojom`):** Used for the window UI, webviews, REST, and WebSocket connections. Honors `--proxy-server=socks5://...`, delegates remote DNS, and disables HTTP/3 QUIC (`VERIFIED BY SOURCE` — Chromium `net/docs/proxy.md`).
2. **Node.js Core Modules (`http`, `https`, `net`) / External Binaries:** Per official Electron documentation, Node.js core network modules **do not use** the `--proxy-server` flag (`VERIFIED BY SOURCE` — Electron `net` docs). Whether Discord's host/module updater uses Electron `net` or Node `https` is currently **`UNKNOWN`** (`POC-02`).
3. **Native C++ Media Module (Voice / Video):** Voice calls, video calls, and screen sharing media use native UDP sockets (`STUN`/`DTLS-SRTP`/`RTP`) instead of Chromium WebRTC (`ASSUMPTION`). `--force-webrtc-ip-handling-policy` does not constrain the native module, and SOCKS5 `CONNECT` does not carry UDP.

---

## 3. Feature-by-Feature Discord Compatibility Matrix (11 Features)

| # | Discord Feature | Protocol / Expected Stack | MVP V2 Status | Evidence Status | Boundary and Note |
| :-: | :--- | :--- | :---: | :---: | :--- |
| 1 | **Login** | HTTPS (TLS + Captcha webview, Chromium) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | Provided there is no ISP DNS poisoning and `tlsrec`/`split` bypasses ISP DPI (`POC-02`, `POC-17`). |
| 2 | **REST API** | HTTPS (`discord.com:443`, Chromium) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | `--proxy-server` disables HTTP/3 QUIC (`VERIFIED BY SOURCE`). |
| 3 | **WebSocket** | WSS (`443`, Chromium) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | Long-lived connection; drops if the `dpissoff` session crashes (natural fail-closed). |
| 4 | **Gateway** | WSS (`gateway.discord.gg:443`, Chromium) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | Relayed normally after initial `ClientHello` desync. |
| 5 | **Text messaging** | REST + Gateway WSS (TCP 443) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | Works if stream desync is sufficient on the ISP. |
| 6 | **CDN** | HTTPS (`cdn.discordapp.com`, `media.discordapp.net`) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | Enabled via `domains` match; throughput ratio on large streams will be measured in `TEST-V2-P03`. |
| 7 | **File transfers** | HTTPS upload/download (`443`) | **`EXPECTED SUPPORTED`** | `THEORETICAL` | No permanent throughput drop because `mss` is disabled by default (`PROTO-001`). |
| 8 | **Voice calls** | Voice WS (TCP 443) + UDP (`STUN`/`RTP`/`DTLS-SRTP`) | **`PARTIALLY SUPPORTED`** (**`NOT SUPPORTED`** on blocked networks) | `UNKNOWN` | TCP proxy does not process UDP voice. Works if ISP does not block UDP; MVP cannot resolve UDP blocks (`COMPAT-002`). |
| 9 | **Video calls** | UDP (`SRTP`/`RTP`) + control WS | **`PARTIALLY SUPPORTED`** (**`NOT SUPPORTED`** on blocked networks) | `UNKNOWN` | Native media UDP stream goes directly through the kernel. |
| 10 | **Screen sharing** | High-bandwidth UDP + control WS | **`PARTIALLY SUPPORTED`** (**`NOT SUPPORTED`** on blocked networks) | `UNKNOWN` | Native media UDP stream does not enter the proxy. |
| 11 | **Updates (Host/Module)** | HTTPS (`discord.com`) | **`UNKNOWN`** | `UNKNOWN` | Enters proxy if using Electron `net`; leaks if using Node `https` (`POC-02`). `SKIP_HOST_UPDATE` on Arch is also checked in `POC-01`. |

*Live Host Observation Note:* On an Arch Linux host (`0.1.0-dev` on `develop`), launching `/usr/bin/discord` via `dpissoff run discord --detach` with `packaging/profiles/discord.toml` (`strategies = ["tlsrec:sni", "split:sni"]`, `proxy_env = true`, `discord.media` / `*.discord.media`, and Cloudflare TLS ports `[443, 2053, 2083, 2087, 2096, 8443]`) was observed to complete `[GatewaySocket] [READY]`, `Phoenix update: updated`, `BlockedDomainsStore` fetches, and voice control WebSocket connections (observed on ports `2053` and `2087`, reaching `RTC_CONNECTED` on networks where UDP media is not blocked). Voice/video/screen-share UDP itself is **not** proxied by the MVP and remains unsupported on UDP-blocked networks.

---

## 4. MVP Delivery Criterion and Honest Communication Rule

1. **Separation from MVP Core Development:** The internal updater or Node.js module behavior of the closed-source Discord client does **not block** Phase 2 Architecture Freeze or Milestone 1–6 core development (`DEFER TO APPLICATION INTEGRATION` → Milestone 7). However, it will be tested in Milestone 7 prior to Release (`v0.1`) and the boundaries in this document refined accordingly.
2. **Prohibition of Unsubstantiated Claims:** Until Milestone 7 live-application and field observations are complete, statements such as *"Discord is fully supported"*, *"Discord voice calls work"*, or *"Guaranteed to bypass real ISP DPI blocks"* are **strictly prohibited** in `README.md`, release notes, and documentation. Users must be explicitly informed: *"The MVP targets TCP/TLS; it does not cover UDP voice/video or child-process traffic that ignores `--proxy-server`."*
3. **UDP / Phase 7 Routing:** If `POC-02`/`POC-17` shows UDP voice blocking in the target environment, UDP support will be evaluated as a Phase 7 (`A3` / `NFQUEUE`) design decision rather than an early `v0.1` patch.
