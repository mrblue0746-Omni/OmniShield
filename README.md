# OmniShield

[![Android CI](https://github.com/mrblue0746-Omni/OmniShield/actions/workflows/android.yml/badge.svg)](https://github.com/mrblue0746-Omni/OmniShield/actions/workflows/android.yml)
[![Website](https://img.shields.io/badge/Website-GitHub%20Pages-38bdf8.svg)](https://mrblue0746-omni.github.io/OmniShield/)
[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](LICENSE)

An open-source, zero-bloat Android anti-DPI proxy and encrypted DNS-over-HTTPS (DoH) app built with **Kotlin**, **Jetpack Compose**, and **Material 3** — recreating Local Shield v1.2.1 feature parity with the visual polish and engineering conventions of [OmniCalc](https://github.com/mrblue0746-Omni/OmniCalc), plus an opt-in native Rust (`ipstack`) Full-Tunnel VPN mode. Zero ads, zero telemetry, and zero remote backend servers.

## Features

- **VPN Mode (DoH + Proxy, Default):** Local Android `VpnService` (`MTU = 1500`, address `10.111.222.1/32`, DNS server/route `10.111.222.2/32`) that intercepts IPv4/UDP DNS queries on the TUN interface, resolves them over RFC 8484 DoH (`8`-thread pool with synchronized TUN writes), exempts outbound sockets via `VpnService.protect()`, and on Android 10+ (API 29+) calls `setHttpProxy()` to route proxy-aware apps automatically through `127.0.0.1:<port>`.
- **Local Proxy Mode:** Foreground service exposing a loopback HTTP/HTTPS & SOCKS5 proxy on `127.0.0.1:<port>` (or `0.0.0.0:<port>` when **Allow LAN** is enabled).
- **Full-Tunnel VPN (Rust, Opt-In):** Captures all app IPv4/IPv6 TCP and UDP traffic via an embedded Rust `ipstack 1.1.1` engine (`arm64-v8a` & `armeabi-v7a`, 16 KB page-aligned) with **direct in-process TLS/HTTP anti-DPI and SNI/Host domain-rule matching** (no loopback SOCKS5 hop or proxy port), DNS (UDP/53) to `DohResolver`, live-toggleable UDP/443 **Block QUIC** (default on), and protected UDP relay.
- **Dual-Protocol Proxy (`LocalProxyServer`):** Auto-detects SOCKS5 (`0x05`) vs HTTP/HTTPS (`CONNECT` tunnel + plain HTTP forwarding with `400`/`502` responses), RFC 1928 no-auth SOCKS5 `CONNECT` (IPv4, domain, IPv6), bidirectional stream relay with socket timeouts (`10s` connect / `60s` read), active/total counters, byte tracking, and per-connection domain rule routing.
- **TLS ClientHello Parser & Anti-DPI Engine (`TlsClientHelloParser`, `DpiBypassEngine`, `FragmentingSocket`):** Parses TLS 1.0–1.3 ClientHello records to find the exact SNI offset and midpoint split index. Supports:
  - `TLS Record + TCP Split` (default): 2 RFC-compliant TLS records split inside SNI + small `TCP_NODELAY` chunks (`1–64` bytes, `0–100` ms delay).
  - `TLS Record Split`: 2-record split inside SNI only.
  - `TCP Chunk Split`: Small `TCP_NODELAY` writes only.
  - `None (DoH Only)`: Disables TLS fragmentation.
  - Optional plain HTTP `Host:` → `hOsT:` obfuscation (default on) and DoH handshake SNI splitting (default on).
- **Encrypted DNS-over-HTTPS (`DohResolver`, `DnsPacketHelper`):** RFC 8484 wire-format `POST` (`application/dns-message`) connecting directly to bootstrap IPs (with fallback IP and explicit `SNIHostName` verification) to resist DNS poisoning. Presets for **Cloudflare**, **Google**, **Quad9**, **AdGuard**, and **Custom** URL + bootstrap IP, TTL-bounded in-memory cache (`30–3600s`), `preferIpv4`, optional system DNS fallback, IP literal bypass detection, and RFC 1071 IPv4/UDP checksum calculation.
- **Rules & Split Tunneling:** Exclude/include **Domain Rules** (`*.` wildcard prefix stripping, `#` comments, case-insensitive exact + subdomain matching; IP literals skipped) and mutually exclusive **Per-App VPN Rules** (`VpnAppRuleResolver`) with automatic self-exclusion and safe fallback on empty/self-only include lists. Includes a searchable **Installed App Picker** with system-app toggle.
- **Diagnostics, Quick Settings & Themes:** Thread-safe `ProxyStats` counters, toggleable in-memory log ring buffer (`250` entries, strictly RAM-only), inline **Self-Test** (`https://www.cloudflare.com/cdn-cgi/trace`), silent ongoing notification with **Stop** action, Quick Settings tile (`ProxyTileService`), and OmniCalc's 5 Material 3 themes (`Obsidian`, `AMOLED`, `Midnight`, `Paper Light`, `Dynamic`).

## Architecture

```mermaid
flowchart LR
    UI["Jetpack Compose UI<br/>(Shield, Bypass, Logs, Setup)"] --> VM["MainViewModel<br/>StateFlow + ConfigStore"]
    QS["ProxyTileService<br/>Quick Settings Tile"] --> RT["ShieldRuntime<br/>State + ProxyStats"]
    VM --> RT
    RT --> VPN["LocalVpnService<br/>TUN 10.111.222.1/32 (DNS .2)"]
    RT --> PRX["ProxyService<br/>Foreground Loopback Service"]
    VPN --> DNS["DnsPacketHelper<br/>IPv4/UDP + RFC 1071"]
    FT["FullTunnelVpnService<br/>Opt-in IPv4/IPv6 TUN"] --> RUST["NativeTunnel (Rust ipstack)<br/>Direct DPI/SNI · UDP/53→DoH · QUIC drop"]
    RUST --> DOH
    DNS --> DOH["DohResolver<br/>RFC 8484 + FragmentingSocket"]
    VPN --> SRV["LocalProxyServer<br/>HTTP/HTTPS & SOCKS5"]
    PRX --> SRV
    SRV --> DOH
    SRV --> DPI["DpiBypassEngine<br/>TlsClientHelloParser + Host Case"]
```

## Installation

### Download APK
Download **`OmniShield.apk`** (R8-shrunk **release** build) from the [Releases](https://github.com/mrblue0746-Omni/OmniShield/releases) page (or the latest [Actions](https://github.com/mrblue0746-Omni/OmniShield/actions) artifact) and install it on Android (**Android 7.0+ / API 24+**, `arm64-v8a` & `armeabi-v7a`).

### Build from Source

Requirements: JDK 17+, Android SDK (API 35), Android NDK `28.2.13676358`, Rust toolchain with `aarch64-linux-android` and `armv7-linux-androideabi` targets.

```bash
git clone https://github.com/mrblue0746-Omni/OmniShield.git
cd OmniShield
rustup target add aarch64-linux-android armv7-linux-androideabi
cargo test --manifest-path rust/omnishield_tunnel/Cargo.toml
./scripts/build-rust.sh
./gradlew --no-daemon testDebugUnitTest assembleRelease
```

APK output: `app/build/outputs/apk/release/OmniShield.apk` (debug builds produce `OmniShield-debug.apk` with `.debug` applicationId suffix so debug and release coexist on the same device).

To produce a signed release build locally, export these environment variables (stored in GitHub Actions Secrets as `RELEASE_KEYSTORE_BASE64`, `RELEASE_KEYSTORE_PASSWORD`, `RELEASE_KEY_ALIAS`, and `RELEASE_KEY_PASSWORD`):

```bash
export KEYSTORE_PATH=/path/to/omnishield-release.jks
export KEYSTORE_PASSWORD="your-store-password"
export KEY_ALIAS="omnishield"
export KEY_PASSWORD="your-key-password"
./gradlew --no-daemon assembleRelease
```

> **Release signing & verification:** Tagged releases (`v*`) fail in CI if any `RELEASE_*` secret is missing — ephemeral signing keys are never generated. Back up the `.jks` file and credentials in a password manager or encrypted archive (never commit them).
> - Current V2 signer DN: `CN=OmniShield, O=OmniShield, C=IN`
> - Current V2 signer SHA-256: `57a61de83ae17ebce50fdbefed8bc89f4f833457904f35f7deb24a62fb40e785`

## Quick Guide

1. **VPN Mode (Default):** On the **Shield** tab, leave **VPN Mode (DoH + Proxy)** selected, tap **Start**, and approve Android's local VPN dialog. DNS routes through encrypted DoH (`10.111.222.2`) and Android 10+ proxy-aware apps automatically use `127.0.0.1:10808`.
2. **Full-Tunnel VPN (Rust, Opt-In):** Select **Full-Tunnel VPN (Rust)** to capture all app TCP/UDP directly in Rust (no loopback SOCKS5 hop or proxy port, including apps that ignore `setHttpProxy()`). DPI mode, chunking, domain rules, and **Block QUIC (UDP 443)** (on by default) apply live without restarting.
3. **Local Proxy / Wi-Fi Manual Proxy:** Select **Local Proxy**, start OmniShield, then open **Setup → Open Wi-Fi Settings** and configure Manual Proxy `127.0.0.1` / `10808`.
4. **Browser / SOCKS5 Clients:** Point your browser or app at `127.0.0.1:10808` (auto-detects SOCKS5 vs HTTP/HTTPS) and enable remote/proxied DNS for SOCKS5.
5. **Verify:** Tap **Test** on the **Shield** tab while active to run an end-to-end HTTPS trace probe against `www.cloudflare.com/cdn-cgi/trace`.
6. **Quick Settings:** Add the **OmniShield** tile to toggle VPN (when prepared) or Local Proxy straight from the notification shade.

## Honest / Practical Limits

OmniShield is strictly an on-device anti-DPI and encrypted DNS tool — not a remote VPN service:

- ✅ Bypasses DNS poisoning & hijacking via encrypted RFC 8484 DoH connected directly to bootstrap IPs.
- ✅ Bypasses SNI-based TLS inspection by splitting ClientHello records inside the SNI hostname and writing small TCP chunks.
- ✅ Bypasses naive plain HTTP `Host:` header DPI via `Host:` → `hOsT:` obfuscation.
- ❌ Does **not** bypass IP-based blocking (connections still go straight to the destination server IP).
- ❌ Does **not** hide your public IP address, destination IPs, or traffic volume from your ISP or websites.
- ❌ In default lightweight **VPN Mode**, apps that ignore `setHttpProxy()` (and Android 7–9 devices) need manual SOCKS5/HTTP settings — or switch to **Full-Tunnel VPN (Rust)** (slightly higher CPU/battery usage).

## Project Structure

```text
rust/omnishield_tunnel/          # Rust ipstack 1.1.1 full-tunnel cdylib (arm64-v8a & armeabi-v7a)
scripts/build-rust.sh            # Cross-compiles 16 KB page-aligned .so libs into jniLibs/
app/src/main/java/com/omnishield/app/
├── MainActivity.kt              # Edge-to-edge shell, 4 bottom tabs, VPN/notification launchers
├── core/                        # 100% pure Kotlin (zero Android imports)
│   ├── Models.kt                # Modes, providers, DomainRuleMatcher, ShieldConfig, ThemePreset
│   ├── SocketProtector.kt       # Interface decoupling VpnService.protect() from core/
│   ├── TlsClientHelloParser.kt  # TLS 1.0–1.3 ClientHello SNI offset & record-length parser
│   ├── DpiBypassEngine.kt       # TLS record split, TCP chunking & HTTP Host obfuscation
│   ├── FragmentingSocket.kt     # Socket wrapper for DoH ClientHello SNI splitting
│   ├── DnsPacketHelper.kt       # IPv4/UDP DNS parser/builder & RFC 1071 checksums
│   ├── DohResolver.kt           # RFC 8484 POST client, bootstrap IP, TTL cache & fallback
│   ├── LocalProxyServer.kt      # Auto-detecting HTTP/HTTPS & SOCKS5 proxy + relay
│   ├── ProxyStats.kt            # Thread-safe counters & 250-entry RAM log ring buffer
│   ├── VpnAppRuleResolver.kt    # Mutually exclusive per-app VPN rules + safe fallback
│   └── SelfTestRunner.kt        # Loopback HTTPS probe (cloudflare.com/cdn-cgi/trace)
├── data/
│   └── ConfigStore.kt           # SharedPreferences + StateFlow with clamping & StringSet copy
├── tunnel/
│   └── NativeTunnel.kt          # JNI wrapper for libomnishield_tunnel.so
├── service/
│   ├── ShieldRuntime.kt         # Live service StateFlow, native metrics & QS tile bridge
│   ├── ProxyNotificationHelper.kt # Silent ongoing notification with Stop action
│   ├── ProxyService.kt          # Foreground Local Proxy service
│   ├── LocalVpnService.kt       # Foreground TUN DoH + proxy VpnService (default)
│   ├── FullTunnelVpnService.kt  # Foreground Rust ipstack full-tunnel VpnService (opt-in)
│   └── ProxyTileService.kt      # Quick Settings tile
└── ui/
    ├── MainViewModel.kt         # StateFlow state, self-test & app-picker loader
    ├── theme/Theme.kt           # OmniCalc's 5 Material 3 themes + LocalOmniColors
    ├── components/              # SectionCard, PillBadge, ThemeSwatchPicker, InstalledAppPickerDialog
    └── screens/                 # HomeScreen, SettingsScreen, LogsScreen, SetupGuideScreen
```

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release history.

## License

Licensed under the [MIT License](LICENSE).
