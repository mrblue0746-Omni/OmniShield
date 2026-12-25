# Changelog

All notable changes to **OmniShield** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-25

### Added
- **Initial open-source release of OmniShield** — pure Kotlin, Jetpack Compose, and Material 3 Android app recreating Local Shield v1.2.1 feature parity with OmniCalc's design system and release hygiene.
- **Operation Modes (`OperationMode`):**
  - **VPN Mode (DoH + Proxy)** (default): Local `VpnService` (`MTU 1500`, `10.111.222.1/32`, DNS server/route `10.111.222.2/32`) intercepting IPv4/UDP DNS queries over RFC 8484 DoH (`8`-thread pool with synchronized TUN writes), protecting outbound sockets with `VpnService.protect()`, and enabling Android 10+ `setHttpProxy()` routing to `127.0.0.1:<port>`.
  - **Local Proxy**: Foreground service exposing a loopback HTTP/HTTPS & SOCKS5 proxy on `127.0.0.1:<port>` (or `0.0.0.0:<port>` with optional LAN toggle).
- **Dual-Protocol Local Proxy (`LocalProxyServer`):** Auto-detects SOCKS5 (`0x05`) vs HTTP/HTTPS (`CONNECT` tunnel + plain HTTP forwarding with `400`/`502` responses), RFC 1928 no-auth SOCKS5 `CONNECT` (IPv4, domain, IPv6), bidirectional stream relay, timeouts, and per-connection domain rule routing.
- **TLS ClientHello Parser & Anti-DPI Engine (`TlsClientHelloParser`, `DpiBypassEngine`, `FragmentingSocket`):** Parses TLS 1.0–1.3 ClientHello SNI offsets and supports `TLS Record + TCP Split` (default), `TLS Record Split`, `TCP Chunk Split`, and `None`, configurable chunk size (`1–64` bytes) and delay (`0–100` ms), plain HTTP `Host:` → `hOsT:` obfuscation, and DoH handshake SNI splitting.
- **Encrypted DNS-over-HTTPS (`DohResolver`, `DnsPacketHelper`):** RFC 8484 wire-format POST to bootstrap IP (with fallback IP and explicit SNI verification), presets for Cloudflare, Google, Quad9, AdGuard, and Custom URL + bootstrap IP, TTL-bounded in-memory cache (`30–3600s`), `preferIpv4`, optional system DNS fallback, IP literal detection, and RFC 1071 IPv4/UDP checksum calculation.
- **Split Tunneling & Rules (`DomainRuleMatcher`, `VpnAppRuleResolver`, `InstalledAppPickerDialog`):** Exclude/include domain rules (`*.` wildcard stripping, `#` comments, exact + subdomain matching) and mutually exclusive per-app VPN rules with automatic self-exclusion and safe fallback on empty/self-only include lists.
- **Diagnostics & Quick Settings:** Thread-safe `ProxyStats` counters, toggleable in-memory ring buffer (`250` entries), end-to-end `SelfTestRunner` (`www.cloudflare.com/cdn-cgi/trace`), silent ongoing notification with **Stop** action, and `ProxyTileService` Quick Settings tile.
- **Material 3 UI & Theme System:** 4 bottom tabs (**Shield**, **Bypass**, **Logs**, **Setup**) featuring OmniCalc's 5 themes (`Obsidian`, `AMOLED`, `Midnight`, `Paper Light`, `Dynamic`) with swatch picker, `LocalOmniColors`, app-wide snackbar confirmations, and haptic feedback.
- **Testing & Release Automation:** 6 pure-Kotlin unit/integration test suites (`DnsPacketHelperTest`, `DomainRuleTest`, `DpiBypassEngineTest`, `LocalProxyServerIntegrationTest`, `TlsClientHelloParserTest`, `VpnAppRuleResolverTest`), least-privilege GitHub Actions CI/CD workflow with persistent release signing, and optional GitHub Pages `docs/` site.
