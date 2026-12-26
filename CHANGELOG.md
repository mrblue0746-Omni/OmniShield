# Changelog

All notable changes to **OmniShield** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-26

### Added
- **Full-Tunnel VPN (Rust `ipstack`) — opt-in 3rd operation mode (`FullTunnelVpnService`, `NativeTunnel`, `rust/omnishield_tunnel/`):** Captures all app IPv4/IPv6 TCP and UDP traffic (including apps that ignore Android's `setHttpProxy()` hint) with **direct in-process Rust anti-DPI handling** (no loopback SOCKS5 hop or `LocalProxyServer` needed). Reassembles fragmented TLS ClientHello records (including post-quantum >1500-byte records), performs SNI splitting, TCP chunking, HTTP `Host:` → `hOsT:` obfuscation, SNI/Host domain-rule matching, server-first protocol handling, and live half-close byte relay directly inside Tokio. Default mode remains lightweight **VPN Mode (DoH + Proxy)**.
- **Live config sync & Block QUIC (UDP 443) toggle (`ShieldConfig.blockQuic`, `nativeUpdateConfig`, `SettingsScreen`, `HomeScreen`):** DPI mode, chunking, HTTP Host obfuscation, domain rules, connection logging, and **Block QUIC** (default `true`) all update live via JNI without restarting Full-Tunnel VPN. Live **QUIC Blocked** and **Tunnel Engine** metrics appear on **Shield** alongside combined Kotlin + Rust counters.
- **Native build & packaging (`scripts/build-rust.sh`, `app/build.gradle.kts`, `.github/workflows/android.yml`):** Cross-compiles `arm64-v8a` and `armeabi-v7a` `libomnishield_tunnel.so` with 16 KB ELF page alignment (`-Wl,-z,max-page-size=16384`), uncompressed `jniLibs` packaging (`useLegacyPackaging = false`), ProGuard keep rules for `NativeTunnel`, Rust unit tests, and NDK/Rust steps in GitHub Actions.
- **Setup guide & self-test updates (`SetupGuideScreen`, `ShieldRuntime.probeDoh`):** Added **Full-Tunnel VPN (Rust, Opt-In)** documentation, browser HTTP/3 disable flags (`chrome://flags/#enable-quic`, `network.http.http3.enable`), and a direct encrypted DoH probe for Full-Tunnel mode (since no loopback proxy port is bound).

### Fixed
- **Tokio runtime initialization on Android (`tun_device.rs`, `tunnel.rs`):** Moved `AsyncFd::register()` inside `rt.block_on(...)` with a startup readiness handshake so `nativeStart` never aborts with `there is no reactor running` on non-Tokio threads.
- **CI NDK license acceptance (`android.yml`):** Avoided SIGPIPE (exit 141) under `pipefail` when installing Android NDK `28.2.13676358`.

## [1.0.1] - 2026-12-25

### Fixed
- **Instant VPN & proxy shutdown (`LocalVpnService`, `ProxyService`, `LocalProxyServer`, `DohResolver`):** Eliminated up to 5 seconds of main-thread lag when stopping by closing all tracked active client/remote/DoH sockets immediately, removing blocking `awaitTermination()` waits from `LocalProxyServer.stop()`, marking `ShieldRuntime` stopped + calling `stopForeground()`/`stopSelf()` immediately, and running TUN/socket/pool teardown on a daemon thread coordinated with `pendingTeardown` on rapid restarts.
- **DoH validation & caching (`DohResolver`):** Verify DNS `QR` bit and `RCODE` (`NOERROR`/`NXDOMAIN` only) before caching so transient `SERVFAIL`/`REFUSED` responses are never cached and properly fail over to `fallbackIp`; enforce per-chunk and cumulative 64 KiB body caps in `readChunkedBody()`; evict soonest-expiring cache entries instead of arbitrary hash order.
- **IPv4 DNS fragment guard (`DnsPacketHelper`):** Reject IPv4-fragmented packets (MF bit or non-zero fragment offset) in `parseIpv4UdpDnsQuery()`.
- **Strict IP & custom DoH URL validation (`DomainRuleMatcher`, `SettingsScreen`):** Tighten IPv6 literal parsing (rejecting malformed strings like `:::`, `1.2.3:4`, or >8 groups) and show inline validation errors for malformed or non-HTTPS custom DoH URLs.
- **ClientHello split accounting (`DpiBypassEngine`, `DohResolver`):** Only increment TLS split counters for genuine ClientHello (`0x01`) handshake records, align DoH `splitDohSni` with the selected `BypassMode`, and track DoH splits separately (`dohTlsSplitCount`).
- **Background service safety (`LocalVpnService`, `ProxyService`, `ShieldRuntime`):** Move `ServerSocket.bind()`, `getInstalledApplications()`, and `builder.establish()` off the main thread with generation-based cancellation, and use `stopService()` fallback when stopping inactive services.

### Changed
- **Bounded proxy concurrency & faster cleanup (`LocalProxyServer`):** Replace unbounded cached threads with `Semaphore(128)` + bounded `ThreadPoolExecutor` client/relay pools, shorten half-close waits to 3s, and close plain HTTP (`Connection: close`) client sockets promptly once the server finishes responding.
- **Performance & lifecycle polish:** Gate 500 ms stats polling on `Lifecycle.State.STARTED` + `isRunning`, dirty-check log copies via `logVersion`, debounce slider `SharedPreferences` writes via `onValueChangeFinished`, decode app icons asynchronously with an `LruCache`, and reuse `SimpleDateFormat` via `ThreadLocal`.
- **Self-test & manifest hardening:** Decode chunked `Transfer-Encoding` responses in `SelfTestRunner`, add Android 12+ `data_extraction_rules.xml`, tighten `proguard-rules.pro`, and upgrade CI actions to Node 24 major versions (`checkout@v7`, `setup-java@v6`, `setup-gradle@v6`, `upload-artifact@v7`, `download-artifact@v8`, `action-gh-release@v3`).

### Added
- **UX & accessibility:** One-tap **Restart required** banner on **Shield** when port/LAN/app rules change while active, **Clear DNS Cache** button under **Bypass → Encrypted DNS**, warning/error count badge on the **Logs** tab, detected Wi-Fi LAN IPv4 readout in **Setup** when **Allow LAN** is enabled, and TalkBack `Role.Button` / `stateDescription` semantics on the power button.
- **Expanded tests:** Added `DohResolverTest` and `FragmentingSocketTest` plus expanded cases in `DnsPacketHelperTest`, `DomainRuleTest`, and `LocalProxyServerIntegrationTest`.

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
