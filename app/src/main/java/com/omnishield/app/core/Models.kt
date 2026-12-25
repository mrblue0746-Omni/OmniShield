package com.omnishield.app.core

import java.net.URI

enum class OperationMode(val label: String, val shortLabel: String, val description: String) {
    VPN_DOH_PROXY(
        label = "VPN Mode (DoH + Proxy)",
        shortLabel = "VPN Mode",
        description = "Device-wide DoH DNS over TUN + local HTTP proxy on Android 10+"
    ),
    LOCAL_PROXY(
        label = "Local Proxy",
        shortLabel = "Local Proxy",
        description = "Loopback HTTP/HTTPS & SOCKS5 proxy for manual app/Wi-Fi setup"
    ),
    FULL_TUNNEL_VPN(
        label = "Full-Tunnel VPN (Rust)",
        shortLabel = "Full Tunnel",
        description = "Captures all app TCP/UDP via Rust ipstack engine into the local anti-DPI proxy"
    )
}

enum class BypassMode(val label: String, val shortLabel: String, val description: String) {
    TLS_RECORD_AND_TCP_SPLIT(
        label = "TLS Record + TCP Split",
        shortLabel = "Record + TCP",
        description = "Splits ClientHello into 2 TLS records inside SNI and writes tiny TCP chunks"
    ),
    TLS_RECORD_SPLIT(
        label = "TLS Record Split",
        shortLabel = "Record Split",
        description = "Splits ClientHello into 2 RFC-compliant TLS records inside SNI only"
    ),
    TCP_CHUNK_SPLIT(
        label = "TCP Chunk Split",
        shortLabel = "TCP Split",
        description = "Sends ClientHello in small TCP_NODELAY segments without record splitting"
    ),
    NONE(
        label = "None (DoH Only)",
        shortLabel = "None",
        description = "Disables TLS fragmentation; uses encrypted DNS only"
    )
}

enum class DohProvider(
    val label: String,
    val url: String,
    val host: String,
    val path: String,
    val port: Int,
    val bootstrapIp: String,
    val fallbackIp: String
) {
    CLOUDFLARE(
        label = "Cloudflare",
        url = "https://cloudflare-dns.com/dns-query",
        host = "cloudflare-dns.com",
        path = "/dns-query",
        port = 443,
        bootstrapIp = "1.1.1.1",
        fallbackIp = "1.0.0.1"
    ),
    GOOGLE(
        label = "Google",
        url = "https://dns.google/dns-query",
        host = "dns.google",
        path = "/dns-query",
        port = 443,
        bootstrapIp = "8.8.8.8",
        fallbackIp = "8.8.4.4"
    ),
    QUAD9(
        label = "Quad9",
        url = "https://dns.quad9.net/dns-query",
        host = "dns.quad9.net",
        path = "/dns-query",
        port = 443,
        bootstrapIp = "9.9.9.9",
        fallbackIp = "149.112.112.112"
    ),
    ADGUARD(
        label = "AdGuard",
        url = "https://dns.adguard-dns.com/dns-query",
        host = "dns.adguard-dns.com",
        path = "/dns-query",
        port = 443,
        bootstrapIp = "94.140.14.14",
        fallbackIp = "94.140.15.15"
    ),
    CUSTOM(
        label = "Custom",
        url = "",
        host = "",
        path = "/dns-query",
        port = 443,
        bootstrapIp = "",
        fallbackIp = ""
    )
}

data class DohEndpoint(
    val host: String,
    val path: String,
    val port: Int,
    val bootstrapIp: String,
    val fallbackIp: String,
    val providerName: String
)

enum class DomainRuleMode(val label: String, val description: String) {
    ALL_EXCEPT_EXCLUDED(
        label = "All Except Excluded",
        description = "Apply DPI bypass to all domains except those listed below"
    ),
    ONLY_INCLUDED(
        label = "Only Included",
        description = "Apply DPI bypass only to the domains listed below"
    )
}

enum class VpnAppRuleMode(val label: String, val description: String) {
    ALL_EXCEPT_EXCLUDED(
        label = "All Except Excluded",
        description = "Route all apps through OmniShield VPN except selected apps"
    ),
    ONLY_INCLUDED(
        label = "Only Included",
        description = "Route only selected apps through OmniShield VPN"
    )
}

enum class ThemePreset(val label: String) {
    OBSIDIAN("Obsidian"),
    AMOLED("AMOLED"),
    MIDNIGHT("Midnight"),
    PAPER("Paper Light"),
    DYNAMIC("Dynamic")
}

enum class LogSeverity(val label: String) {
    INFO("Info"),
    SUCCESS("Success"),
    WARNING("Warning"),
    ERROR("Error")
}

data class ConnectionLogEntry(
    val id: Long,
    val timestampMs: Long,
    val severity: LogSeverity,
    val protocol: String,
    val target: String,
    val action: String,
    val dnsSource: String,
    val latencyMs: Long,
    val detail: String = ""
)

data class SelfTestResult(
    val success: Boolean,
    val httpStatus: Int? = null,
    val latencyMs: Long = 0,
    val colo: String? = null,
    val ip: String? = null,
    val tls: String? = null,
    val summary: String,
    val rawSnippet: String = "",
    val errorMessage: String? = null
)

data class ProxyStatsSnapshot(
    val activeConnections: Int = 0,
    val totalConnections: Long = 0,
    val bytesSent: Long = 0,
    val bytesReceived: Long = 0,
    val tlsSplitCount: Long = 0,
    val dohTlsSplitCount: Long = 0,
    val httpBypassCount: Long = 0,
    val dohQueries: Long = 0,
    val dohCacheHits: Long = 0,
    val dohErrors: Long = 0,
    val failedConnections: Long = 0,
    val quicBlockedCount: Long = 0
)

object DomainRuleMatcher {
    fun stripBrackets(host: String): String {
        val trimmed = host.trim()
        return if (trimmed.startsWith("[") && trimmed.endsWith("]") && trimmed.length >= 2) {
            trimmed.substring(1, trimmed.length - 1)
        } else {
            trimmed
        }
    }

    fun normalizeHost(host: String): String =
        stripBrackets(host).trim().trimEnd('.').lowercase()

    fun isIpLiteral(host: String): Boolean {
        val clean = stripBrackets(host).trim()
        if (clean.isEmpty()) return false
        val withoutZone = clean.substringBefore('%')
        if (withoutZone.contains(':')) {
            return isValidIpv6(withoutZone)
        }
        return isValidIpv4(withoutZone)
    }

    private fun isValidIpv4(value: String): Boolean {
        val parts = value.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            part.length in 1..3 &&
                part.all(Char::isDigit) &&
                (part.toIntOrNull()?.let { it in 0..255 } == true)
        }
    }

    private fun isValidIpv6(value: String): Boolean {
        if (value.isEmpty() || value.contains(":::")) return false
        val halves = value.split("::")
        if (halves.size > 2) return false
        val hasCompression = halves.size == 2

        fun parseSide(side: String, allowTrailingIpv4: Boolean): Int? {
            if (side.isEmpty()) return 0
            val tokens = side.split(':')
            var groups = 0
            for (i in tokens.indices) {
                val tok = tokens[i]
                if (tok.isEmpty()) return null
                if (tok.contains('.')) {
                    if (!allowTrailingIpv4 || i != tokens.lastIndex || !isValidIpv4(tok)) return null
                    groups += 2
                } else {
                    if (tok.length !in 1..4) return null
                    if (!tok.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' }) return null
                    groups += 1
                }
            }
            return groups
        }

        val leftGroups = parseSide(halves[0], allowTrailingIpv4 = !hasCompression) ?: return false
        val rightGroups = if (hasCompression) {
            parseSide(halves[1], allowTrailingIpv4 = true) ?: return false
        } else {
            0
        }
        val total = leftGroups + rightGroups
        return if (hasCompression) total < 8 else total == 8
    }

    fun validateCustomDohUrl(rawUrl: String): String? {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) return null
        return try {
            val uri = URI(trimmed)
            if (!uri.scheme.equals("https", ignoreCase = true)) {
                "DoH URL must use https://"
            } else if (uri.host.isNullOrBlank()) {
                "DoH URL must include a valid hostname"
            } else if (uri.port != -1 && uri.port !in 1..65535) {
                "DoH URL port must be between 1 and 65535"
            } else {
                null
            }
        } catch (_: Exception) {
            "Enter a valid HTTPS URL (e.g. https://dns.example/dns-query)"
        }
    }

    fun parseRules(raw: String): List<String> {
        if (raw.isBlank()) return emptyList()
        return raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .map { line ->
                var value = line.lowercase()
                if (value.startsWith("*.")) {
                    value = value.removePrefix("*.")
                }
                value = value.trim().trimEnd('.')
                value
            }
            .filter { it.isNotEmpty() && !isIpLiteral(it) }
            .distinct()
            .toList()
    }

    fun matches(normalizedHost: String, rule: String): Boolean =
        normalizedHost == rule || normalizedHost.endsWith(".$rule")

    fun shouldBypass(host: String, mode: DomainRuleMode, rawRules: String): Boolean {
        val normalized = normalizeHost(host)
        if (normalized.isEmpty() || isIpLiteral(normalized)) {
            return mode == DomainRuleMode.ALL_EXCEPT_EXCLUDED
        }
        val rules = parseRules(rawRules)
        val matched = rules.any { matches(normalized, it) }
        return when (mode) {
            DomainRuleMode.ALL_EXCEPT_EXCLUDED -> !matched
            DomainRuleMode.ONLY_INCLUDED -> matched
        }
    }
}

data class ShieldConfig(
    val operationMode: OperationMode = OperationMode.VPN_DOH_PROXY,
    val listenPort: Int = DEFAULT_LISTEN_PORT,
    val allowLan: Boolean = false,
    val bypassMode: BypassMode = BypassMode.TLS_RECORD_AND_TCP_SPLIT,
    val tcpChunkSize: Int = DEFAULT_TCP_CHUNK_SIZE,
    val chunkDelayMs: Int = DEFAULT_CHUNK_DELAY_MS,
    val httpHeaderBypass: Boolean = true,
    val blockQuic: Boolean = true,
    val dohEnabled: Boolean = true,
    val dohProvider: DohProvider = DohProvider.CLOUDFLARE,
    val customDohUrl: String = "",
    val customDohBootstrapIp: String = "",
    val splitDohSni: Boolean = true,
    val fallbackToSystemDns: Boolean = false,
    val preferIpv4: Boolean = true,
    val domainRuleMode: DomainRuleMode = DomainRuleMode.ALL_EXCEPT_EXCLUDED,
    val domainRulesRaw: String = "",
    val vpnAppRuleMode: VpnAppRuleMode = VpnAppRuleMode.ALL_EXCEPT_EXCLUDED,
    val vpnAppPackages: Set<String> = emptySet(),
    val enableConnectionLogs: Boolean = true,
    val hapticsEnabled: Boolean = true,
    val themePreset: ThemePreset = ThemePreset.OBSIDIAN
) {
    val listenHost: String
        get() = if (allowLan) "0.0.0.0" else "127.0.0.1"

    fun sanitized(): ShieldConfig = copy(
        listenPort = listenPort.coerceIn(MIN_PORT, MAX_PORT),
        tcpChunkSize = tcpChunkSize.coerceIn(MIN_CHUNK_SIZE, MAX_CHUNK_SIZE),
        chunkDelayMs = chunkDelayMs.coerceIn(MIN_CHUNK_DELAY_MS, MAX_CHUNK_DELAY_MS),
        vpnAppPackages = vpnAppPackages.toSet()
    )

    fun parsedDomainRules(): List<String> = DomainRuleMatcher.parseRules(domainRulesRaw)

    fun shouldBypassDomain(host: String): Boolean =
        DomainRuleMatcher.shouldBypass(host, domainRuleMode, domainRulesRaw)

    fun resolveDohEndpoint(): DohEndpoint? {
        if (dohProvider != DohProvider.CUSTOM) {
            return DohEndpoint(
                host = dohProvider.host,
                path = dohProvider.path,
                port = dohProvider.port,
                bootstrapIp = dohProvider.bootstrapIp,
                fallbackIp = dohProvider.fallbackIp,
                providerName = dohProvider.label
            )
        }
        val rawUrl = customDohUrl.trim()
        val rawIp = customDohBootstrapIp.trim()
        if (rawUrl.isEmpty() || rawIp.isEmpty() || !DomainRuleMatcher.isIpLiteral(rawIp)) {
            return null
        }
        return runCatching {
            val uri = URI(rawUrl)
            if (!uri.scheme.equals("https", ignoreCase = true)) return null
            val host = uri.host?.takeIf { it.isNotBlank() } ?: return null
            val port = if (uri.port > 0) uri.port else 443
            val rawPath = uri.rawPath.takeIf { !it.isNullOrBlank() } ?: "/dns-query"
            val path = if (uri.rawQuery.isNullOrBlank()) rawPath else "$rawPath?${uri.rawQuery}"
            DohEndpoint(
                host = host,
                path = path,
                port = port,
                bootstrapIp = DomainRuleMatcher.stripBrackets(rawIp),
                fallbackIp = "",
                providerName = "Custom"
            )
        }.getOrNull()
    }

    companion object {
        const val DEFAULT_LISTEN_PORT = 10808
        const val MIN_PORT = 1024
        const val MAX_PORT = 65535
        const val DEFAULT_TCP_CHUNK_SIZE = 2
        const val MIN_CHUNK_SIZE = 1
        const val MAX_CHUNK_SIZE = 64
        const val DEFAULT_CHUNK_DELAY_MS = 0
        const val MIN_CHUNK_DELAY_MS = 0
        const val MAX_CHUNK_DELAY_MS = 100
        const val CONNECT_TIMEOUT_MS = 10_000
        const val READ_TIMEOUT_MS = 60_000
        const val MAX_LOG_ENTRIES = 250
    }
}
