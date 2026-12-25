package com.omnishield.app.core

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.UnknownHostException
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class ResolvedHost(
    val addresses: List<InetAddress>,
    val source: String
)

fun interface DohTransport {
    @Throws(IOException::class)
    fun exchange(
        queryBytes: ByteArray,
        endpoint: DohEndpoint,
        targetIp: String,
        bypassMode: BypassMode,
        chunkSize: Int,
        chunkDelayMs: Int
    ): ByteArray?
}

class DohResolver(
    private val configProvider: () -> ShieldConfig,
    private val socketProtector: SocketProtector,
    private val stats: ProxyStats,
    private val systemDnsLookup: (String) -> List<InetAddress> = { host ->
        InetAddress.getAllByName(host).toList()
    },
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    transport: DohTransport? = null
) {
    private data class CacheEntry(
        val responseBytes: ByteArray,
        val expiresAtMs: Long
    )

    private val cache = ConcurrentHashMap<String, CacheEntry>()
    private val activeSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val sslSocketFactory: SSLSocketFactory by lazy {
        SSLSocketFactory.getDefault() as SSLSocketFactory
    }
    private val dohTransport: DohTransport = transport ?: DohTransport { q, ep, ip, mode, cs, cd ->
        executeDohPost(q, ep, ip, mode, cs, cd)
    }

    fun clearCache() {
        cache.clear()
    }

    fun cancelInFlight() {
        activeSockets.forEach { runCatching { it.close() } }
        activeSockets.clear()
    }

    fun isIpLiteral(host: String): Boolean = DomainRuleMatcher.isIpLiteral(host)

    @Throws(UnknownHostException::class)
    fun resolveHost(host: String): InetAddress = resolveHostWithSource(host).addresses.first()

    @Throws(UnknownHostException::class)
    fun resolveHostWithSource(host: String): ResolvedHost {
        val cleanHost = DomainRuleMatcher.stripBrackets(host.trim())
        if (cleanHost.isEmpty()) throw UnknownHostException("Empty host")

        if (DomainRuleMatcher.isIpLiteral(cleanHost)) {
            return ResolvedHost(listOf(InetAddress.getByName(cleanHost)), "IP")
        }

        val config = configProvider()
        if (!config.dohEnabled) {
            val addrs = systemDnsLookup(cleanHost)
            if (addrs.isEmpty()) throw UnknownHostException("No DNS results for $cleanHost")
            return ResolvedHost(addrs, "System")
        }

        val endpoint = config.resolveDohEndpoint()
        if (endpoint != null) {
            val types = if (config.preferIpv4) {
                listOf(DnsPacketHelper.TYPE_A, DnsPacketHelper.TYPE_AAAA)
            } else {
                listOf(DnsPacketHelper.TYPE_AAAA, DnsPacketHelper.TYPE_A)
            }
            for (qType in types) {
                val queryBytes = DnsPacketHelper.buildDnsQuery(cleanHost, qType)
                val lookup = resolveWireWithSource(queryBytes, config, endpoint)
                if (lookup != null) {
                    val addrs = DnsPacketHelper.extractAddresses(lookup.bytes, qType)
                    if (addrs.isNotEmpty()) {
                        return ResolvedHost(addrs, if (lookup.fromCache) "Cache" else "DoH")
                    }
                }
            }
        } else {
            stats.recordDohError()
        }

        if (config.fallbackToSystemDns) {
            return try {
                val addrs = systemDnsLookup(cleanHost)
                if (addrs.isEmpty()) throw UnknownHostException("No system DNS results for $cleanHost")
                ResolvedHost(addrs, "System")
            } catch (e: Exception) {
                throw UnknownHostException("DoH and system DNS failed for $cleanHost: ${e.message}")
            }
        }

        throw UnknownHostException("DoH resolution failed for $cleanHost")
    }

    /**
     * Resolves a raw RFC 1035 wire-format DNS query and preserves the original
     * 2-byte transaction ID for TUN interface responses.
     */
    fun resolveRawDnsQuery(queryBytes: ByteArray): ByteArray? {
        if (queryBytes.size < 12) return null
        val txId = byteArrayOf(queryBytes[0], queryBytes[1])
        val config = configProvider()
        val question = DnsPacketHelper.parseQuestion(queryBytes)

        if (!config.dohEnabled) {
            return resolveViaSystemDns(queryBytes, question)
        }

        val endpoint = config.resolveDohEndpoint()
        if (endpoint != null) {
            val result = resolveWireWithSource(queryBytes, config, endpoint)
            if (result != null) {
                return DnsPacketHelper.stampTransactionId(result.bytes, txId)
            }
        } else {
            stats.recordDohError()
        }

        if (config.fallbackToSystemDns) {
            return resolveViaSystemDns(queryBytes, question)
        }
        return null
    }

    private fun resolveViaSystemDns(queryBytes: ByteArray, question: DnsQuestion?): ByteArray? {
        val domain = question?.domain?.takeIf { it.isNotBlank() } ?: return null
        return runCatching {
            val addrs = systemDnsLookup(domain)
            DnsPacketHelper.buildSyntheticDnsResponse(queryBytes, addrs)
        }.getOrNull()
    }

    private data class WireLookupResult(val bytes: ByteArray, val fromCache: Boolean)

    private fun resolveWireWithSource(
        queryBytes: ByteArray,
        config: ShieldConfig,
        endpoint: DohEndpoint
    ): WireLookupResult? {
        val question = DnsPacketHelper.parseQuestion(queryBytes)
        val cacheKey = if (question != null) {
            "${endpoint.host}|${endpoint.bootstrapIp}|${question.type}|${question.domain.lowercase()}"
        } else {
            null
        }

        val now = clockMs()
        if (cacheKey != null) {
            val cached = cache[cacheKey]
            if (cached != null && now < cached.expiresAtMs) {
                stats.recordDohCacheHit()
                return WireLookupResult(cached.responseBytes, fromCache = true)
            } else if (cached != null) {
                cache.remove(cacheKey)
            }
        }

        val candidates = buildList {
            add(endpoint.bootstrapIp)
            if (endpoint.fallbackIp.isNotBlank() && endpoint.fallbackIp != endpoint.bootstrapIp) {
                add(endpoint.fallbackIp)
            }
        }

        // Respect the user's selected anti-DPI bypass mode for DoH ClientHello splitting.
        val effectiveDohBypassMode = if (config.splitDohSni) config.bypassMode else BypassMode.NONE

        var lastError: String? = null
        for (targetIp in candidates) {
            stats.recordDohQuery()
            try {
                val response = dohTransport.exchange(
                    queryBytes = queryBytes,
                    endpoint = endpoint,
                    targetIp = targetIp,
                    bypassMode = effectiveDohBypassMode,
                    chunkSize = config.tcpChunkSize,
                    chunkDelayMs = config.chunkDelayMs
                )
                if (response != null && response.size >= 12) {
                    val isResponse = (response[2].toInt() and 0x80) != 0
                    val rcode = response[3].toInt() and 0x0F
                    if (isResponse && (rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN)) {
                        if (cacheKey != null) {
                            val ttlSec = DnsPacketHelper.extractMinTtl(response, defaultTtl = 60)
                            trimCacheIfNeeded(clockMs())
                            cache[cacheKey] = CacheEntry(
                                responseBytes = response.copyOf(),
                                expiresAtMs = clockMs() + ttlSec * 1000L
                            )
                        }
                        return WireLookupResult(response, fromCache = false)
                    } else {
                        lastError = if (!isResponse) {
                            "Invalid DNS response (QR=0)"
                        } else {
                            "DNS error RCODE=$rcode from $targetIp"
                        }
                        stats.recordDohError()
                    }
                } else {
                    lastError = "Empty or truncated DoH response from $targetIp"
                    stats.recordDohError()
                }
            } catch (e: Exception) {
                lastError = e.message ?: e.javaClass.simpleName
                stats.recordDohError()
            }
        }

        if (lastError != null) {
            stats.log(
                enabled = config.enableConnectionLogs,
                severity = LogSeverity.WARNING,
                protocol = "DoH",
                target = question?.domain ?: endpoint.host,
                action = "DoH Error",
                dnsSource = endpoint.providerName,
                detail = lastError
            )
        }
        return null
    }

    @Throws(IOException::class)
    private fun executeDohPost(
        queryBytes: ByteArray,
        endpoint: DohEndpoint,
        targetIp: String,
        bypassMode: BypassMode,
        chunkSize: Int,
        chunkDelayMs: Int
    ): ByteArray {
        val rawSocket = Socket()
        activeSockets.add(rawSocket)
        try {
            socketProtector.protect(rawSocket)
            rawSocket.tcpNoDelay = true
            rawSocket.soTimeout = ShieldConfig.CONNECT_TIMEOUT_MS
            rawSocket.connect(
                InetSocketAddress(InetAddress.getByName(targetIp), endpoint.port),
                ShieldConfig.CONNECT_TIMEOUT_MS
            )

            val transportSocket: Socket = if (bypassMode != BypassMode.NONE) {
                FragmentingSocket(
                    delegate = rawSocket,
                    bypassMode = bypassMode,
                    tcpChunkSize = chunkSize,
                    chunkDelayMs = chunkDelayMs,
                    onTlsSplit = { stats.recordDohTlsSplit() }
                )
            } else {
                rawSocket
            }

            val sslSocket = sslSocketFactory.createSocket(
                transportSocket,
                endpoint.host,
                endpoint.port,
                true
            ) as SSLSocket

            sslSocket.use { tls ->
                tls.soTimeout = ShieldConfig.CONNECT_TIMEOUT_MS
                val params: SSLParameters = tls.sslParameters
                params.serverNames = listOf(SNIHostName(endpoint.host))
                params.endpointIdentificationAlgorithm = "HTTPS"
                tls.sslParameters = params
                tls.startHandshake()

                val hostHeader = if (endpoint.port == 443) endpoint.host else "${endpoint.host}:${endpoint.port}"
                val header = buildString {
                    append("POST ").append(endpoint.path).append(" HTTP/1.1\r\n")
                    append("Host: ").append(hostHeader).append("\r\n")
                    append("Accept: application/dns-message\r\n")
                    append("Content-Type: application/dns-message\r\n")
                    append("Content-Length: ").append(queryBytes.size).append("\r\n")
                    append("Connection: close\r\n\r\n")
                }.toByteArray(StandardCharsets.US_ASCII)

                val out = tls.getOutputStream()
                out.write(header)
                out.write(queryBytes)
                out.flush()

                return readHttpResponseBody(tls.getInputStream())
            }
        } catch (e: IOException) {
            runCatching { rawSocket.close() }
            throw e
        } finally {
            activeSockets.remove(rawSocket)
        }
    }

    private fun trimCacheIfNeeded(nowMs: Long) {
        if (cache.size < MAX_CACHE_ENTRIES) return
        cache.entries.removeIf { nowMs >= it.value.expiresAtMs }
        if (cache.size >= MAX_CACHE_ENTRIES) {
            val evictKeys = cache.entries
                .sortedBy { it.value.expiresAtMs }
                .take(CACHE_EVICT_BATCH)
                .map { it.key }
            evictKeys.forEach { cache.remove(it) }
        }
    }

    companion object {
        private const val RCODE_NOERROR = 0
        private const val RCODE_NXDOMAIN = 3
        private const val MAX_HEADER_BYTES = 16_384
        private const val MAX_BODY_BYTES = 65_536
        const val MAX_CACHE_ENTRIES = 2_000
        private const val CACHE_EVICT_BATCH = 500

        internal fun readHttpResponseBody(input: InputStream): ByteArray {
            val headerBuf = ByteArrayOutputStream(512)
            var state = 0
            while (headerBuf.size() < MAX_HEADER_BYTES) {
                val b = input.read()
                if (b == -1) throw IOException("Unexpected EOF while reading DoH headers")
                headerBuf.write(b)
                state = when (state) {
                    0 -> if (b == '\r'.code) 1 else 0
                    1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                    2 -> if (b == '\r'.code) 3 else 0
                    3 -> if (b == '\n'.code) break else if (b == '\r'.code) 1 else 0
                    else -> 0
                }
            }

            val headerText = headerBuf.toString(StandardCharsets.US_ASCII.name())
            val lines = headerText.split("\r\n")
            val statusLine = lines.firstOrNull() ?: throw IOException("Empty DoH HTTP response")
            val statusCode = statusLine.split(' ').getOrNull(1)?.toIntOrNull()
                ?: throw IOException("Invalid DoH status line: $statusLine")
            if (statusCode != 200) {
                throw IOException("DoH returned HTTP $statusCode")
            }

            var contentLength: Int? = null
            var isChunked = false
            for (i in 1 until lines.size) {
                val line = lines[i]
                val colon = line.indexOf(':')
                if (colon <= 0) continue
                val name = line.substring(0, colon).trim().lowercase()
                val value = line.substring(colon + 1).trim()
                if (name == "content-length") {
                    contentLength = value.toIntOrNull()
                } else if (name == "transfer-encoding" && value.lowercase().contains("chunked")) {
                    isChunked = true
                }
            }

            return when {
                isChunked -> readChunkedBody(input)
                contentLength != null -> {
                    if (contentLength > MAX_BODY_BYTES || contentLength < 0) {
                        throw IOException("DoH Content-Length out of bounds: $contentLength")
                    }
                    readFixedBody(input, contentLength)
                }
                else -> readToEof(input, MAX_BODY_BYTES)
            }
        }

        private fun readFixedBody(input: InputStream, length: Int): ByteArray {
            val out = ByteArray(length)
            var offset = 0
            while (offset < length) {
                val read = input.read(out, offset, length - offset)
                if (read == -1) break
                offset += read
            }
            return if (offset == length) out else out.copyOf(offset)
        }

        private fun readToEof(input: InputStream, maxBytes: Int): ByteArray {
            val out = ByteArrayOutputStream(512)
            val buf = ByteArray(1024)
            while (out.size() < maxBytes) {
                val read = input.read(buf, 0, minOf(buf.size, maxBytes - out.size()))
                if (read == -1) break
                out.write(buf, 0, read)
            }
            return out.toByteArray()
        }

        internal fun readChunkedBody(input: InputStream, maxBytes: Int = MAX_BODY_BYTES): ByteArray {
            val out = ByteArrayOutputStream(512)
            while (true) {
                val line = readAsciiLine(input) ?: break
                val sizeHex = line.substringBefore(';').trim()
                val chunkSize = sizeHex.toIntOrNull(16) ?: throw IOException("Invalid chunk size: $sizeHex")
                if (chunkSize < 0) throw IOException("Negative chunk size: $chunkSize")
                if (chunkSize == 0) break
                if (out.size() + chunkSize > maxBytes) {
                    throw IOException("DoH chunked body exceeds $maxBytes bytes")
                }
                var remaining = chunkSize
                val buf = ByteArray(minOf(remaining, 4096))
                while (remaining > 0) {
                    val read = input.read(buf, 0, minOf(buf.size, remaining))
                    if (read == -1) throw IOException("Unexpected EOF in DoH chunk")
                    out.write(buf, 0, read)
                    remaining -= read
                }
                val cr = input.read()
                if (cr == '\r'.code) input.read()
            }
            return out.toByteArray()
        }

        private fun readAsciiLine(input: InputStream): String? {
            val sb = StringBuilder()
            while (sb.length < 256) {
                val b = input.read()
                if (b == -1) return if (sb.isEmpty()) null else sb.toString()
                if (b == '\n'.code) return sb.toString().trimEnd('\r')
                sb.append(b.toChar())
            }
            return sb.toString()
        }
    }
}
