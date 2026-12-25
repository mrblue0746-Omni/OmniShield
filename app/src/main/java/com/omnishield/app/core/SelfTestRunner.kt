package com.omnishield.app.core

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object SelfTestRunner {
    private const val TARGET_HOST = "www.cloudflare.com"
    private const val TARGET_PORT = 443
    private const val TARGET_PATH = "/cdn-cgi/trace"
    private const val TIMEOUT_MS = 10_000

    fun run(proxyPort: Int): SelfTestResult {
        val startMs = System.currentTimeMillis()
        if (proxyPort !in 1..65535) {
            return SelfTestResult(
                success = false,
                summary = "Proxy is not running on a valid port.",
                errorMessage = "Invalid port: $proxyPort"
            )
        }

        val tcp = Socket()
        return try {
            tcp.tcpNoDelay = true
            tcp.soTimeout = TIMEOUT_MS
            tcp.connect(InetSocketAddress("127.0.0.1", proxyPort), TIMEOUT_MS)

            val connectReq = "CONNECT $TARGET_HOST:$TARGET_PORT HTTP/1.1\r\nHost: $TARGET_HOST:$TARGET_PORT\r\n\r\n"
            val tcpOut = tcp.getOutputStream()
            tcpOut.write(connectReq.toByteArray(StandardCharsets.US_ASCII))
            tcpOut.flush()

            val connectResp = readHeader(tcp.getInputStream())
            val connectStatus = connectResp.lineSequence().firstOrNull()
                ?.split(' ')?.getOrNull(1)?.toIntOrNull()
            if (connectStatus != 200) {
                return SelfTestResult(
                    success = false,
                    httpStatus = connectStatus,
                    latencyMs = System.currentTimeMillis() - startMs,
                    summary = "Proxy CONNECT failed (HTTP ${connectStatus ?: "?"}).",
                    errorMessage = connectResp.lineSequence().firstOrNull()
                )
            }

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = factory.createSocket(tcp, TARGET_HOST, TARGET_PORT, true) as SSLSocket
            ssl.use { tls ->
                tls.soTimeout = TIMEOUT_MS
                val params: SSLParameters = tls.sslParameters
                params.serverNames = listOf(SNIHostName(TARGET_HOST))
                params.endpointIdentificationAlgorithm = "HTTPS"
                tls.sslParameters = params
                tls.startHandshake()

                val req = "GET $TARGET_PATH HTTP/1.1\r\nHost: $TARGET_HOST\r\nUser-Agent: OmniShield/1.0\r\nConnection: close\r\n\r\n"
                val out = tls.getOutputStream()
                out.write(req.toByteArray(StandardCharsets.US_ASCII))
                out.flush()

                val input = tls.getInputStream()
                val headers = readHeader(input)
                val isChunked = headers.lineSequence().any {
                    val lower = it.lowercase()
                    lower.startsWith("transfer-encoding:") && lower.contains("chunked")
                }
                val bodyBytes = if (isChunked) {
                    DohResolver.readChunkedBody(input, maxBytes = 16_384)
                } else {
                    readAllBytes(input, 16_384)
                }
                val body = String(bodyBytes, StandardCharsets.UTF_8)
                val latency = System.currentTimeMillis() - startMs
                val status = headers.lineSequence().firstOrNull()
                    ?.split(' ')?.getOrNull(1)?.toIntOrNull()

                val kv = parseTraceKeyValues(body)
                val colo = kv["colo"]
                val ip = kv["ip"]
                val tlsVer = kv["tls"]
                val snippet = listOfNotNull(
                    colo?.let { "colo=$it" },
                    ip?.let { "ip=$it" },
                    tlsVer?.let { "tls=$it" }
                ).joinToString(" · ")

                val ok = status == 200
                SelfTestResult(
                    success = ok,
                    httpStatus = status,
                    latencyMs = latency,
                    colo = colo,
                    ip = ip,
                    tls = tlsVer,
                    summary = if (ok) {
                        "HTTPS tunnel verified in ${latency} ms"
                    } else {
                        "Probe returned HTTP ${status ?: "?"}"
                    },
                    rawSnippet = snippet.ifBlank { body.trim().take(120) },
                    errorMessage = if (ok) null else headers.lineSequence().firstOrNull()
                )
            }
        } catch (e: Exception) {
            runCatching { tcp.close() }
            val latency = System.currentTimeMillis() - startMs
            SelfTestResult(
                success = false,
                latencyMs = latency,
                summary = "Self-test failed: ${e.message ?: e.javaClass.simpleName}",
                errorMessage = e.message ?: e.javaClass.simpleName
            )
        }
    }

    private fun parseTraceKeyValues(body: String): Map<String, String> {
        val map = mutableMapOf<String, String>()
        body.lineSequence().forEach { line ->
            val idx = line.indexOf('=')
            if (idx > 0) {
                map[line.substring(0, idx).trim()] = line.substring(idx + 1).trim()
            }
        }
        return map
    }

    private fun readHeader(input: InputStream): String {
        val out = ByteArrayOutputStream(256)
        var state = 0
        while (out.size() < 8192) {
            val b = input.read()
            if (b == -1) break
            out.write(b)
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) break else if (b == '\r'.code) 1 else 0
                else -> 0
            }
        }
        return out.toString(StandardCharsets.US_ASCII.name())
    }

    private fun readAllBytes(input: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream(1024)
        val buf = ByteArray(1024)
        while (out.size() < maxBytes) {
            val n = input.read(buf, 0, minOf(buf.size, maxBytes - out.size()))
            if (n == -1) break
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }
}
