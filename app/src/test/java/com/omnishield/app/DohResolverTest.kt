package com.omnishield.app

import com.omnishield.app.core.BypassMode
import com.omnishield.app.core.DnsPacketHelper
import com.omnishield.app.core.DohResolver
import com.omnishield.app.core.DohTransport
import com.omnishield.app.core.ProxyStats
import com.omnishield.app.core.ShieldConfig
import com.omnishield.app.core.SocketProtector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.InetAddress
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class DohResolverTest {

    @Test
    fun cachesValidResponseAndExpiresByTtlAndPreservesTransactionId() {
        val now = AtomicLong(1_000_000L)
        val calls = AtomicInteger(0)
        val stats = ProxyStats()
        val config = ShieldConfig(dohEnabled = true, splitDohSni = true, bypassMode = BypassMode.TLS_RECORD_SPLIT)

        val transport = DohTransport { query, _, _, bypassMode, _, _ ->
            calls.incrementAndGet()
            assertEquals(BypassMode.TLS_RECORD_SPLIT, bypassMode)
            DnsPacketHelper.buildSyntheticDnsResponse(
                queryPayload = query,
                addresses = listOf(InetAddress.getByName("93.184.216.34")),
                ttlSeconds = 30
            )
        }

        val resolver = DohResolver(
            configProvider = { config },
            socketProtector = SocketProtector.NO_OP,
            stats = stats,
            clockMs = { now.get() },
            transport = transport
        )

        val q1 = DnsPacketHelper.buildDnsQuery("cache.example", DnsPacketHelper.TYPE_A, transactionId = 0x1111)
        val r1 = resolver.resolveRawDnsQuery(q1)
        assertNotNull(r1)
        assertEquals(1, calls.get())
        assertEquals(0x1111, ((r1!![0].toInt() and 0xFF) shl 8) or (r1[1].toInt() and 0xFF))

        // Within 30s TTL -> cache hit & new transaction ID stamped
        now.addAndGet(15_000L)
        val q2 = DnsPacketHelper.buildDnsQuery("cache.example", DnsPacketHelper.TYPE_A, transactionId = 0x2222)
        val r2 = resolver.resolveRawDnsQuery(q2)
        assertNotNull(r2)
        assertEquals(1, calls.get())
        assertEquals(1L, stats.snapshot().dohCacheHits)
        assertEquals(0x2222, ((r2!![0].toInt() and 0xFF) shl 8) or (r2[1].toInt() and 0xFF))

        // Past 30s TTL -> re-queries upstream
        now.addAndGet(20_000L)
        val r3 = resolver.resolveRawDnsQuery(q2)
        assertNotNull(r3)
        assertEquals(2, calls.get())
    }

    @Test
    fun servfailIsNotCachedAndFailsOverToFallbackIp() {
        val seenIps = mutableListOf<String>()
        val stats = ProxyStats()
        val config = ShieldConfig(dohEnabled = true, fallbackToSystemDns = false)

        val transport = DohTransport { query, _, targetIp, _, _, _ ->
            seenIps.add(targetIp)
            if (targetIp == "1.1.1.1") {
                DnsPacketHelper.buildDnsErrorResponse(query, rcode = 2) // SERVFAIL
            } else {
                DnsPacketHelper.buildSyntheticDnsResponse(
                    queryPayload = query,
                    addresses = listOf(InetAddress.getByName("1.2.3.4")),
                    ttlSeconds = 60
                )
            }
        }

        val resolver = DohResolver(
            configProvider = { config },
            socketProtector = SocketProtector.NO_OP,
            stats = stats,
            transport = transport
        )

        val resolved = resolver.resolveHostWithSource("failover.example")
        assertEquals("DoH", resolved.source)
        assertEquals("1.2.3.4", resolved.addresses.first().hostAddress)
        assertEquals(listOf("1.1.1.1", "1.0.0.1"), seenIps)
        assertEquals(1L, stats.snapshot().dohErrors)
    }

    @Test
    fun readHttpResponseBodyDecodesChunkedAndRejectsOversizedChunk() {
        val payload = "chunked-doh-payload".toByteArray(StandardCharsets.US_ASCII)
        val chunked = buildString {
            append("HTTP/1.1 200 OK\r\n")
            append("Transfer-Encoding: chunked\r\n")
            append("Content-Type: application/dns-message\r\n\r\n")
            append("7\r\nchunked\r\n")
            append("c\r\n-doh-payload\r\n")
            append("0\r\n\r\n")
        }.toByteArray(StandardCharsets.US_ASCII)

        val decoded = DohResolver.readHttpResponseBody(ByteArrayInputStream(chunked))
        assertEquals(String(payload, StandardCharsets.US_ASCII), String(decoded, StandardCharsets.US_ASCII))

        val oversized = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n20000\r\n"
            .toByteArray(StandardCharsets.US_ASCII)
        try {
            DohResolver.readHttpResponseBody(ByteArrayInputStream(oversized))
            fail("Expected IOException for oversized chunk")
        } catch (_: IOException) {
            // expected
        }
    }
}
