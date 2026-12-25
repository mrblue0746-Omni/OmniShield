package com.omnishield.app

import com.omnishield.app.core.BypassMode
import com.omnishield.app.core.DpiBypassEngine
import com.omnishield.app.core.TlsClientHelloParser
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets

class DpiBypassEngineTest {

    @Test
    fun splitTlsRecordPreservesExactPayloadAndSplitsInsideSni() {
        val hello = TestTlsFixtures.buildClientHello("example.org")
        val info = TlsClientHelloParser.parse(hello)
        assertNotNull(info)
        info!!

        val records = DpiBypassEngine.splitTlsRecord(hello)
        assertNotNull(records)
        records!!
        assertEquals(2, records.size)

        val rec1 = records[0]
        val rec2 = records[1]
        assertEquals(0x16, rec1[0].toInt() and 0xFF)
        assertEquals(0x16, rec2[0].toInt() and 0xFF)

        val len1 = ((rec1[3].toInt() and 0xFF) shl 8) or (rec1[4].toInt() and 0xFF)
        val len2 = ((rec2[3].toInt() and 0xFF) shl 8) or (rec2[4].toInt() and 0xFF)
        assertEquals(rec1.size - 5, len1)
        assertEquals(rec2.size - 5, len2)

        val payload1 = rec1.copyOfRange(5, rec1.size)
        val payload2 = rec2.copyOfRange(5, rec2.size)
        val combined = payload1 + payload2
        val originalPayload = hello.copyOfRange(5, hello.size)
        assertArrayEquals(originalPayload, combined)

        // Ensure neither record contains the full SNI string intact
        val fullSni = "example.org"
        assertFalse(String(payload1, StandardCharsets.US_ASCII).contains(fullSni))
        assertFalse(String(payload2, StandardCharsets.US_ASCII).contains(fullSni))
    }

    @Test
    fun recordAndTcpSplitPerformsMultipleFlushes() {
        val hello = TestTlsFixtures.buildClientHello("www.wikipedia.org")
        val sink = ByteArrayOutputStream()
        var flushCount = 0
        var splitCallbacks = 0

        val countingOut = object : OutputStream() {
            override fun write(b: Int) {
                sink.write(b)
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                sink.write(b, off, len)
            }

            override fun flush() {
                flushCount++
            }
        }

        val applied = DpiBypassEngine.writeClientHello(
            out = countingOut,
            data = hello,
            bypassMode = BypassMode.TLS_RECORD_AND_TCP_SPLIT,
            tcpChunkSize = 2,
            chunkDelayMs = 0,
            onTlsSplit = { splitCallbacks++ }
        )

        assertTrue(applied)
        assertEquals(1, splitCallbacks)
        assertTrue("Expected many flushes, got $flushCount", flushCount > 20)
        // Reconstructed bytes match the two split records
        val expected = DpiBypassEngine.splitTlsRecord(hello)!!.reduce { a, b -> a + b }
        assertArrayEquals(expected, sink.toByteArray())
    }

    @Test
    fun obfuscateHttpHostHeaderRewritesOnlyHostHeaderName() {
        val raw = "GET /host/check HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\nHost: keep-body"
            .toByteArray(StandardCharsets.US_ASCII)
        val result = DpiBypassEngine.obfuscateHttpHostHeader(raw)
        assertTrue(result.modified)
        val text = String(result.bytes, StandardCharsets.US_ASCII)
        assertTrue(text.contains("\r\nhOsT: example.com\r\n"))
        assertTrue(text.endsWith("Host: keep-body"))
        assertTrue(text.startsWith("GET /host/check HTTP/1.1\r\n"))
    }
}
