package com.omnishield.app

import com.omnishield.app.core.TlsClientHelloParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets

class TlsClientHelloParserTest {

    @Test
    fun parseFindsExactSniOffsetAndSplitPoint() {
        val host = "cloudflare-dns.com"
        val hello = TestTlsFixtures.buildClientHello(host, recordMinor = 0x01)

        assertEquals(hello.size, TlsClientHelloParser.peekRecordTotalLength(hello))

        val info = TlsClientHelloParser.parse(hello)
        assertNotNull(info)
        info!!
        assertEquals(host, info.sniHostName)
        assertEquals(host.length, info.sniLength)
        assertEquals(
            host,
            String(hello, info.sniOffset, info.sniLength, StandardCharsets.US_ASCII)
        )
        assertTrue(info.splitIndex > info.sniOffset && info.splitIndex < info.sniOffset + info.sniLength)
    }

    @Test
    fun parseReturnsNullForNonTlsOrTruncatedOrNoSni() {
        val http = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".toByteArray(StandardCharsets.US_ASCII)
        assertNull(TlsClientHelloParser.parse(http))
        assertNull(TlsClientHelloParser.peekRecordTotalLength(http))

        val hello = TestTlsFixtures.buildClientHello("example.com")
        assertNull(TlsClientHelloParser.parse(hello.copyOf(hello.size - 1)))
        assertNull(TlsClientHelloParser.parse(ByteArray(3)))

        val noSni = TestTlsFixtures.buildClientHello(null)
        assertNull(TlsClientHelloParser.parse(noSni))
    }
}
