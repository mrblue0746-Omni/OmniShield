package com.omnishield.app

import com.omnishield.app.core.BypassMode
import com.omnishield.app.core.FragmentingSocket
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket
import java.nio.charset.StandardCharsets

class FragmentingSocketTest {

    @Test
    fun fragmentedClientHelloWritesAreAssembledAndSplitIntoTwoTlsRecords() {
        val hello = TestTlsFixtures.buildClientHello("dns.google")
        val sink = ByteArrayOutputStream()
        var splits = 0

        val fakeDelegate = object : Socket() {
            override fun getOutputStream(): OutputStream = object : OutputStream() {
                override fun write(b: Int) = sink.write(b)
                override fun write(b: ByteArray, off: Int, len: Int) = sink.write(b, off, len)
            }

            override fun getInputStream(): InputStream = ByteArray(0).inputStream()
            override fun isConnected(): Boolean = true
            override fun isClosed(): Boolean = false
            override fun close() {}
        }

        val fragSocket = FragmentingSocket(
            delegate = fakeDelegate,
            bypassMode = BypassMode.TLS_RECORD_SPLIT,
            onTlsSplit = { splits++ }
        )

        val out = fragSocket.getOutputStream()
        // Write header in 2 pieces, then rest of ClientHello, then post-handshake app bytes
        out.write(hello, 0, 3)
        out.write(hello, 3, 2)
        out.write(hello, 5, hello.size - 5)
        val trailing = "POST /dns-query".toByteArray(StandardCharsets.US_ASCII)
        out.write(trailing)
        out.flush()

        assertEquals(1, splits)
        val written = sink.toByteArray()
        assertEquals(hello.size + 5 + trailing.size, written.size)
        assertEquals(0x16, written[0].toInt() and 0xFF)
        assertFalse(String(written, StandardCharsets.US_ASCII).contains("dns.google"))
        assertTrue(String(written, StandardCharsets.US_ASCII).endsWith("POST /dns-query"))

        // Verify reconstructed TLS payload equals original ClientHello payload
        val len1 = ((written[3].toInt() and 0xFF) shl 8) or (written[4].toInt() and 0xFF)
        val rec2Start = 5 + len1
        assertEquals(0x16, written[rec2Start].toInt() and 0xFF)
        val len2 = ((written[rec2Start + 3].toInt() and 0xFF) shl 8) or (written[rec2Start + 4].toInt() and 0xFF)
        val reconstructed = written.copyOfRange(5, 5 + len1) +
            written.copyOfRange(rec2Start + 5, rec2Start + 5 + len2)
        assertArrayEquals(hello.copyOfRange(5, hello.size), reconstructed)
    }
}
