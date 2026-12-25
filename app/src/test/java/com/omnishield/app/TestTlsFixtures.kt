package com.omnishield.app

import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

internal object TestTlsFixtures {
    fun buildClientHello(sniHost: String?, recordMinor: Int = 0x01): ByteArray {
        val extBytes = if (sniHost != null) {
            val hostBytes = sniHost.toByteArray(StandardCharsets.US_ASCII)
            val sniEntryLen = 1 + 2 + hostBytes.size
            val sniExtBody = ByteArrayOutputStream().apply {
                write((sniEntryLen ushr 8) and 0xFF); write(sniEntryLen and 0xFF)
                write(0x00) // host_name
                write((hostBytes.size ushr 8) and 0xFF); write(hostBytes.size and 0xFF)
                write(hostBytes)
            }.toByteArray()
            ByteArrayOutputStream().apply {
                write(0x00); write(0x00) // extension type: server_name
                write((sniExtBody.size ushr 8) and 0xFF); write(sniExtBody.size and 0xFF)
                write(sniExtBody)
            }.toByteArray()
        } else {
            ByteArray(0)
        }

        val body = ByteArrayOutputStream().apply {
            // legacy_version TLS 1.2 (0x0303)
            write(0x03); write(0x03)
            // random (32 bytes)
            write(ByteArray(32) { it.toByte() })
            // session_id length = 0
            write(0x00)
            // cipher_suites (2 suites = 4 bytes)
            write(0x00); write(0x04)
            write(0x13); write(0x01)
            write(0xC0); write(0x2F)
            // compression_methods (null = 1 byte)
            write(0x01); write(0x00)
            // extensions
            write((extBytes.size ushr 8) and 0xFF); write(extBytes.size and 0xFF)
            write(extBytes)
        }.toByteArray()

        val handshake = ByteArrayOutputStream().apply {
            write(0x01) // ClientHello
            write((body.size ushr 16) and 0xFF)
            write((body.size ushr 8) and 0xFF)
            write(body.size and 0xFF)
            write(body)
        }.toByteArray()

        return ByteArrayOutputStream().apply {
            write(0x16) // Handshake
            write(0x03); write(recordMinor)
            write((handshake.size ushr 8) and 0xFF); write(handshake.size and 0xFF)
            write(handshake)
        }.toByteArray()
    }
}
