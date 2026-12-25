package com.omnishield.app.core

import java.nio.charset.StandardCharsets

data class TlsClientHelloInfo(
    val recordVersionMajor: Int,
    val recordVersionMinor: Int,
    val recordPayloadStart: Int,
    val recordPayloadLength: Int,
    val sniHostName: String,
    val sniOffset: Int,
    val sniLength: Int,
    val splitIndex: Int
) {
    val recordTotalLength: Int
        get() = recordPayloadStart + recordPayloadLength
}

object TlsClientHelloParser {
    private const val TLS_RECORD_HEADER_SIZE = 5
    private const val CONTENT_TYPE_HANDSHAKE = 0x16
    private const val HANDSHAKE_TYPE_CLIENT_HELLO = 0x01
    private const val EXTENSION_TYPE_SERVER_NAME = 0x0000
    private const val SNI_NAME_TYPE_HOST_NAME = 0x00
    private const val MAX_TLS_RECORD_PAYLOAD = 16_384

    fun peekRecordTotalLength(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): Int? {
        if (offset < 0 || length < TLS_RECORD_HEADER_SIZE || offset + length > data.size) return null
        val contentType = data[offset].toInt() and 0xFF
        val major = data[offset + 1].toInt() and 0xFF
        val minor = data[offset + 2].toInt() and 0xFF
        if (contentType != CONTENT_TYPE_HANDSHAKE || major != 0x03 || minor !in 0x00..0x04) return null
        val payloadLen = readUint16(data, offset + 3)
        if (payloadLen !in 1..MAX_TLS_RECORD_PAYLOAD) return null
        return TLS_RECORD_HEADER_SIZE + payloadLen
    }

    fun parse(data: ByteArray, length: Int = data.size): TlsClientHelloInfo? {
        val safeLen = length.coerceAtMost(data.size)
        if (safeLen < TLS_RECORD_HEADER_SIZE + 4) return null

        val contentType = data[0].toInt() and 0xFF
        val recordMajor = data[1].toInt() and 0xFF
        val recordMinor = data[2].toInt() and 0xFF
        if (contentType != CONTENT_TYPE_HANDSHAKE || recordMajor != 0x03 || recordMinor !in 0x00..0x04) {
            return null
        }

        val recordPayloadLength = readUint16(data, 3)
        if (recordPayloadLength < 4 || recordPayloadLength > MAX_TLS_RECORD_PAYLOAD) return null
        val recordEnd = TLS_RECORD_HEADER_SIZE + recordPayloadLength
        if (safeLen < recordEnd) return null

        var pos = TLS_RECORD_HEADER_SIZE
        val handshakeType = data[pos].toInt() and 0xFF
        if (handshakeType != HANDSHAKE_TYPE_CLIENT_HELLO) return null
        pos += 1

        val handshakeLength = readUint24(data, pos)
        pos += 3
        val handshakeEnd = pos + handshakeLength
        if (handshakeLength < 38 || handshakeEnd > recordEnd) return null

        // Legacy client_version (TLS 1.0 - 1.3 ClientHello uses 0x03, 0x00..0x04)
        val clientMajor = data[pos].toInt() and 0xFF
        val clientMinor = data[pos + 1].toInt() and 0xFF
        if (clientMajor != 0x03 || clientMinor !in 0x00..0x04) return null
        pos += 2

        // Random (32 bytes)
        pos += 32
        if (pos >= handshakeEnd) return null

        // Session ID
        val sessionIdLen = data[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > handshakeEnd) return null

        // Cipher suites
        val cipherSuitesLen = readUint16(data, pos)
        pos += 2 + cipherSuitesLen
        if (pos + 1 > handshakeEnd) return null

        // Compression methods
        val compressionLen = data[pos].toInt() and 0xFF
        pos += 1 + compressionLen
        if (pos + 2 > handshakeEnd) return null

        // Extensions
        val extensionsLen = readUint16(data, pos)
        pos += 2
        val extensionsEnd = pos + extensionsLen
        if (extensionsEnd > handshakeEnd) return null

        while (pos + 4 <= extensionsEnd) {
            val extType = readUint16(data, pos)
            val extLen = readUint16(data, pos + 2)
            pos += 4
            val extEnd = pos + extLen
            if (extEnd > extensionsEnd) return null

            if (extType == EXTENSION_TYPE_SERVER_NAME) {
                if (extLen < 2) return null
                val listLen = readUint16(data, pos)
                var sniPos = pos + 2
                val listEnd = sniPos + listLen
                if (listEnd > extEnd) return null

                while (sniPos + 3 <= listEnd) {
                    val nameType = data[sniPos].toInt() and 0xFF
                    val nameLen = readUint16(data, sniPos + 1)
                    sniPos += 3
                    val nameEnd = sniPos + nameLen
                    if (nameEnd > listEnd) return null

                    if (nameType == SNI_NAME_TYPE_HOST_NAME && nameLen > 0) {
                        val hostName = String(data, sniPos, nameLen, StandardCharsets.US_ASCII)
                        val splitIndex = sniPos + (nameLen / 2).coerceAtLeast(1)
                        return TlsClientHelloInfo(
                            recordVersionMajor = recordMajor,
                            recordVersionMinor = recordMinor,
                            recordPayloadStart = TLS_RECORD_HEADER_SIZE,
                            recordPayloadLength = recordPayloadLength,
                            sniHostName = hostName,
                            sniOffset = sniPos,
                            sniLength = nameLen,
                            splitIndex = splitIndex
                        )
                    }
                    sniPos = nameEnd
                }
                return null
            }
            pos = extEnd
        }

        return null
    }

    private fun readUint16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    private fun readUint24(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 16) or
            ((data[offset + 1].toInt() and 0xFF) shl 8) or
            (data[offset + 2].toInt() and 0xFF)
}
