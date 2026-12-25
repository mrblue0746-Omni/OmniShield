package com.omnishield.app.core

import java.io.OutputStream

data class HttpBypassResult(
    val bytes: ByteArray,
    val modified: Boolean
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HttpBypassResult) return false
        return modified == other.modified && bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int = 31 * bytes.contentHashCode() + modified.hashCode()
}

object DpiBypassEngine {
    private val HOST_OBFUSCATED = byteArrayOf('h'.code.toByte(), 'O'.code.toByte(), 's'.code.toByte(), 'T'.code.toByte())

    /**
     * Splits a TLS ClientHello record into two valid RFC-compliant TLS handshake records
     * right inside the SNI hostname. Returns null if the input is not a parseable SNI ClientHello
     * or cannot be split cleanly into two non-empty payloads.
     */
    fun splitTlsRecord(data: ByteArray, length: Int = data.size): List<ByteArray>? {
        val safeLen = length.coerceAtMost(data.size)
        val info = TlsClientHelloParser.parse(data, safeLen) ?: return null
        val payloadStart = info.recordPayloadStart
        val payloadEnd = info.recordTotalLength
        val splitIdx = info.splitIndex
        if (splitIdx <= payloadStart || splitIdx >= payloadEnd) return null

        val part1Len = splitIdx - payloadStart
        val part2Len = payloadEnd - splitIdx
        if (part1Len <= 0 || part2Len <= 0) return null

        val rec1 = ByteArray(5 + part1Len)
        rec1[0] = 0x16
        rec1[1] = info.recordVersionMajor.toByte()
        rec1[2] = info.recordVersionMinor.toByte()
        rec1[3] = ((part1Len ushr 8) and 0xFF).toByte()
        rec1[4] = (part1Len and 0xFF).toByte()
        System.arraycopy(data, payloadStart, rec1, 5, part1Len)

        val rec2 = ByteArray(5 + part2Len)
        rec2[0] = 0x16
        rec2[1] = info.recordVersionMajor.toByte()
        rec2[2] = info.recordVersionMinor.toByte()
        rec2[3] = ((part2Len ushr 8) and 0xFF).toByte()
        rec2[4] = (part2Len and 0xFF).toByte()
        System.arraycopy(data, splitIdx, rec2, 5, part2Len)

        return if (safeLen > payloadEnd) {
            val trailing = data.copyOfRange(payloadEnd, safeLen)
            listOf(rec1, rec2, trailing)
        } else {
            listOf(rec1, rec2)
        }
    }

    fun writeClientHello(
        out: OutputStream,
        data: ByteArray,
        length: Int = data.size,
        bypassMode: BypassMode,
        tcpChunkSize: Int = ShieldConfig.DEFAULT_TCP_CHUNK_SIZE,
        chunkDelayMs: Int = ShieldConfig.DEFAULT_CHUNK_DELAY_MS,
        onTlsSplit: () -> Unit = {}
    ): Boolean {
        val safeLen = length.coerceAtMost(data.size)
        if (safeLen <= 0) return false

        val chunkSize = tcpChunkSize.coerceIn(ShieldConfig.MIN_CHUNK_SIZE, ShieldConfig.MAX_CHUNK_SIZE)
        val delayMs = chunkDelayMs.coerceIn(ShieldConfig.MIN_CHUNK_DELAY_MS, ShieldConfig.MAX_CHUNK_DELAY_MS).toLong()

        return when (bypassMode) {
            BypassMode.NONE -> {
                out.write(data, 0, safeLen)
                out.flush()
                false
            }
            BypassMode.TLS_RECORD_SPLIT -> {
                val records = splitTlsRecord(data, safeLen)
                if (records != null) {
                    for (record in records) {
                        out.write(record)
                        out.flush()
                    }
                    onTlsSplit()
                    true
                } else {
                    out.write(data, 0, safeLen)
                    out.flush()
                    false
                }
            }
            BypassMode.TCP_CHUNK_SPLIT -> {
                val isClientHello = isClientHelloRecord(data, safeLen)
                if (isClientHello) {
                    writeChunked(out, data, safeLen, chunkSize, delayMs)
                    onTlsSplit()
                    true
                } else {
                    out.write(data, 0, safeLen)
                    out.flush()
                    false
                }
            }
            BypassMode.TLS_RECORD_AND_TCP_SPLIT -> {
                val records = splitTlsRecord(data, safeLen)
                if (records != null) {
                    for (record in records) {
                        writeChunked(out, record, record.size, chunkSize, delayMs)
                    }
                    onTlsSplit()
                    true
                } else {
                    val isClientHello = isClientHelloRecord(data, safeLen)
                    if (isClientHello) {
                        writeChunked(out, data, safeLen, chunkSize, delayMs)
                        onTlsSplit()
                        true
                    } else {
                        out.write(data, 0, safeLen)
                        out.flush()
                        false
                    }
                }
            }
        }
    }

    private fun isClientHelloRecord(data: ByteArray, length: Int): Boolean {
        val total = TlsClientHelloParser.peekRecordTotalLength(data, 0, length) ?: return false
        return length >= 6 && total >= 6 && (data[5].toInt() and 0xFF) == 0x01
    }

    private fun writeChunked(
        out: OutputStream,
        data: ByteArray,
        length: Int,
        chunkSize: Int,
        delayMs: Long
    ) {
        var offset = 0
        while (offset < length) {
            val end = (offset + chunkSize).coerceAtMost(length)
            out.write(data, offset, end - offset)
            out.flush()
            offset = end
            if (offset < length && delayMs > 0L) {
                try {
                    Thread.sleep(delayMs)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    if (offset < length) {
                        out.write(data, offset, length - offset)
                        out.flush()
                    }
                    return
                }
            }
        }
    }

    /**
     * Rewrites the plain HTTP `Host:` header name to `hOsT:` without altering
     * the request line, header value, other headers, or request body.
     */
    fun obfuscateHttpHostHeader(data: ByteArray, length: Int = data.size): HttpBypassResult {
        val safeLen = length.coerceAtMost(data.size)
        val out = data.copyOf(safeLen)
        val headerEnd = findHeaderEnd(out, safeLen)
        var modified = false

        // Skip request line (first line)
        var lineStart = findNextLineStart(out, 0, headerEnd)
        while (lineStart in 0 until headerEnd) {
            if (matchesHostHeader(out, lineStart, headerEnd)) {
                System.arraycopy(HOST_OBFUSCATED, 0, out, lineStart, 4)
                modified = true
                break
            }
            lineStart = findNextLineStart(out, lineStart, headerEnd)
        }
        return HttpBypassResult(out, modified)
    }

    private fun findHeaderEnd(data: ByteArray, length: Int): Int {
        for (i in 0 until length - 3) {
            if (data[i] == '\r'.code.toByte() &&
                data[i + 1] == '\n'.code.toByte() &&
                data[i + 2] == '\r'.code.toByte() &&
                data[i + 3] == '\n'.code.toByte()
            ) {
                return i + 2
            }
        }
        for (i in 0 until length - 1) {
            if (data[i] == '\n'.code.toByte() && data[i + 1] == '\n'.code.toByte()) {
                return i + 1
            }
        }
        return length
    }

    private fun findNextLineStart(data: ByteArray, from: Int, limit: Int): Int {
        for (i in from until limit) {
            if (data[i] == '\n'.code.toByte()) return i + 1
        }
        return -1
    }

    private fun matchesHostHeader(data: ByteArray, pos: Int, limit: Int): Boolean {
        if (pos + 5 > limit) return false
        return (data[pos].toInt() or 0x20) == 'h'.code &&
            (data[pos + 1].toInt() or 0x20) == 'o'.code &&
            (data[pos + 2].toInt() or 0x20) == 's'.code &&
            (data[pos + 3].toInt() or 0x20) == 't'.code &&
            data[pos + 4] == ':'.code.toByte()
    }
}
