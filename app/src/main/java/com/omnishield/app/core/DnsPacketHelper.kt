package com.omnishield.app.core

import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.nio.charset.StandardCharsets

data class DnsQuestion(
    val domain: String,
    val type: Int,
    val qClass: Int,
    val questionEndOffset: Int
)

data class DnsQueryPacket(
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dnsPayload: ByteArray,
    val transactionId: Int,
    val question: DnsQuestion?
) {
    val queryDomain: String? get() = question?.domain
    val queryType: Int get() = question?.type ?: 0

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DnsQueryPacket) return false
        return srcIp.contentEquals(other.srcIp) &&
            dstIp.contentEquals(other.dstIp) &&
            srcPort == other.srcPort &&
            dstPort == other.dstPort &&
            dnsPayload.contentEquals(other.dnsPayload) &&
            transactionId == other.transactionId &&
            question == other.question
    }

    override fun hashCode(): Int {
        var result = srcIp.contentHashCode()
        result = 31 * result + dstIp.contentHashCode()
        result = 31 * result + srcPort
        result = 31 * result + dstPort
        result = 31 * result + dnsPayload.contentHashCode()
        result = 31 * result + transactionId
        result = 31 * result + (question?.hashCode() ?: 0)
        return result
    }
}

data class DnsAnswerRecord(
    val name: String,
    val type: Int,
    val ttlSeconds: Int,
    val rdata: ByteArray,
    val addressString: String?
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DnsAnswerRecord) return false
        return name == other.name &&
            type == other.type &&
            ttlSeconds == other.ttlSeconds &&
            rdata.contentEquals(other.rdata) &&
            addressString == other.addressString
    }

    override fun hashCode(): Int {
        var result = name.hashCode()
        result = 31 * result + type
        result = 31 * result + ttlSeconds
        result = 31 * result + rdata.contentHashCode()
        result = 31 * result + (addressString?.hashCode() ?: 0)
        return result
    }
}

object DnsPacketHelper {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    const val CLASS_IN = 1
    private const val PROTO_UDP = 17
    private const val DNS_PORT = 53
    private const val MAX_NAME_JUMPS = 16

    fun parseIpv4UdpDnsQuery(packet: ByteArray, length: Int = packet.size): DnsQueryPacket? {
        val safeLen = length.coerceAtMost(packet.size)
        if (safeLen < 28) return null

        val versionIhl = packet[0].toInt() and 0xFF
        val version = versionIhl ushr 4
        val ihl = (versionIhl and 0x0F) * 4
        if (version != 4 || ihl < 20 || safeLen < ihl + 8) return null

        val totalLen = readUint16(packet, 2)
        if (totalLen < ihl + 8 || totalLen > safeLen) return null

        val flagsAndOffset = readUint16(packet, 6)
        if ((flagsAndOffset and 0x3FFF) != 0) return null

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != PROTO_UDP) return null

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        val srcPort = readUint16(packet, ihl)
        val dstPort = readUint16(packet, ihl + 2)
        val udpLen = readUint16(packet, ihl + 4)
        if (dstPort != DNS_PORT || udpLen < 8 || ihl + udpLen > totalLen) return null

        val dnsStart = ihl + 8
        val dnsLen = udpLen - 8
        if (dnsLen < 12) return null

        val dnsPayload = packet.copyOfRange(dnsStart, dnsStart + dnsLen)
        val flags = readUint16(dnsPayload, 2)
        val isQuery = (flags and 0x8000) == 0
        if (!isQuery) return null

        val txId = readUint16(dnsPayload, 0)
        val question = parseQuestion(dnsPayload)
        return DnsQueryPacket(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            dnsPayload = dnsPayload,
            transactionId = txId,
            question = question
        )
    }

    fun buildIpv4UdpDnsResponse(query: DnsQueryPacket, dnsResponse: ByteArray): ByteArray {
        val patchedResponse = dnsResponse.copyOf()
        if (patchedResponse.size >= 2 && query.dnsPayload.size >= 2) {
            patchedResponse[0] = query.dnsPayload[0]
            patchedResponse[1] = query.dnsPayload[1]
        }
        return buildIpv4UdpPacket(
            srcIp = query.dstIp,
            dstIp = query.srcIp,
            srcPort = query.dstPort,
            dstPort = query.srcPort,
            payload = patchedResponse
        )
    }

    fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        require(srcIp.size == 4 && dstIp.size == 4) { "IPv4 addresses must be 4 bytes" }
        val ipHeaderLen = 20
        val udpLen = 8 + payload.size
        val totalLen = ipHeaderLen + udpLen
        val packet = ByteArray(totalLen)

        // IPv4 header
        packet[0] = 0x45
        packet[1] = 0x00
        writeUint16(packet, 2, totalLen)
        writeUint16(packet, 4, 0)
        writeUint16(packet, 6, 0x4000) // Don't fragment
        packet[8] = 64 // TTL
        packet[9] = PROTO_UDP.toByte()
        writeUint16(packet, 10, 0)
        System.arraycopy(srcIp, 0, packet, 12, 4)
        System.arraycopy(dstIp, 0, packet, 16, 4)

        val ipChecksum = computeInternetChecksum(packet, 0, ipHeaderLen)
        writeUint16(packet, 10, ipChecksum)

        // UDP header
        writeUint16(packet, ipHeaderLen, srcPort)
        writeUint16(packet, ipHeaderLen + 2, dstPort)
        writeUint16(packet, ipHeaderLen + 4, udpLen)
        writeUint16(packet, ipHeaderLen + 6, 0)
        System.arraycopy(payload, 0, packet, ipHeaderLen + 8, payload.size)

        val udpChecksum = computeUdpIpv4Checksum(packet, ipHeaderLen, udpLen, srcIp, dstIp)
        writeUint16(packet, ipHeaderLen + 6, if (udpChecksum == 0) 0xFFFF else udpChecksum)

        return packet
    }

    fun buildDnsQuery(domain: String, queryType: Int, transactionId: Int = 0x1234): ByteArray {
        val out = ByteArrayOutputStream(64)
        // Header (12 bytes)
        out.write((transactionId ushr 8) and 0xFF)
        out.write(transactionId and 0xFF)
        out.write(0x01) // RD = 1
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x00) // ANCOUNT = 0
        out.write(0x00); out.write(0x00) // NSCOUNT = 0
        out.write(0x00); out.write(0x00) // ARCOUNT = 0

        val normalized = domain.trim().trimEnd('.')
        if (normalized.isNotEmpty()) {
            for (label in normalized.split('.')) {
                val bytes = label.toByteArray(StandardCharsets.US_ASCII)
                val len = bytes.size.coerceAtMost(63)
                out.write(len)
                out.write(bytes, 0, len)
            }
        }
        out.write(0x00)
        out.write((queryType ushr 8) and 0xFF)
        out.write(queryType and 0xFF)
        out.write(0x00); out.write(CLASS_IN)
        return out.toByteArray()
    }

    fun parseQuestion(dnsPayload: ByteArray, length: Int = dnsPayload.size): DnsQuestion? {
        val safeLen = length.coerceAtMost(dnsPayload.size)
        if (safeLen < 12) return null
        val qdCount = readUint16(dnsPayload, 4)
        if (qdCount < 1) return null
        val nameResult = readDomainName(dnsPayload, 12, safeLen) ?: return null
        val offset = nameResult.second
        if (offset + 4 > safeLen) return null
        val qType = readUint16(dnsPayload, offset)
        val qClass = readUint16(dnsPayload, offset + 2)
        return DnsQuestion(
            domain = nameResult.first,
            type = qType,
            qClass = qClass,
            questionEndOffset = offset + 4
        )
    }

    fun parseDnsResponse(dnsPayload: ByteArray, length: Int = dnsPayload.size): List<DnsAnswerRecord> {
        val safeLen = length.coerceAtMost(dnsPayload.size)
        if (safeLen < 12) return emptyList()
        val qdCount = readUint16(dnsPayload, 4)
        val anCount = readUint16(dnsPayload, 6)
        var offset = 12

        repeat(qdCount) {
            val nameResult = readDomainName(dnsPayload, offset, safeLen) ?: return emptyList()
            offset = nameResult.second + 4
            if (offset > safeLen) return emptyList()
        }

        val answers = mutableListOf<DnsAnswerRecord>()
        repeat(anCount) {
            if (offset >= safeLen) return answers
            val nameResult = readDomainName(dnsPayload, offset, safeLen) ?: return answers
            val name = nameResult.first
            offset = nameResult.second
            if (offset + 10 > safeLen) return answers

            val type = readUint16(dnsPayload, offset)
            val ttl = readUint32(dnsPayload, offset + 4).coerceAtLeast(0L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            val rdLen = readUint16(dnsPayload, offset + 8)
            offset += 10
            if (offset + rdLen > safeLen) return answers

            val rdata = dnsPayload.copyOfRange(offset, offset + rdLen)
            offset += rdLen

            val addrStr = when {
                type == TYPE_A && rdata.size == 4 ->
                    "${rdata[0].toInt() and 0xFF}.${rdata[1].toInt() and 0xFF}.${rdata[2].toInt() and 0xFF}.${rdata[3].toInt() and 0xFF}"
                type == TYPE_AAAA && rdata.size == 16 ->
                    runCatching { InetAddress.getByAddress(rdata).hostAddress }.getOrNull()
                else -> null
            }

            answers.add(
                DnsAnswerRecord(
                    name = name,
                    type = type,
                    ttlSeconds = ttl,
                    rdata = rdata,
                    addressString = addrStr
                )
            )
        }
        return answers
    }

    fun extractAddresses(dnsPayload: ByteArray, queryType: Int? = null): List<InetAddress> {
        val answers = parseDnsResponse(dnsPayload)
        val addresses = mutableListOf<InetAddress>()
        for (rr in answers) {
            if (queryType != null && rr.type != queryType) continue
            if ((rr.type == TYPE_A && rr.rdata.size == 4) || (rr.type == TYPE_AAAA && rr.rdata.size == 16)) {
                runCatching { InetAddress.getByAddress(rr.rdata) }.getOrNull()?.let { addresses.add(it) }
            }
        }
        return addresses
    }

    fun extractMinTtl(dnsPayload: ByteArray, defaultTtl: Int = 60): Int {
        val answers = parseDnsResponse(dnsPayload)
        val minTtl = answers.minOfOrNull { it.ttlSeconds } ?: defaultTtl
        return minTtl.coerceIn(30, 3600)
    }

    fun stampTransactionId(dnsPayload: ByteArray, txIdBytes: ByteArray): ByteArray {
        val copy = dnsPayload.copyOf()
        if (copy.size >= 2 && txIdBytes.size >= 2) {
            copy[0] = txIdBytes[0]
            copy[1] = txIdBytes[1]
        }
        return copy
    }

    fun buildDnsErrorResponse(queryPayload: ByteArray, rcode: Int = 2): ByteArray {
        val question = parseQuestion(queryPayload)
        val qEnd = question?.questionEndOffset ?: 12.coerceAtMost(queryPayload.size)
        val out = ByteArray(qEnd.coerceAtLeast(12))
        if (queryPayload.size >= 2) {
            out[0] = queryPayload[0]
            out[1] = queryPayload[1]
        }
        val rd = if (queryPayload.size >= 3) (queryPayload[2].toInt() and 0x01) else 1
        out[2] = (0x80 or rd).toByte() // QR=1
        out[3] = (0x80 or (rcode and 0x0F)).toByte() // RA=1, RCODE
        if (question != null && qEnd <= queryPayload.size) {
            out[4] = 0x00; out[5] = 0x01 // QDCOUNT = 1
            System.arraycopy(queryPayload, 12, out, 12, qEnd - 12)
        }
        return out
    }

    fun buildSyntheticDnsResponse(
        queryPayload: ByteArray,
        addresses: List<InetAddress>,
        ttlSeconds: Int = 60
    ): ByteArray {
        val question = parseQuestion(queryPayload) ?: return buildDnsErrorResponse(queryPayload, rcode = 2)
        val matching = addresses.filter { addr ->
            (question.type == TYPE_A && addr is Inet4Address) ||
                (question.type == TYPE_AAAA && addr is Inet6Address)
        }
        val out = ByteArrayOutputStream(question.questionEndOffset + matching.size * 28)
        // Header
        out.write(queryPayload[0].toInt() and 0xFF)
        out.write(queryPayload[1].toInt() and 0xFF)
        val rd = queryPayload[2].toInt() and 0x01
        out.write(0x80 or rd) // QR=1
        out.write(0x80) // RA=1, NOERROR
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write((matching.size ushr 8) and 0xFF); out.write(matching.size and 0xFF) // ANCOUNT
        out.write(0x00); out.write(0x00) // NSCOUNT
        out.write(0x00); out.write(0x00) // ARCOUNT

        // Copy question verbatim
        out.write(queryPayload, 12, question.questionEndOffset - 12)

        val safeTtl = ttlSeconds.coerceIn(30, 3600)
        for (addr in matching) {
            val raw = addr.address
            out.write(0xC0); out.write(0x0C) // pointer to QNAME at offset 12
            out.write((question.type ushr 8) and 0xFF); out.write(question.type and 0xFF)
            out.write(0x00); out.write(CLASS_IN)
            out.write((safeTtl ushr 24) and 0xFF)
            out.write((safeTtl ushr 16) and 0xFF)
            out.write((safeTtl ushr 8) and 0xFF)
            out.write(safeTtl and 0xFF)
            out.write((raw.size ushr 8) and 0xFF); out.write(raw.size and 0xFF)
            out.write(raw)
        }
        return out.toByteArray()
    }

    fun computeInternetChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += readUint16(data, i).toLong()
            i += 2
        }
        if (i < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun computeUdpIpv4Checksum(
        packet: ByteArray,
        udpOffset: Int,
        udpLength: Int,
        srcIp: ByteArray,
        dstIp: ByteArray
    ): Int {
        val pseudo = ByteArray(12 + udpLength)
        System.arraycopy(srcIp, 0, pseudo, 0, 4)
        System.arraycopy(dstIp, 0, pseudo, 4, 4)
        pseudo[8] = 0
        pseudo[9] = PROTO_UDP.toByte()
        writeUint16(pseudo, 10, udpLength)
        System.arraycopy(packet, udpOffset, pseudo, 12, udpLength)
        return computeInternetChecksum(pseudo, 0, pseudo.size)
    }

    private fun readDomainName(data: ByteArray, startOffset: Int, limit: Int): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var offset = startOffset
        var endOffset = -1
        var jumped = false
        var jumps = 0

        while (true) {
            if (offset >= limit) return null
            val len = data[offset].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) endOffset = offset + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (offset + 1 >= limit) return null
                if (++jumps > MAX_NAME_JUMPS) return null
                val ptr = ((len and 0x3F) shl 8) or (data[offset + 1].toInt() and 0xFF)
                if (!jumped) {
                    endOffset = offset + 2
                    jumped = true
                }
                offset = ptr
            } else {
                if ((len and 0xC0) != 0) return null
                offset += 1
                if (offset + len > limit) return null
                labels.add(String(data, offset, len, StandardCharsets.US_ASCII))
                offset += len
            }
        }
        return labels.joinToString(".") to endOffset
    }

    private fun readUint16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    private fun readUint32(data: ByteArray, offset: Int): Long =
        ((data[offset].toLong() and 0xFF) shl 24) or
            ((data[offset + 1].toLong() and 0xFF) shl 16) or
            ((data[offset + 2].toLong() and 0xFF) shl 8) or
            (data[offset + 3].toLong() and 0xFF)

    private fun writeUint16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 1] = (value and 0xFF).toByte()
    }
}
