package com.omnishield.app

import com.omnishield.app.core.DnsPacketHelper
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class DnsPacketHelperTest {

    @Test
    fun ipv4UdpDnsQueryAndResponseRoundTripPreservesTransactionIdAndChecksums() {
        val srcIp = byteArrayOf(10, 111, 222.toByte(), 1)
        val dstIp = byteArrayOf(10, 111, 222.toByte(), 2)
        val queryPayload = DnsPacketHelper.buildDnsQuery(
            domain = "example.com",
            queryType = DnsPacketHelper.TYPE_A,
            transactionId = 0xBEEF
        )
        val rawQueryPacket = DnsPacketHelper.buildIpv4UdpPacket(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = 54321,
            dstPort = 53,
            payload = queryPayload
        )

        val parsed = DnsPacketHelper.parseIpv4UdpDnsQuery(rawQueryPacket)
        assertNotNull(parsed)
        parsed!!
        assertEquals(0xBEEF, parsed.transactionId)
        assertEquals("example.com", parsed.queryDomain)
        assertEquals(DnsPacketHelper.TYPE_A, parsed.queryType)
        assertEquals(54321, parsed.srcPort)
        assertEquals(53, parsed.dstPort)
        assertArrayEquals(srcIp, parsed.srcIp)
        assertArrayEquals(dstIp, parsed.dstIp)

        // Verify IPv4 header checksum validates to 0
        assertEquals(0, DnsPacketHelper.computeInternetChecksum(rawQueryPacket, 0, 20))

        // Build DNS response with a different txId to verify buildIpv4UdpDnsResponse restores original txId
        val synthetic = DnsPacketHelper.buildSyntheticDnsResponse(
            queryPayload = DnsPacketHelper.buildDnsQuery("example.com", DnsPacketHelper.TYPE_A, transactionId = 0x0001),
            addresses = listOf(InetAddress.getByName("93.184.216.34")),
            ttlSeconds = 300
        )
        val respPacket = DnsPacketHelper.buildIpv4UdpDnsResponse(parsed, synthetic)

        // Verify swapped endpoints & valid IPv4 header checksum
        assertEquals(0, DnsPacketHelper.computeInternetChecksum(respPacket, 0, 20))
        assertArrayEquals(dstIp, respPacket.copyOfRange(12, 16))
        assertArrayEquals(srcIp, respPacket.copyOfRange(16, 20))
        val respSrcPort = ((respPacket[20].toInt() and 0xFF) shl 8) or (respPacket[21].toInt() and 0xFF)
        val respDstPort = ((respPacket[22].toInt() and 0xFF) shl 8) or (respPacket[23].toInt() and 0xFF)
        assertEquals(53, respSrcPort)
        assertEquals(54321, respDstPort)

        val respDns = respPacket.copyOfRange(28, respPacket.size)
        val txId = ((respDns[0].toInt() and 0xFF) shl 8) or (respDns[1].toInt() and 0xFF)
        assertEquals(0xBEEF, txId)

        val answers = DnsPacketHelper.parseDnsResponse(respDns)
        assertEquals(1, answers.size)
        assertEquals("example.com", answers[0].name)
        assertEquals(DnsPacketHelper.TYPE_A, answers[0].type)
        assertEquals("93.184.216.34", answers[0].addressString)
        assertEquals(300, answers[0].ttlSeconds)
        assertEquals(300, DnsPacketHelper.extractMinTtl(respDns))
    }

    @Test
    fun parseIpv4UdpDnsQueryReturnsNullForNonDnsPort() {
        val raw = DnsPacketHelper.buildIpv4UdpPacket(
            srcIp = byteArrayOf(10, 0, 0, 1),
            dstIp = byteArrayOf(10, 0, 0, 2),
            srcPort = 50000,
            dstPort = 443,
            payload = DnsPacketHelper.buildDnsQuery("example.com", DnsPacketHelper.TYPE_A)
        )
        assertNull(DnsPacketHelper.parseIpv4UdpDnsQuery(raw))
    }

    @Test
    fun extractMinTtlClampsToBounds() {
        val query = DnsPacketHelper.buildDnsQuery("lowttl.test", DnsPacketHelper.TYPE_A)
        val resp = DnsPacketHelper.buildSyntheticDnsResponse(
            queryPayload = query,
            addresses = listOf(InetAddress.getByName("1.2.3.4")),
            ttlSeconds = 5
        )
        assertTrue(DnsPacketHelper.extractMinTtl(resp) >= 30)
    }

    @Test
    fun parseIpv4UdpDnsQueryRejectsFragmentedPacket() {
        val raw = DnsPacketHelper.buildIpv4UdpPacket(
            srcIp = byteArrayOf(10, 111, 222.toByte(), 1),
            dstIp = byteArrayOf(10, 111, 222.toByte(), 2),
            srcPort = 54321,
            dstPort = 53,
            payload = DnsPacketHelper.buildDnsQuery("frag.example", DnsPacketHelper.TYPE_A)
        )
        // Set More Fragments (MF) bit (0x2000)
        raw[6] = 0x20
        raw[7] = 0x00
        assertNull(DnsPacketHelper.parseIpv4UdpDnsQuery(raw))
    }
}
