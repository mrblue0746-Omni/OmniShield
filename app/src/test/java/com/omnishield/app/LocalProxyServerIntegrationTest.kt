package com.omnishield.app

import com.omnishield.app.core.BypassMode
import com.omnishield.app.core.DohResolver
import com.omnishield.app.core.LocalProxyServer
import com.omnishield.app.core.ProxyStats
import com.omnishield.app.core.ShieldConfig
import com.omnishield.app.core.SocketProtector
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicReference

class LocalProxyServerIntegrationTest {

    private fun withEchoServer(block: (Int, AtomicReference<ByteArray>) -> Unit) {
        val receivedRef = AtomicReference(ByteArray(0))
        ServerSocket(0, 16, InetAddress.getByName("127.0.0.1")).use { echoServer ->
            val thread = Thread {
                runCatching {
                    echoServer.accept().use { sock ->
                        val out = sock.getOutputStream()
                        val input = sock.getInputStream()
                        val captured = ByteArrayOutputStream()
                        val buf = ByteArray(4096)
                        while (true) {
                            val n = input.read(buf)
                            if (n == -1) break
                            captured.write(buf, 0, n)
                            out.write(buf, 0, n)
                            out.flush()
                        }
                        receivedRef.set(captured.toByteArray())
                    }
                }
            }.apply { isDaemon = true; start() }
            block(echoServer.localPort, receivedRef)
            thread.join(3000)
        }
    }

    private fun startProxy(config: ShieldConfig): Pair<LocalProxyServer, ProxyStats> {
        val stats = ProxyStats()
        val resolver = DohResolver(
            configProvider = { config },
            socketProtector = SocketProtector.NO_OP,
            stats = stats,
            systemDnsLookup = { listOf(InetAddress.getByName("127.0.0.1")) }
        )
        val proxy = LocalProxyServer(
            configProvider = { config },
            dohResolver = resolver,
            socketProtector = SocketProtector.NO_OP,
            stats = stats
        )
        proxy.start(bindHost = "127.0.0.1", port = 0)
        return proxy to stats
    }

    private fun readHttpResponseHeader(socket: Socket): String {
        val out = ByteArrayOutputStream()
        val input = socket.getInputStream()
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

    @Test
    fun httpConnectSplitsTlsClientHelloAndRelaysEcho() {
        val hello = TestTlsFixtures.buildClientHello("example.org")
        val config = ShieldConfig(
            dohEnabled = false,
            bypassMode = BypassMode.TLS_RECORD_SPLIT,
            tcpChunkSize = 2
        )
        val (proxy, stats) = startProxy(config)
        try {
            withEchoServer { echoPort, received ->
                Socket("127.0.0.1", proxy.actualPort).use { client ->
                    client.soTimeout = 5000
                    val out = client.getOutputStream()
                    out.write("CONNECT 127.0.0.1:$echoPort HTTP/1.1\r\nHost: 127.0.0.1:$echoPort\r\n\r\n".toByteArray())
                    out.flush()

                    val resp = readHttpResponseHeader(client)
                    assertTrue(resp.contains("200"))

                    out.write(hello)
                    out.flush()
                    client.shutdownOutput()

                    val echoed = client.getInputStream().readBytes()
                    assertTrue(echoed.size > hello.size) // 2 TLS record headers = +5 bytes
                    assertEquals(0x16, echoed[0].toInt() and 0xFF)
                    assertFalse(String(echoed, StandardCharsets.US_ASCII).contains("example.org"))
                }
                Thread.sleep(100)
                assertTrue(received.get().size == hello.size + 5)
                assertTrue(stats.snapshot().tlsSplitCount >= 1)
            }
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun httpConnectDomainUsesResolverAndSplitsTls() {
        val hello = TestTlsFixtures.buildClientHello("split.example")
        val config = ShieldConfig(
            dohEnabled = false,
            bypassMode = BypassMode.TLS_RECORD_AND_TCP_SPLIT,
            tcpChunkSize = 4
        )
        val (proxy, stats) = startProxy(config)
        try {
            withEchoServer { echoPort, received ->
                Socket("127.0.0.1", proxy.actualPort).use { client ->
                    client.soTimeout = 5000
                    val out = client.getOutputStream()
                    out.write("CONNECT split.example:$echoPort HTTP/1.1\r\nHost: split.example:$echoPort\r\n\r\n".toByteArray())
                    out.flush()

                    val resp = readHttpResponseHeader(client)
                    assertTrue(resp.contains("200"))

                    out.write(hello)
                    out.flush()
                    client.shutdownOutput()

                    val echoed = client.getInputStream().readBytes()
                    assertEquals(hello.size + 5, echoed.size)
                }
                assertEquals(hello.size + 5, received.get().size)
                assertTrue(stats.snapshot().tlsSplitCount >= 1)
            }
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun plainHttpRequestObfuscatesHostHeader() {
        val config = ShieldConfig(
            dohEnabled = false,
            httpHeaderBypass = true
        )
        val (proxy, stats) = startProxy(config)
        try {
            withEchoServer { echoPort, received ->
                Socket("127.0.0.1", proxy.actualPort).use { client ->
                    client.soTimeout = 5000
                    val out = client.getOutputStream()
                    val req = "GET http://plain.test:$echoPort/ping HTTP/1.1\r\nHost: plain.test:$echoPort\r\nUser-Agent: junit\r\n\r\n"
                    out.write(req.toByteArray(StandardCharsets.US_ASCII))
                    out.flush()
                    client.shutdownOutput()

                    val echoed = String(client.getInputStream().readBytes(), StandardCharsets.US_ASCII)
                    assertTrue(echoed.startsWith("GET /ping HTTP/1.1\r\n"))
                    assertTrue(echoed.contains("\r\nhOsT: plain.test:$echoPort\r\n"))
                }
                assertTrue(String(received.get(), StandardCharsets.US_ASCII).contains("hOsT: plain.test:$echoPort"))
                assertTrue(stats.snapshot().httpBypassCount >= 1)
            }
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun socks5DomainConnectRelaysPayload() {
        val config = ShieldConfig(
            dohEnabled = false,
            bypassMode = BypassMode.NONE
        )
        val (proxy, _) = startProxy(config)
        try {
            withEchoServer { echoPort, _ ->
                Socket("127.0.0.1", proxy.actualPort).use { client ->
                    client.soTimeout = 5000
                    val out = client.getOutputStream()
                    val input = client.getInputStream()

                    // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
                    out.write(byteArrayOf(0x05, 0x01, 0x00))
                    out.flush()
                    val greetReply = ByteArray(2)
                    assertEquals(2, input.read(greetReply))
                    assertArrayEquals(byteArrayOf(0x05, 0x00), greetReply)

                    // CONNECT domain "socks.test"
                    val domain = "socks.test".toByteArray(StandardCharsets.US_ASCII)
                    val req = ByteArrayOutputStream().apply {
                        write(0x05); write(0x01); write(0x00); write(0x03)
                        write(domain.size); write(domain)
                        write((echoPort ushr 8) and 0xFF); write(echoPort and 0xFF)
                    }.toByteArray()
                    out.write(req)
                    out.flush()

                    val connReply = ByteArray(10)
                    assertEquals(10, input.read(connReply))
                    assertEquals(0x05, connReply[0].toInt() and 0xFF)
                    assertEquals(0x00, connReply[1].toInt() and 0xFF)

                    val payload = "hello-socks5-omnishield".toByteArray(StandardCharsets.US_ASCII)
                    out.write(payload)
                    out.flush()
                    client.shutdownOutput()

                    val echoed = input.readBytes()
                    assertArrayEquals(payload, echoed)
                }
            }
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun httpConnectReturns400OnInvalidTargetAnd502WhenUnreachable() {
        val (proxy, stats) = startProxy(ShieldConfig(dohEnabled = false))
        try {
            Socket("127.0.0.1", proxy.actualPort).use { client ->
                client.soTimeout = 5000
                client.getOutputStream().write("CONNECT bad:notaport HTTP/1.1\r\nHost: bad\r\n\r\n".toByteArray())
                client.getOutputStream().flush()
                assertTrue(readHttpResponseHeader(client).contains("400"))
            }

            val closedPort = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
            Socket("127.0.0.1", proxy.actualPort).use { client ->
                client.soTimeout = 5000
                client.getOutputStream().write("CONNECT 127.0.0.1:$closedPort HTTP/1.1\r\nHost: 127.0.0.1:$closedPort\r\n\r\n".toByteArray())
                client.getOutputStream().flush()
                assertTrue(readHttpResponseHeader(client).contains("502"))
            }
            assertTrue(stats.snapshot().failedConnections >= 2)
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun excludedDomainSkipsTlsSplitting() {
        val hello = TestTlsFixtures.buildClientHello("bank.example")
        val config = ShieldConfig(
            dohEnabled = false,
            bypassMode = BypassMode.TLS_RECORD_SPLIT,
            domainRuleMode = com.omnishield.app.core.DomainRuleMode.ALL_EXCEPT_EXCLUDED,
            domainRulesRaw = "bank.example"
        )
        val (proxy, stats) = startProxy(config)
        try {
            withEchoServer { echoPort, received ->
                Socket("127.0.0.1", proxy.actualPort).use { client ->
                    client.soTimeout = 5000
                    val out = client.getOutputStream()
                    out.write("CONNECT bank.example:$echoPort HTTP/1.1\r\nHost: bank.example:$echoPort\r\n\r\n".toByteArray())
                    out.flush()
                    assertTrue(readHttpResponseHeader(client).contains("200"))

                    out.write(hello)
                    out.flush()
                    client.shutdownOutput()
                    assertArrayEquals(hello, client.getInputStream().readBytes())
                }
                assertArrayEquals(hello, received.get())
                assertEquals(0L, stats.snapshot().tlsSplitCount)
            }
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun socks5Ipv4ConnectRelaysPayload() {
        val (proxy, _) = startProxy(ShieldConfig(dohEnabled = false, bypassMode = BypassMode.NONE))
        try {
            withEchoServer { echoPort, _ ->
                Socket("127.0.0.1", proxy.actualPort).use { client ->
                    client.soTimeout = 5000
                    val out = client.getOutputStream()
                    val input = client.getInputStream()
                    out.write(byteArrayOf(0x05, 0x01, 0x00))
                    out.flush()
                    assertArrayEquals(byteArrayOf(0x05, 0x00), input.readNBytes(2))

                    out.write(
                        byteArrayOf(
                            0x05, 0x01, 0x00, 0x01,
                            127, 0, 0, 1,
                            ((echoPort ushr 8) and 0xFF).toByte(),
                            (echoPort and 0xFF).toByte()
                        )
                    )
                    out.flush()
                    val reply = input.readNBytes(10)
                    assertEquals(0x00, reply[1].toInt() and 0xFF)

                    val msg = "ipv4-relay".toByteArray(StandardCharsets.US_ASCII)
                    out.write(msg)
                    out.flush()
                    client.shutdownOutput()
                    assertArrayEquals(msg, input.readBytes())
                }
            }
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun stopReturnsQuicklyWithActiveBlockedTunnel() {
        val (proxy, _) = startProxy(ShieldConfig(dohEnabled = false, bypassMode = BypassMode.NONE))
        val serverReady = java.util.concurrent.CountDownLatch(1)
        val serverSocket = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val serverThread = Thread {
            runCatching {
                serverSocket.accept().use { peer ->
                    serverReady.countDown()
                    // Block holding connection open until closed by proxy.stop()
                    peer.getInputStream().read()
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            Socket("127.0.0.1", proxy.actualPort).use { client ->
                client.soTimeout = 5000
                val out = client.getOutputStream()
                out.write("CONNECT 127.0.0.1:${serverSocket.localPort} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".toByteArray())
                out.flush()
                assertTrue(readHttpResponseHeader(client).contains("200"))
                assertTrue(serverReady.await(2, java.util.concurrent.TimeUnit.SECONDS))

                val startMs = System.currentTimeMillis()
                proxy.stop()
                val elapsedMs = System.currentTimeMillis() - startMs
                assertTrue("Expected instant stop (<500ms), took ${elapsedMs}ms", elapsedMs < 500L)
            }
        } finally {
            proxy.stop()
            runCatching { serverSocket.close() }
            serverThread.join(1000)
        }
    }
}
