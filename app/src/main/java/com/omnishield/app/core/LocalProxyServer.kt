package com.omnishield.app.core

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class LocalProxyServer(
    private val configProvider: () -> ShieldConfig,
    private val dohResolver: DohResolver,
    private val socketProtector: SocketProtector = SocketProtector.NO_OP,
    val stats: ProxyStats = ProxyStats(),
    private val connectTimeoutMs: Int = ShieldConfig.CONNECT_TIMEOUT_MS,
    private val readTimeoutMs: Int = ShieldConfig.READ_TIMEOUT_MS,
    private val maxConcurrentConnections: Int = DEFAULT_MAX_CONCURRENT_CONNECTIONS
) {
    private val running = AtomicBoolean(false)
    @Volatile
    private var serverSocket: ServerSocket? = null
    @Volatile
    private var acceptThread: Thread? = null
    @Volatile
    private var workerPool: ExecutorService? = null
    @Volatile
    private var relayPool: ExecutorService? = null
    private val connectionSlots = Semaphore(maxConcurrentConnections)
    private val activeSockets = ConcurrentHashMap.newKeySet<Socket>()

    val isRunning: Boolean
        get() = running.get()

    val actualPort: Int
        get() = serverSocket?.localPort ?: -1

    val boundHost: String
        get() = serverSocket?.inetAddress?.hostAddress ?: configProvider().listenHost

    @Throws(IOException::class)
    fun start(bindHost: String? = null, port: Int? = null): Int {
        if (!running.compareAndSet(false, true)) {
            return actualPort
        }
        val cfg = configProvider()
        val targetHost = bindHost ?: cfg.listenHost
        val targetPort = port ?: cfg.listenPort

        try {
            val socket = ServerSocket()
            socket.reuseAddress = true
            socket.bind(InetSocketAddress(InetAddress.getByName(targetHost), targetPort), 128)
            serverSocket = socket

            val clientSeq = AtomicInteger(1)
            val clients = ThreadPoolExecutor(
                4,
                maxConcurrentConnections,
                60L,
                TimeUnit.SECONDS,
                SynchronousQueue(),
                { r -> Thread(r, "omnishield-proxy-${clientSeq.getAndIncrement()}").apply { isDaemon = true } },
                ThreadPoolExecutor.AbortPolicy()
            )
            val relaySeq = AtomicInteger(1)
            val relays = ThreadPoolExecutor(
                4,
                maxConcurrentConnections,
                60L,
                TimeUnit.SECONDS,
                SynchronousQueue(),
                { r -> Thread(r, "omnishield-relay-${relaySeq.getAndIncrement()}").apply { isDaemon = true } },
                ThreadPoolExecutor.AbortPolicy()
            )
            workerPool = clients
            relayPool = relays

            val thread = Thread({ acceptLoop(socket, clients) }, "omnishield-accept").apply {
                isDaemon = true
                start()
            }
            acceptThread = thread
            return socket.localPort
        } catch (e: IOException) {
            running.set(false)
            runCatching { serverSocket?.close() }
            serverSocket = null
            workerPool?.shutdownNow()
            relayPool?.shutdownNow()
            workerPool = null
            relayPool = null
            throw e
        }
    }

    fun stop(awaitTimeoutMs: Long = 0L) {
        if (!running.compareAndSet(true, false)) return
        val server = serverSocket
        serverSocket = null
        val accept = acceptThread
        acceptThread = null
        val clients = workerPool
        workerPool = null
        val relays = relayPool
        relayPool = null

        runCatching { server?.close() }
        dohResolver.cancelInFlight()
        activeSockets.forEach { runCatching { it.close() } }
        activeSockets.clear()
        accept?.interrupt()
        clients?.shutdownNow()
        relays?.shutdownNow()

        if (awaitTimeoutMs > 0L) {
            runCatching { clients?.awaitTermination(awaitTimeoutMs, TimeUnit.MILLISECONDS) }
            runCatching { relays?.awaitTermination(awaitTimeoutMs, TimeUnit.MILLISECONDS) }
        }
    }

    private fun acceptLoop(server: ServerSocket, pool: ExecutorService) {
        while (running.get() && !server.isClosed) {
            val client = try {
                server.accept()
            } catch (_: IOException) {
                if (!running.get()) break
                continue
            }
            if (!connectionSlots.tryAcquire()) {
                stats.recordFailedConnection()
                runCatching { client.close() }
                continue
            }
            try {
                pool.execute {
                    try {
                        handleClient(client)
                    } finally {
                        connectionSlots.release()
                    }
                }
            } catch (_: RejectedExecutionException) {
                connectionSlots.release()
                stats.recordFailedConnection()
                runCatching { client.close() }
            } catch (_: Exception) {
                connectionSlots.release()
                runCatching { client.close() }
            }
        }
    }

    private fun handleClient(client: Socket) {
        stats.onConnectionOpened()
        activeSockets.add(client)
        try {
            if (!running.get()) return
            client.tcpNoDelay = true
            client.soTimeout = readTimeoutMs
            val clientIn = BufferedInputStream(client.getInputStream(), 8192)
            val clientOut = client.getOutputStream()

            clientIn.mark(1)
            val firstByte = clientIn.read()
            if (firstByte == -1) return
            clientIn.reset()

            if (firstByte == 0x05) {
                handleSocks5(client, clientIn, clientOut)
            } else {
                handleHttp(client, clientIn, clientOut)
            }
        } catch (_: Exception) {
            // Client disconnected or timed out cleanly
        } finally {
            activeSockets.remove(client)
            runCatching { client.close() }
            stats.onConnectionClosed()
        }
    }

    private fun handleSocks5(client: Socket, clientIn: InputStream, clientOut: OutputStream) {
        val startMs = System.currentTimeMillis()
        val config = configProvider()

        val ver = clientIn.read()
        val nMethods = clientIn.read()
        if (ver != 0x05 || nMethods < 0) return

        val methods = ByteArray(nMethods)
        if (!readFully(clientIn, methods)) return
        val supportsNoAuth = methods.any { it.toInt() == 0x00 }
        if (!supportsNoAuth) {
            clientOut.write(byteArrayOf(0x05, 0xFF.toByte()))
            clientOut.flush()
            return
        }
        clientOut.write(byteArrayOf(0x05, 0x00))
        clientOut.flush()

        val reqHeader = ByteArray(4)
        if (!readFully(clientIn, reqHeader)) return
        if (reqHeader[0].toInt() != 0x05) return
        val cmd = reqHeader[1].toInt() and 0xFF
        val atyp = reqHeader[3].toInt() and 0xFF

        if (cmd != 0x01) {
            sendSocks5Reply(clientOut, 0x07) // Command not supported
            return
        }

        val targetHost = when (atyp) {
            0x01 -> { // IPv4
                val addr = ByteArray(4)
                if (!readFully(clientIn, addr)) return
                "${addr[0].toInt() and 0xFF}.${addr[1].toInt() and 0xFF}.${addr[2].toInt() and 0xFF}.${addr[3].toInt() and 0xFF}"
            }
            0x03 -> { // Domain name
                val len = clientIn.read()
                if (len <= 0) {
                    sendSocks5Reply(clientOut, 0x08)
                    return
                }
                val domainBytes = ByteArray(len)
                if (!readFully(clientIn, domainBytes)) return
                String(domainBytes, StandardCharsets.US_ASCII)
            }
            0x04 -> { // IPv6
                val addr = ByteArray(16)
                if (!readFully(clientIn, addr)) return
                runCatching { InetAddress.getByAddress(addr).hostAddress }.getOrNull() ?: run {
                    sendSocks5Reply(clientOut, 0x08)
                    return
                }
            }
            else -> {
                sendSocks5Reply(clientOut, 0x08)
                return
            }
        }

        val portBytes = ByteArray(2)
        if (!readFully(clientIn, portBytes)) return
        val targetPort = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)
        if (targetPort !in 1..65535) {
            sendSocks5Reply(clientOut, 0x04)
            return
        }

        val remoteConn = try {
            connectProtected(targetHost, targetPort)
        } catch (e: Exception) {
            stats.recordFailedConnection()
            stats.log(
                enabled = config.enableConnectionLogs,
                severity = LogSeverity.ERROR,
                protocol = "SOCKS5",
                target = "$targetHost:$targetPort",
                action = "Connect Failed",
                latencyMs = System.currentTimeMillis() - startMs,
                detail = e.message ?: e.javaClass.simpleName
            )
            sendSocks5Reply(clientOut, 0x05)
            return
        }

        sendSocks5Reply(clientOut, 0x00)
        val setupLatency = System.currentTimeMillis() - startMs
        val applyBypass = config.shouldBypassDomain(targetHost)

        useTrackedRemote(remoteConn.socket) { remote ->
            relayTunnel(
                client = client,
                clientIn = clientIn,
                clientOut = clientOut,
                remote = remote,
                protocol = "SOCKS5",
                target = "$targetHost:$targetPort",
                dnsSource = remoteConn.dnsSource,
                setupLatencyMs = setupLatency,
                config = config,
                applyBypass = applyBypass
            )
        }
    }

    private fun handleHttp(client: Socket, clientIn: InputStream, clientOut: OutputStream) {
        val startMs = System.currentTimeMillis()
        val config = configProvider()

        val headerBytes = readHttpHeaderBlock(clientIn) ?: return
        val headerText = String(headerBytes, StandardCharsets.ISO_8859_1)
        val lines = headerText.split("\r\n")
        val requestLine = lines.firstOrNull()?.trim().orEmpty()
        val parts = requestLine.split(' ').filter { it.isNotEmpty() }
        if (parts.size < 3) {
            sendHttpError(clientOut, 400, "Bad Request")
            return
        }

        val method = parts[0]
        val rawTarget = parts[1]
        val version = parts[2]

        if (method.equals("CONNECT", ignoreCase = true)) {
            val target = parseAuthority(rawTarget, defaultPort = 443)
            if (target == null) {
                sendHttpError(clientOut, 400, "Bad Request")
                stats.recordFailedConnection()
                return
            }

            val remoteConn = try {
                connectProtected(target.first, target.second)
            } catch (e: Exception) {
                stats.recordFailedConnection()
                stats.log(
                    enabled = config.enableConnectionLogs,
                    severity = LogSeverity.ERROR,
                    protocol = "HTTP CONNECT",
                    target = "${target.first}:${target.second}",
                    action = "Connect Failed",
                    latencyMs = System.currentTimeMillis() - startMs,
                    detail = e.message ?: e.javaClass.simpleName
                )
                sendHttpError(clientOut, 502, "Bad Gateway")
                return
            }

            clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
            clientOut.flush()

            val setupLatency = System.currentTimeMillis() - startMs
            val applyBypass = config.shouldBypassDomain(target.first)
            useTrackedRemote(remoteConn.socket) { remote ->
                relayTunnel(
                    client = client,
                    clientIn = clientIn,
                    clientOut = clientOut,
                    remote = remote,
                    protocol = "HTTP CONNECT",
                    target = "${target.first}:${target.second}",
                    dnsSource = remoteConn.dnsSource,
                    setupLatencyMs = setupLatency,
                    config = config,
                    applyBypass = applyBypass
                )
            }
        } else {
            // Plain HTTP forwarding
            val parsedHttp = parsePlainHttpTarget(method, rawTarget, version, lines)
            if (parsedHttp == null) {
                sendHttpError(clientOut, 400, "Bad Request")
                stats.recordFailedConnection()
                return
            }

            val remoteConn = try {
                connectProtected(parsedHttp.host, parsedHttp.port)
            } catch (e: Exception) {
                stats.recordFailedConnection()
                stats.log(
                    enabled = config.enableConnectionLogs,
                    severity = LogSeverity.ERROR,
                    protocol = "HTTP",
                    target = "${parsedHttp.host}:${parsedHttp.port}",
                    action = "Connect Failed",
                    latencyMs = System.currentTimeMillis() - startMs,
                    detail = e.message ?: e.javaClass.simpleName
                )
                sendHttpError(clientOut, 502, "Bad Gateway")
                return
            }

            val domainAllowed = config.shouldBypassDomain(parsedHttp.host)
            val outboundHeaderRaw = parsedHttp.rebuiltHeaderBytes
            val (finalHeader, hostObfuscated) = if (domainAllowed && config.httpHeaderBypass) {
                val res = DpiBypassEngine.obfuscateHttpHostHeader(outboundHeaderRaw)
                if (res.modified) stats.recordHttpBypass()
                res.bytes to res.modified
            } else {
                outboundHeaderRaw to false
            }

            val setupLatency = System.currentTimeMillis() - startMs
            val action = when {
                !domainAllowed -> "Rule Excluded"
                hostObfuscated -> "Host Obfuscated"
                else -> "Direct"
            }

            stats.log(
                enabled = config.enableConnectionLogs,
                severity = if (hostObfuscated) LogSeverity.SUCCESS else LogSeverity.INFO,
                protocol = "HTTP",
                target = "${parsedHttp.host}:${parsedHttp.port}",
                action = action,
                dnsSource = remoteConn.dnsSource,
                latencyMs = setupLatency,
                detail = if (hostObfuscated) "Rewrote Host: header to hOsT:" else "$method ${parsedHttp.originPath}"
            )

            useTrackedRemote(remoteConn.socket) { remote ->
                remote.tcpNoDelay = true
                remote.soTimeout = readTimeoutMs
                val remoteOut = remote.getOutputStream()
                remoteOut.write(finalHeader)
                remoteOut.flush()
                stats.addBytesSent(finalHeader.size.toLong())

                relayRawBidirectional(client, clientIn, clientOut, remote, remote.getInputStream(), remoteOut)
            }
        }
    }

    private fun relayTunnel(
        client: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        remote: Socket,
        protocol: String,
        target: String,
        dnsSource: String,
        setupLatencyMs: Long,
        config: ShieldConfig,
        applyBypass: Boolean
    ) {
        remote.tcpNoDelay = true
        remote.soTimeout = readTimeoutMs
        val remoteIn = remote.getInputStream()
        val remoteOut = remote.getOutputStream()

        val inboundDone = CountDownLatch(1)
        val inboundExecutor = relayPool ?: return
        try {
            inboundExecutor.execute {
                try {
                    copyStream(remoteIn, clientOut) { bytes -> stats.addBytesReceived(bytes) }
                    runCatching { client.shutdownOutput() }
                } finally {
                    inboundDone.countDown()
                }
            }
        } catch (_: Exception) {
            return
        }

        var didTlsSplit = false
        var detectedSni: String? = null
        try {
            val firstBuf = ByteArray(16_384)
            val firstRead = clientIn.read(firstBuf)
            if (firstRead > 0) {
                val firstByte = firstBuf[0].toInt() and 0xFF
                if (applyBypass && config.bypassMode != BypassMode.NONE && firstByte == 0x16) {
                    val assembled = assembleTlsRecord(firstBuf, firstRead, clientIn)
                    val info = TlsClientHelloParser.parse(assembled)
                    detectedSni = info?.sniHostName
                    val splitApplied = DpiBypassEngine.writeClientHello(
                        out = remoteOut,
                        data = assembled,
                        length = assembled.size,
                        bypassMode = config.bypassMode,
                        tcpChunkSize = config.tcpChunkSize,
                        chunkDelayMs = config.chunkDelayMs,
                        onTlsSplit = { stats.recordTlsSplit() }
                    )
                    didTlsSplit = splitApplied
                    stats.addBytesSent(assembled.size.toLong())
                } else {
                    remoteOut.write(firstBuf, 0, firstRead)
                    remoteOut.flush()
                    stats.addBytesSent(firstRead.toLong())
                }

                val action = when {
                    !applyBypass -> "Rule Excluded"
                    didTlsSplit -> config.bypassMode.shortLabel
                    else -> "Direct"
                }
                val detail = buildString {
                    if (detectedSni != null) append("SNI: ").append(detectedSni)
                    else append("Tunnel established")
                    if (didTlsSplit) append(" (chunk=${config.tcpChunkSize}, delay=${config.chunkDelayMs}ms)")
                }
                stats.log(
                    enabled = config.enableConnectionLogs,
                    severity = if (didTlsSplit) LogSeverity.SUCCESS else LogSeverity.INFO,
                    protocol = protocol,
                    target = target,
                    action = action,
                    dnsSource = dnsSource,
                    latencyMs = setupLatencyMs,
                    detail = detail
                )

                copyStream(clientIn, remoteOut) { bytes -> stats.addBytesSent(bytes) }
            }
        } catch (_: Exception) {
            // Stream closed or reset
        } finally {
            runCatching { remote.shutdownOutput() }
            runCatching { inboundDone.await(HALF_CLOSE_WAIT_MS, TimeUnit.MILLISECONDS) }
        }
    }

    private fun relayRawBidirectional(
        client: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        remote: Socket,
        remoteIn: InputStream,
        remoteOut: OutputStream
    ) {
        val inboundDone = CountDownLatch(1)
        val inboundExecutor = relayPool ?: return
        try {
            inboundExecutor.execute {
                try {
                    copyStream(remoteIn, clientOut) { bytes -> stats.addBytesReceived(bytes) }
                    runCatching { client.shutdownOutput() }
                    // Plain HTTP forwarding forces Connection: close, so close client socket
                    // once the server finishes responding so blocked clientIn.read() exits promptly.
                    runCatching { client.close() }
                } finally {
                    inboundDone.countDown()
                }
            }
        } catch (_: Exception) {
            return
        }

        try {
            copyStream(clientIn, remoteOut) { bytes -> stats.addBytesSent(bytes) }
        } finally {
            runCatching { remote.shutdownOutput() }
            runCatching { inboundDone.await(HALF_CLOSE_WAIT_MS, TimeUnit.MILLISECONDS) }
        }
    }

    private fun assembleTlsRecord(initialBuf: ByteArray, initialRead: Int, input: InputStream): ByteArray {
        val out = ByteArrayOutputStream(maxOf(initialRead, 512))
        out.write(initialBuf, 0, initialRead)

        val scratch = ByteArray(4096)
        while (out.size() < 5) {
            val n = input.read(scratch, 0, 5 - out.size())
            if (n <= 0) return out.toByteArray()
            out.write(scratch, 0, n)
        }

        val current = out.toByteArray()
        val expectedTotal = TlsClientHelloParser.peekRecordTotalLength(current) ?: return current
        val safeTarget = expectedTotal.coerceAtMost(16_389)
        while (out.size() < safeTarget) {
            val remaining = safeTarget - out.size()
            val n = input.read(scratch, 0, minOf(scratch.size, remaining))
            if (n <= 0) break
            out.write(scratch, 0, n)
        }
        return out.toByteArray()
    }

    private fun copyStream(input: InputStream, output: OutputStream, onBytes: (Long) -> Unit) {
        val buf = ByteArray(16_384)
        try {
            while (true) {
                val read = input.read(buf)
                if (read == -1) break
                output.write(buf, 0, read)
                output.flush()
                onBytes(read.toLong())
            }
        } catch (_: IOException) {
            // Peer closed or timed out
        }
    }

    private data class RemoteConnection(val socket: Socket, val dnsSource: String)

    private inline fun useTrackedRemote(socket: Socket, block: (Socket) -> Unit) {
        try {
            block(socket)
        } finally {
            activeSockets.remove(socket)
            runCatching { socket.close() }
        }
    }

    private fun connectProtected(host: String, port: Int): RemoteConnection {
        val resolved = dohResolver.resolveHostWithSource(host)
        var lastException: Exception? = null
        for (addr in resolved.addresses) {
            if (!running.get()) throw IOException("Proxy is stopping")
            val remote = Socket()
            activeSockets.add(remote)
            try {
                if (!running.get()) throw IOException("Proxy is stopping")
                socketProtector.protect(remote)
                remote.tcpNoDelay = true
                remote.connect(InetSocketAddress(addr, port), connectTimeoutMs)
                if (!running.get()) throw IOException("Proxy is stopping")
                return RemoteConnection(remote, resolved.source)
            } catch (e: Exception) {
                lastException = e
                activeSockets.remove(remote)
                runCatching { remote.close() }
            }
        }
        throw lastException ?: IOException("Unable to connect to $host:$port")
    }

    private fun readHttpHeaderBlock(input: InputStream): ByteArray? {
        val out = ByteArrayOutputStream(512)
        var state = 0
        while (out.size() < 65_536) {
            val b = input.read()
            if (b == -1) return null
            out.write(b)
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) return out.toByteArray() else if (b == '\r'.code) 1 else 0
                else -> 0
            }
        }
        return null
    }

    private data class ParsedHttpRequest(
        val host: String,
        val port: Int,
        val originPath: String,
        val rebuiltHeaderBytes: ByteArray
    )

    private fun parsePlainHttpTarget(
        method: String,
        rawTarget: String,
        version: String,
        lines: List<String>
    ): ParsedHttpRequest? {
        val host: String
        val port: Int
        val originPath: String

        if (rawTarget.startsWith("http://", ignoreCase = true) || rawTarget.startsWith("https://", ignoreCase = true)) {
            val uri = runCatching { URI(rawTarget) }.getOrNull() ?: return null
            val h = uri.host?.takeIf { it.isNotBlank() } ?: return null
            host = DomainRuleMatcher.stripBrackets(h)
            port = if (uri.port > 0) uri.port else if (uri.scheme.equals("https", true)) 443 else 80
            val path = uri.rawPath.takeIf { !it.isNullOrEmpty() } ?: "/"
            originPath = if (uri.rawQuery.isNullOrEmpty()) path else "$path?${uri.rawQuery}"
        } else {
            val hostHeader = lines.drop(1).firstOrNull { it.lowercase().startsWith("host:") }
                ?.substringAfter(':')?.trim() ?: return null
            val authority = parseAuthority(hostHeader, defaultPort = 80) ?: return null
            host = authority.first
            port = authority.second
            originPath = if (rawTarget.startsWith("/")) rawTarget else "/$rawTarget"
        }

        val rebuilt = StringBuilder()
        rebuilt.append(method).append(' ').append(originPath).append(' ').append(version).append("\r\n")
        var hasHost = false
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) continue
            val lower = line.lowercase()
            if (lower.startsWith("proxy-connection:")) continue
            if (lower.startsWith("connection:")) continue
            if (lower.startsWith("host:")) hasHost = true
            rebuilt.append(line).append("\r\n")
        }
        if (!hasHost) {
            val formattedHost = if (host.contains(':') && !host.startsWith("[")) "[$host]" else host
            val hostVal = if (port == 80) formattedHost else "$formattedHost:$port"
            rebuilt.append("Host: ").append(hostVal).append("\r\n")
        }
        rebuilt.append("Connection: close\r\n\r\n")

        return ParsedHttpRequest(
            host = host,
            port = port,
            originPath = originPath,
            rebuiltHeaderBytes = rebuilt.toString().toByteArray(StandardCharsets.ISO_8859_1)
        )
    }

    private fun parseAuthority(raw: String, defaultPort: Int): Pair<String, Int>? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        if (trimmed.startsWith("[")) {
            val closeBracket = trimmed.indexOf(']')
            if (closeBracket <= 1) return null
            val host = trimmed.substring(1, closeBracket)
            val rest = trimmed.substring(closeBracket + 1)
            val port = when {
                rest.isEmpty() -> defaultPort
                rest.startsWith(":") -> rest.substring(1).toIntOrNull() ?: return null
                else -> return null
            }
            return if (port in 1..65535) host to port else null
        }
        val colon = trimmed.lastIndexOf(':')
        if (colon == -1) {
            return trimmed to defaultPort
        }
        val host = trimmed.substring(0, colon).trim()
        val port = trimmed.substring(colon + 1).trim().toIntOrNull() ?: return null
        return if (host.isNotEmpty() && port in 1..65535) host to port else null
    }

    private fun sendHttpError(out: OutputStream, status: Int, reason: String) {
        runCatching {
            val body = "$status $reason\r\n"
            val response = "HTTP/1.1 $status $reason\r\nContent-Type: text/plain\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
            out.write(response.toByteArray(StandardCharsets.US_ASCII))
            out.flush()
        }
    }

    private fun sendSocks5Reply(out: OutputStream, rep: Int) {
        runCatching {
            out.write(byteArrayOf(0x05, rep.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
        }
    }

    private fun readFully(input: InputStream, dst: ByteArray): Boolean {
        var offset = 0
        while (offset < dst.size) {
            val n = input.read(dst, offset, dst.size - offset)
            if (n == -1) return false
            offset += n
        }
        return true
    }

    companion object {
        const val DEFAULT_MAX_CONCURRENT_CONNECTIONS = 128
        private const val HALF_CLOSE_WAIT_MS = 3_000L
    }
}
