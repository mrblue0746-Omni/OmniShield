package com.omnishield.app.core

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketAddress

/**
 * Socket wrapper used by DohResolver so DoH TLS ClientHello handshakes themselves
 * can be SNI-split before reaching the upstream resolver.
 */
class FragmentingSocket(
    private val delegate: Socket,
    private val bypassMode: BypassMode = BypassMode.TLS_RECORD_AND_TCP_SPLIT,
    private val tcpChunkSize: Int = ShieldConfig.DEFAULT_TCP_CHUNK_SIZE,
    private val chunkDelayMs: Int = ShieldConfig.DEFAULT_CHUNK_DELAY_MS,
    private val onTlsSplit: () -> Unit = {}
) : Socket() {

    private val wrappedOutputStream: OutputStream by lazy {
        FragmentingOutputStream(delegate.getOutputStream())
    }

    override fun getInputStream(): InputStream = delegate.getInputStream()

    override fun getOutputStream(): OutputStream = wrappedOutputStream

    override fun close() = delegate.close()

    override fun isClosed(): Boolean = delegate.isClosed

    override fun isConnected(): Boolean = delegate.isConnected

    override fun isBound(): Boolean = delegate.isBound

    override fun isInputShutdown(): Boolean = delegate.isInputShutdown

    override fun isOutputShutdown(): Boolean = delegate.isOutputShutdown

    override fun shutdownInput() = delegate.shutdownInput()

    override fun shutdownOutput() = delegate.shutdownOutput()

    override fun getInetAddress(): InetAddress? = delegate.inetAddress

    override fun getLocalAddress(): InetAddress = delegate.localAddress

    override fun getPort(): Int = delegate.port

    override fun getLocalPort(): Int = delegate.localPort

    override fun getRemoteSocketAddress(): SocketAddress? = delegate.remoteSocketAddress

    override fun getLocalSocketAddress(): SocketAddress? = delegate.localSocketAddress

    override fun setSoTimeout(timeout: Int) {
        delegate.soTimeout = timeout
    }

    override fun getSoTimeout(): Int = delegate.soTimeout

    override fun setTcpNoDelay(on: Boolean) {
        delegate.tcpNoDelay = on
    }

    override fun getTcpNoDelay(): Boolean = delegate.tcpNoDelay

    override fun setKeepAlive(on: Boolean) {
        delegate.keepAlive = on
    }

    override fun getKeepAlive(): Boolean = delegate.keepAlive

    override fun setSendBufferSize(size: Int) {
        delegate.sendBufferSize = size
    }

    override fun getSendBufferSize(): Int = delegate.sendBufferSize

    override fun setReceiveBufferSize(size: Int) {
        delegate.receiveBufferSize = size
    }

    override fun getReceiveBufferSize(): Int = delegate.receiveBufferSize

    private inner class FragmentingOutputStream(
        private val rawOut: OutputStream
    ) : OutputStream() {
        private var handshakeHandled = false
        private val buffer = ByteArrayOutputStream(512)
        private var expectedTotalLen: Int? = null

        override fun write(b: Int) {
            write(byteArrayOf(b.toByte()), 0, 1)
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            if (len <= 0) return
            if (handshakeHandled || bypassMode == BypassMode.NONE) {
                handshakeHandled = true
                rawOut.write(b, off, len)
                return
            }

            if (buffer.size() == 0 && (b[off].toInt() and 0xFF) != 0x16) {
                handshakeHandled = true
                rawOut.write(b, off, len)
                return
            }

            buffer.write(b, off, len)
            val snapshot = buffer.toByteArray()
            if (expectedTotalLen == null && snapshot.size >= 5) {
                val peek = TlsClientHelloParser.peekRecordTotalLength(snapshot)
                if (peek == null) {
                    handshakeHandled = true
                    buffer.reset()
                    rawOut.write(snapshot)
                    return
                }
                expectedTotalLen = peek
            }

            val target = expectedTotalLen
            if (target != null && snapshot.size >= target) {
                handshakeHandled = true
                buffer.reset()
                DpiBypassEngine.writeClientHello(
                    out = rawOut,
                    data = snapshot,
                    length = snapshot.size,
                    bypassMode = bypassMode,
                    tcpChunkSize = tcpChunkSize,
                    chunkDelayMs = chunkDelayMs,
                    onTlsSplit = onTlsSplit
                )
            } else if (snapshot.size > 16_389) {
                handshakeHandled = true
                buffer.reset()
                rawOut.write(snapshot)
            }
        }

        override fun flush() {
            if (!handshakeHandled && buffer.size() > 0) {
                val snapshot = buffer.toByteArray()
                val target = expectedTotalLen
                if (target != null && snapshot.size >= target) {
                    handshakeHandled = true
                    buffer.reset()
                    DpiBypassEngine.writeClientHello(
                        out = rawOut,
                        data = snapshot,
                        length = snapshot.size,
                        bypassMode = bypassMode,
                        tcpChunkSize = tcpChunkSize,
                        chunkDelayMs = chunkDelayMs,
                        onTlsSplit = onTlsSplit
                    )
                    return
                }
            }
            rawOut.flush()
        }

        override fun close() {
            if (!handshakeHandled && buffer.size() > 0) {
                val snapshot = buffer.toByteArray()
                buffer.reset()
                handshakeHandled = true
                runCatching { rawOut.write(snapshot) }
            }
            rawOut.close()
        }
    }
}
