package com.omnishield.app.tunnel

object NativeTunnel {
    interface Callback {
        fun protectSocket(fd: Int): Boolean
        fun resolveDns(query: ByteArray): ByteArray?
        fun onLog(
            severity: Int,
            protocol: String,
            target: String,
            action: String,
            latencyMs: Long,
            detail: String
        )
    }

    val isAvailable: Boolean
    val loadError: String?

    init {
        var loaded = false
        var err: String? = null
        try {
            System.loadLibrary("omnishield_tunnel")
            loaded = true
        } catch (t: Throwable) {
            err = t.message ?: t.javaClass.simpleName
        }
        isAvailable = loaded
        loadError = err
    }

    external fun nativeStart(
        tunFd: Int,
        mtu: Int,
        bypassMode: Int,
        tcpChunkSize: Int,
        chunkDelayMs: Int,
        httpHeaderBypass: Boolean,
        blockQuic: Boolean,
        domainRuleMode: Int,
        domainRulesRaw: String,
        enableLogs: Boolean,
        callback: Callback
    ): Boolean

    external fun nativeUpdateConfig(
        bypassMode: Int,
        tcpChunkSize: Int,
        chunkDelayMs: Int,
        httpHeaderBypass: Boolean,
        blockQuic: Boolean,
        domainRuleMode: Int,
        domainRulesRaw: String,
        enableLogs: Boolean
    )

    external fun nativeStop()

    /**
     * Returns `[active, total, bytesSent, bytesReceived, tlsSplits, httpBypasses, failedConns, quicBlocked]`.
     */
    external fun nativeGetStats(): LongArray?

    external fun nativeResetCounters()

    external fun nativeVersion(): String
}
