package com.omnishield.app.tunnel

object NativeTunnel {
    interface Callback {
        fun protectSocket(fd: Int): Boolean
        fun resolveDns(query: ByteArray): ByteArray?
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
        socksPort: Int,
        blockQuic: Boolean,
        mtu: Int,
        callback: Callback
    ): Boolean

    external fun nativeStop()

    external fun nativeQuicBlockedCount(): Long

    external fun nativeResetCounters()

    external fun nativeVersion(): String
}
