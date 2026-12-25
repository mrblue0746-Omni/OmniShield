package com.omnishield.app.core

import java.net.Socket

fun interface SocketProtector {
    fun protect(socket: Socket): Boolean

    companion object {
        val NO_OP = SocketProtector { true }
    }
}
