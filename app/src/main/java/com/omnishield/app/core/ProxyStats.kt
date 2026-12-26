package com.omnishield.app.core

import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class ProxyStats(
    private val maxLogEntries: Int = ShieldConfig.MAX_LOG_ENTRIES
) {
    private val activeConnections = AtomicInteger(0)
    private val totalConnections = AtomicLong(0)
    private val bytesSent = AtomicLong(0)
    private val bytesReceived = AtomicLong(0)
    private val tlsSplitCount = AtomicLong(0)
    private val dohTlsSplitCount = AtomicLong(0)
    private val httpBypassCount = AtomicLong(0)
    private val dohQueries = AtomicLong(0)
    private val dohCacheHits = AtomicLong(0)
    private val dohErrors = AtomicLong(0)
    private val failedConnections = AtomicLong(0)

    private val nativeActiveConnections = AtomicInteger(0)
    private val nativeTotalConnections = AtomicLong(0)
    private val nativeBytesSent = AtomicLong(0)
    private val nativeBytesReceived = AtomicLong(0)
    private val nativeTlsSplitCount = AtomicLong(0)
    private val nativeHttpBypassCount = AtomicLong(0)
    private val nativeFailedConnections = AtomicLong(0)
    private val quicBlockedCount = AtomicLong(0)

    private val logIdSeq = AtomicLong(1)
    private val logVersion = AtomicLong(0)
    private val logLock = Any()
    private val logs = ArrayDeque<ConnectionLogEntry>(maxLogEntries)

    fun onConnectionOpened() {
        activeConnections.incrementAndGet()
        totalConnections.incrementAndGet()
    }

    fun onConnectionClosed() {
        val current = activeConnections.decrementAndGet()
        if (current < 0) activeConnections.set(0)
    }

    fun addBytesSent(count: Long) {
        if (count > 0) bytesSent.addAndGet(count)
    }

    fun addBytesReceived(count: Long) {
        if (count > 0) bytesReceived.addAndGet(count)
    }

    fun recordTlsSplit() {
        tlsSplitCount.incrementAndGet()
    }

    fun recordDohTlsSplit() {
        dohTlsSplitCount.incrementAndGet()
    }

    fun recordHttpBypass() {
        httpBypassCount.incrementAndGet()
    }

    fun recordDohQuery() {
        dohQueries.incrementAndGet()
    }

    fun recordDohCacheHit() {
        dohCacheHits.incrementAndGet()
    }

    fun recordDohError() {
        dohErrors.incrementAndGet()
    }

    fun recordFailedConnection() {
        failedConnections.incrementAndGet()
    }

    fun setNativeMetrics(values: LongArray) {
        if (values.size < 8) return
        nativeActiveConnections.set(values[0].coerceIn(0L, Int.MAX_VALUE.toLong()).toInt())
        nativeTotalConnections.set(values[1].coerceAtLeast(0L))
        nativeBytesSent.set(values[2].coerceAtLeast(0L))
        nativeBytesReceived.set(values[3].coerceAtLeast(0L))
        nativeTlsSplitCount.set(values[4].coerceAtLeast(0L))
        nativeHttpBypassCount.set(values[5].coerceAtLeast(0L))
        nativeFailedConnections.set(values[6].coerceAtLeast(0L))
        quicBlockedCount.set(values[7].coerceAtLeast(0L))
    }

    fun currentLogVersion(): Long = logVersion.get()

    fun log(
        enabled: Boolean,
        severity: LogSeverity,
        protocol: String,
        target: String,
        action: String,
        dnsSource: String = "-",
        latencyMs: Long = 0,
        detail: String = ""
    ) {
        if (!enabled) return
        val entry = ConnectionLogEntry(
            id = logIdSeq.getAndIncrement(),
            timestampMs = System.currentTimeMillis(),
            severity = severity,
            protocol = protocol,
            target = target,
            action = action,
            dnsSource = dnsSource,
            latencyMs = latencyMs.coerceAtLeast(0),
            detail = detail
        )
        synchronized(logLock) {
            if (logs.size >= maxLogEntries) {
                logs.removeFirst()
            }
            logs.addLast(entry)
            logVersion.incrementAndGet()
        }
    }

    fun snapshot(): ProxyStatsSnapshot = ProxyStatsSnapshot(
        activeConnections = activeConnections.get() + nativeActiveConnections.get(),
        totalConnections = totalConnections.get() + nativeTotalConnections.get(),
        bytesSent = bytesSent.get() + nativeBytesSent.get(),
        bytesReceived = bytesReceived.get() + nativeBytesReceived.get(),
        tlsSplitCount = tlsSplitCount.get() + nativeTlsSplitCount.get(),
        dohTlsSplitCount = dohTlsSplitCount.get(),
        httpBypassCount = httpBypassCount.get() + nativeHttpBypassCount.get(),
        dohQueries = dohQueries.get(),
        dohCacheHits = dohCacheHits.get(),
        dohErrors = dohErrors.get(),
        failedConnections = failedConnections.get() + nativeFailedConnections.get(),
        quicBlockedCount = quicBlockedCount.get()
    )

    /** Returns entries newest-first. */
    fun logsSnapshot(): List<ConnectionLogEntry> = synchronized(logLock) {
        logs.toList().asReversed()
    }

    /** Returns (version, entries) only when the log buffer has changed since [lastVersion]. */
    fun logsSnapshotIfChanged(lastVersion: Long): Pair<Long, List<ConnectionLogEntry>>? {
        val current = logVersion.get()
        if (current == lastVersion) return null
        return synchronized(logLock) {
            logVersion.get() to logs.toList().asReversed()
        }
    }

    fun clearLogs() {
        synchronized(logLock) {
            logs.clear()
            logVersion.incrementAndGet()
        }
    }

    fun resetCounters() {
        totalConnections.set(0)
        bytesSent.set(0)
        bytesReceived.set(0)
        tlsSplitCount.set(0)
        dohTlsSplitCount.set(0)
        httpBypassCount.set(0)
        dohQueries.set(0)
        dohCacheHits.set(0)
        dohErrors.set(0)
        failedConnections.set(0)
        nativeTotalConnections.set(0)
        nativeBytesSent.set(0)
        nativeBytesReceived.set(0)
        nativeTlsSplitCount.set(0)
        nativeHttpBypassCount.set(0)
        nativeFailedConnections.set(0)
        quicBlockedCount.set(0)
    }
}
