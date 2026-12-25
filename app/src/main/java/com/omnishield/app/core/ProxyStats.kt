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

    fun setQuicBlockedCount(count: Long) {
        quicBlockedCount.set(count.coerceAtLeast(0L))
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
        activeConnections = activeConnections.get(),
        totalConnections = totalConnections.get(),
        bytesSent = bytesSent.get(),
        bytesReceived = bytesReceived.get(),
        tlsSplitCount = tlsSplitCount.get(),
        dohTlsSplitCount = dohTlsSplitCount.get(),
        httpBypassCount = httpBypassCount.get(),
        dohQueries = dohQueries.get(),
        dohCacheHits = dohCacheHits.get(),
        dohErrors = dohErrors.get(),
        failedConnections = failedConnections.get(),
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
        quicBlockedCount.set(0)
    }
}
