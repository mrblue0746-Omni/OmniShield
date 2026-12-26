package com.omnishield.app.service

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.omnishield.app.core.ConnectionLogEntry
import com.omnishield.app.core.DnsPacketHelper
import com.omnishield.app.core.DohResolver
import com.omnishield.app.core.OperationMode
import com.omnishield.app.core.ProxyStats
import com.omnishield.app.core.ProxyStatsSnapshot
import com.omnishield.app.core.SelfTestResult
import com.omnishield.app.core.ShieldConfig
import com.omnishield.app.core.VpnAppRuleMode
import com.omnishield.app.data.ConfigStore
import com.omnishield.app.tunnel.NativeTunnel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class StartedNetworkConfig(
    val listenPort: Int,
    val allowLan: Boolean,
    val vpnAppRuleMode: VpnAppRuleMode,
    val vpnAppPackages: Set<String>
) {
    fun requiresRestart(current: ShieldConfig, activeMode: OperationMode?): Boolean {
        if (activeMode == OperationMode.LOCAL_PROXY) {
            if (listenPort != current.listenPort) return true
            if (allowLan != current.allowLan) return true
        }
        if (activeMode == OperationMode.VPN_DOH_PROXY) {
            if (listenPort != current.listenPort) return true
            if (vpnAppRuleMode != current.vpnAppRuleMode) return true
            if (vpnAppPackages != current.vpnAppPackages) return true
        }
        if (activeMode == OperationMode.FULL_TUNNEL_VPN) {
            // DPI mode, chunking, Host obfuscation, Block QUIC, and domain rules update live via JNI.
            if (vpnAppRuleMode != current.vpnAppRuleMode) return true
            if (vpnAppPackages != current.vpnAppPackages) return true
        }
        return false
    }
}

data class RuntimeSnapshot(
    val isRunning: Boolean = false,
    val activeMode: OperationMode? = null,
    val boundHost: String = "127.0.0.1",
    val actualPort: Int = -1,
    val stats: ProxyStatsSnapshot = ProxyStatsSnapshot(),
    val startedConfig: StartedNetworkConfig? = null,
    val statusNote: String? = null,
    val lastError: String? = null
) {
    val endpointLabel: String
        get() = when {
            !isRunning -> "Off"
            activeMode == OperationMode.FULL_TUNNEL_VPN -> "Direct TUN"
            actualPort > 0 -> "$boundHost:$actualPort"
            else -> "Off"
        }

    fun needsRestart(config: ShieldConfig): Boolean =
        isRunning && (startedConfig?.requiresRestart(config, activeMode) == true)
}

object ShieldRuntime {
    const val ACTION_START = "com.omnishield.app.action.START"
    const val ACTION_STOP = "com.omnishield.app.action.STOP"

    val stats = ProxyStats()

    @Volatile
    private var activeDohResolver: DohResolver? = null
    @Volatile
    private var lastLogVersion: Long = -1L

    private val _state = MutableStateFlow(RuntimeSnapshot())
    val state: StateFlow<RuntimeSnapshot> = _state.asStateFlow()

    private val _logs = MutableStateFlow<List<ConnectionLogEntry>>(emptyList())
    val logs: StateFlow<List<ConnectionLogEntry>> = _logs.asStateFlow()

    fun attachDohResolver(resolver: DohResolver?) {
        activeDohResolver = resolver
    }

    fun clearDnsCache(): Boolean {
        val resolver = activeDohResolver ?: return false
        resolver.clearCache()
        return true
    }

    fun probeDoh(): SelfTestResult {
        val resolver = activeDohResolver ?: return SelfTestResult(
            success = false,
            summary = "No active DoH resolver found."
        )
        val startMs = System.currentTimeMillis()
        return try {
            val query = DnsPacketHelper.buildDnsQuery(
                domain = "www.cloudflare.com",
                queryType = DnsPacketHelper.TYPE_A,
                transactionId = 0x5A5A
            )
            val resp = resolver.resolveRawDnsQuery(query)
            val latency = System.currentTimeMillis() - startMs
            val addrs = resp?.let { DnsPacketHelper.extractAddresses(it, DnsPacketHelper.TYPE_A) }.orEmpty()
            if (addrs.isNotEmpty()) {
                val preview = addrs.take(2).joinToString(", ") { it.hostAddress ?: "" }
                SelfTestResult(
                    success = true,
                    latencyMs = latency,
                    summary = "DoH verified in ${latency} ms (Direct TUN)",
                    rawSnippet = "www.cloudflare.com → $preview · No loopback proxy port in Full-Tunnel mode"
                )
            } else {
                SelfTestResult(
                    success = false,
                    latencyMs = latency,
                    summary = "DoH probe returned no IPv4 answer.",
                    errorMessage = "Empty DNS response"
                )
            }
        } catch (e: Exception) {
            SelfTestResult(
                success = false,
                latencyMs = System.currentTimeMillis() - startMs,
                summary = "DoH probe failed: ${e.message ?: e.javaClass.simpleName}",
                errorMessage = e.message ?: e.javaClass.simpleName
            )
        }
    }

    fun markRunning(
        context: Context,
        mode: OperationMode,
        boundHost: String,
        actualPort: Int,
        configSnapshot: ShieldConfig,
        statusNote: String? = null
    ) {
        syncNativeMetrics()
        _state.value = _state.value.copy(
            isRunning = true,
            activeMode = mode,
            boundHost = boundHost,
            actualPort = actualPort,
            stats = stats.snapshot(),
            startedConfig = StartedNetworkConfig(
                listenPort = configSnapshot.listenPort,
                allowLan = configSnapshot.allowLan,
                vpnAppRuleMode = configSnapshot.vpnAppRuleMode,
                vpnAppPackages = configSnapshot.vpnAppPackages.toSet()
            ),
            statusNote = statusNote,
            lastError = null
        )
        refreshLogsIfChanged()
        requestTileRefresh(context)
    }

    fun markStopped(context: Context, error: String? = null) {
        activeDohResolver = null
        syncNativeMetrics()
        _state.value = _state.value.copy(
            isRunning = false,
            activeMode = null,
            actualPort = -1,
            stats = stats.snapshot(),
            startedConfig = null,
            statusNote = null,
            lastError = error
        )
        refreshLogsIfChanged()
        requestTileRefresh(context)
    }

    fun refreshSnapshot() {
        syncNativeMetrics()
        _state.value = _state.value.copy(stats = stats.snapshot())
        refreshLogsIfChanged()
    }

    fun syncNativeConfig(config: ShieldConfig) {
        val snap = _state.value
        if (!snap.isRunning || snap.activeMode != OperationMode.FULL_TUNNEL_VPN) return
        if (!NativeTunnel.isAvailable) return
        runCatching {
            NativeTunnel.nativeUpdateConfig(
                bypassMode = config.bypassMode.ordinal,
                tcpChunkSize = config.tcpChunkSize,
                chunkDelayMs = config.chunkDelayMs,
                httpHeaderBypass = config.httpHeaderBypass,
                blockQuic = config.blockQuic,
                domainRuleMode = config.domainRuleMode.ordinal,
                domainRulesRaw = config.domainRulesRaw,
                enableLogs = config.enableConnectionLogs
            )
        }
    }

    private fun syncNativeMetrics() {
        if (!NativeTunnel.isAvailable) return
        runCatching {
            NativeTunnel.nativeGetStats()?.let { stats.setNativeMetrics(it) }
        }
    }

    private fun refreshLogsIfChanged() {
        val updated = stats.logsSnapshotIfChanged(lastLogVersion) ?: return
        lastLogVersion = updated.first
        _logs.value = updated.second
    }

    fun clearLogs() {
        stats.clearLogs()
        lastLogVersion = stats.currentLogVersion()
        _logs.value = emptyList()
    }

    fun resetCounters() {
        if (NativeTunnel.isAvailable) {
            runCatching { NativeTunnel.nativeResetCounters() }
        }
        stats.resetCounters()
        refreshSnapshot()
    }

    fun startService(context: Context, mode: OperationMode) {
        val target = when (mode) {
            OperationMode.VPN_DOH_PROXY -> LocalVpnService::class.java
            OperationMode.LOCAL_PROXY -> ProxyService::class.java
            OperationMode.FULL_TUNNEL_VPN -> FullTunnelVpnService::class.java
        }
        val intent = Intent(context, target).apply { action = ACTION_START }
        ContextCompat.startForegroundService(context, intent)
    }

    fun stopActiveService(context: Context) {
        val isRunning = _state.value.isRunning
        val active = _state.value.activeMode ?: ConfigStore.get(context).current().operationMode
        val stopVpn = Intent(context, LocalVpnService::class.java).apply { action = ACTION_STOP }
        val stopProxy = Intent(context, ProxyService::class.java).apply { action = ACTION_STOP }
        val stopFull = Intent(context, FullTunnelVpnService::class.java).apply { action = ACTION_STOP }
        if (!isRunning) {
            runCatching { context.stopService(stopVpn) }
            runCatching { context.stopService(stopProxy) }
            runCatching { context.stopService(stopFull) }
            return
        }
        val target = when (active) {
            OperationMode.VPN_DOH_PROXY -> stopVpn
            OperationMode.LOCAL_PROXY -> stopProxy
            OperationMode.FULL_TUNNEL_VPN -> stopFull
        }
        runCatching { context.startService(target) }
            .onFailure { runCatching { context.stopService(target) } }
    }

    fun requestTileRefresh(context: Context) {
        runCatching {
            TileService.requestListeningState(
                context.applicationContext,
                ComponentName(context.applicationContext, ProxyTileService::class.java)
            )
        }
    }
}
