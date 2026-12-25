package com.omnishield.app.service

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.omnishield.app.core.ConnectionLogEntry
import com.omnishield.app.core.DohResolver
import com.omnishield.app.core.OperationMode
import com.omnishield.app.core.ProxyStats
import com.omnishield.app.core.ProxyStatsSnapshot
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
    val blockQuic: Boolean,
    val vpnAppRuleMode: VpnAppRuleMode,
    val vpnAppPackages: Set<String>
) {
    fun requiresRestart(current: ShieldConfig, activeMode: OperationMode?): Boolean {
        if (listenPort != current.listenPort) return true
        if (activeMode == OperationMode.LOCAL_PROXY && allowLan != current.allowLan) return true
        if (activeMode == OperationMode.VPN_DOH_PROXY || activeMode == OperationMode.FULL_TUNNEL_VPN) {
            if (vpnAppRuleMode != current.vpnAppRuleMode) return true
            if (vpnAppPackages != current.vpnAppPackages) return true
        }
        if (activeMode == OperationMode.FULL_TUNNEL_VPN && blockQuic != current.blockQuic) return true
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
        get() = if (isRunning && actualPort > 0) "$boundHost:$actualPort" else "Off"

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
                blockQuic = configSnapshot.blockQuic,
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

    private fun syncNativeMetrics() {
        if (NativeTunnel.isAvailable) {
            runCatching { stats.setQuicBlockedCount(NativeTunnel.nativeQuicBlockedCount()) }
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
