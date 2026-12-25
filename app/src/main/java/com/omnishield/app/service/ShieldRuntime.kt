package com.omnishield.app.service

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.omnishield.app.core.ConnectionLogEntry
import com.omnishield.app.core.OperationMode
import com.omnishield.app.core.ProxyStats
import com.omnishield.app.core.ProxyStatsSnapshot
import com.omnishield.app.data.ConfigStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class RuntimeSnapshot(
    val isRunning: Boolean = false,
    val activeMode: OperationMode? = null,
    val boundHost: String = "127.0.0.1",
    val actualPort: Int = -1,
    val stats: ProxyStatsSnapshot = ProxyStatsSnapshot(),
    val statusNote: String? = null,
    val lastError: String? = null
) {
    val endpointLabel: String
        get() = if (isRunning && actualPort > 0) "$boundHost:$actualPort" else "Off"
}

object ShieldRuntime {
    const val ACTION_START = "com.omnishield.app.action.START"
    const val ACTION_STOP = "com.omnishield.app.action.STOP"

    val stats = ProxyStats()

    private val _state = MutableStateFlow(RuntimeSnapshot())
    val state: StateFlow<RuntimeSnapshot> = _state.asStateFlow()

    private val _logs = MutableStateFlow<List<ConnectionLogEntry>>(emptyList())
    val logs: StateFlow<List<ConnectionLogEntry>> = _logs.asStateFlow()

    fun markRunning(
        context: Context,
        mode: OperationMode,
        boundHost: String,
        actualPort: Int,
        statusNote: String? = null
    ) {
        _state.value = _state.value.copy(
            isRunning = true,
            activeMode = mode,
            boundHost = boundHost,
            actualPort = actualPort,
            stats = stats.snapshot(),
            statusNote = statusNote,
            lastError = null
        )
        _logs.value = stats.logsSnapshot()
        requestTileRefresh(context)
    }

    fun markStopped(context: Context, error: String? = null) {
        _state.value = _state.value.copy(
            isRunning = false,
            activeMode = null,
            actualPort = -1,
            stats = stats.snapshot(),
            statusNote = null,
            lastError = error
        )
        _logs.value = stats.logsSnapshot()
        requestTileRefresh(context)
    }

    fun refreshSnapshot() {
        _state.value = _state.value.copy(stats = stats.snapshot())
        _logs.value = stats.logsSnapshot()
    }

    fun clearLogs() {
        stats.clearLogs()
        _logs.value = emptyList()
    }

    fun resetCounters() {
        stats.resetCounters()
        refreshSnapshot()
    }

    fun startService(context: Context, mode: OperationMode) {
        val target = when (mode) {
            OperationMode.VPN_DOH_PROXY -> LocalVpnService::class.java
            OperationMode.LOCAL_PROXY -> ProxyService::class.java
        }
        val intent = Intent(context, target).apply { action = ACTION_START }
        ContextCompat.startForegroundService(context, intent)
    }

    fun stopActiveService(context: Context) {
        val active = _state.value.activeMode ?: ConfigStore.get(context).current().operationMode
        val stopVpn = Intent(context, LocalVpnService::class.java).apply { action = ACTION_STOP }
        val stopProxy = Intent(context, ProxyService::class.java).apply { action = ACTION_STOP }
        when (active) {
            OperationMode.VPN_DOH_PROXY -> {
                context.startService(stopVpn)
                if (!_state.value.isRunning) context.stopService(stopProxy)
            }
            OperationMode.LOCAL_PROXY -> {
                context.startService(stopProxy)
                if (!_state.value.isRunning) context.stopService(stopVpn)
            }
        }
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
