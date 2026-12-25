package com.omnishield.app.service

import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.omnishield.app.core.OperationMode
import com.omnishield.app.data.ConfigStore

class ProxyTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        updateTile()
    }

    override fun onClick() {
        super.onClick()
        val runtime = ShieldRuntime.state.value
        if (runtime.isRunning) {
            ShieldRuntime.stopActiveService(this)
        } else {
            val configuredMode = ConfigStore.get(this).current().operationMode
            val targetMode = when {
                configuredMode == OperationMode.FULL_TUNNEL_VPN && VpnService.prepare(this) == null ->
                    OperationMode.FULL_TUNNEL_VPN
                configuredMode == OperationMode.VPN_DOH_PROXY && VpnService.prepare(this) == null ->
                    OperationMode.VPN_DOH_PROXY
                else -> OperationMode.LOCAL_PROXY
            }
            ShieldRuntime.startService(this, targetMode)
        }
        updateTile()
    }

    private fun updateTile() {
        val tile = qsTile ?: return
        val runtime = ShieldRuntime.state.value
        if (runtime.isRunning) {
            tile.state = Tile.STATE_ACTIVE
            tile.label = when (runtime.activeMode) {
                OperationMode.VPN_DOH_PROXY -> "OmniShield VPN"
                OperationMode.FULL_TUNNEL_VPN -> "OmniShield Full"
                else -> "OmniShield"
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                tile.subtitle = runtime.endpointLabel
            }
        } else {
            tile.state = Tile.STATE_INACTIVE
            tile.label = "OmniShield"
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                tile.subtitle = "Off"
            }
        }
        tile.updateTile()
    }
}
