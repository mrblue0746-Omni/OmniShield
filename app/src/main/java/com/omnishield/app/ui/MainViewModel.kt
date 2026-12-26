package com.omnishield.app.ui

import android.app.Application
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.omnishield.app.core.BypassMode
import com.omnishield.app.core.ConnectionLogEntry
import com.omnishield.app.core.DohProvider
import com.omnishield.app.core.DomainRuleMode
import com.omnishield.app.core.OperationMode
import com.omnishield.app.core.SelfTestResult
import com.omnishield.app.core.SelfTestRunner
import com.omnishield.app.core.ShieldConfig
import com.omnishield.app.core.ThemePreset
import com.omnishield.app.core.VpnAppRuleMode
import com.omnishield.app.data.ConfigStore
import com.omnishield.app.service.RuntimeSnapshot
import com.omnishield.app.service.ShieldRuntime
import com.omnishield.app.ui.components.InstalledAppInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

data class SelfTestUiState(
    val running: Boolean = false,
    val result: SelfTestResult? = null
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val configStore = ConfigStore.get(application)

    val config: StateFlow<ShieldConfig> = configStore.config
    val runtime: StateFlow<RuntimeSnapshot> = ShieldRuntime.state
    val logs: StateFlow<List<ConnectionLogEntry>> = ShieldRuntime.logs

    private val _selfTest = MutableStateFlow(SelfTestUiState())
    val selfTest: StateFlow<SelfTestUiState> = _selfTest.asStateFlow()

    private val _installedApps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppInfo>> = _installedApps.asStateFlow()

    private val _appsLoading = MutableStateFlow(false)
    val appsLoading: StateFlow<Boolean> = _appsLoading.asStateFlow()

    val selfPackageName: String = application.packageName

    fun refreshSnapshot() {
        ShieldRuntime.refreshSnapshot()
    }

    fun updateConfig(transform: (ShieldConfig) -> ShieldConfig) {
        configStore.update(transform)
    }

    fun setOperationMode(mode: OperationMode) = updateConfig { it.copy(operationMode = mode) }
    fun setBypassMode(mode: BypassMode) = updateConfig { it.copy(bypassMode = mode) }
    fun setTcpChunkSize(size: Int) = updateConfig { it.copy(tcpChunkSize = size) }
    fun setChunkDelayMs(delay: Int) = updateConfig { it.copy(chunkDelayMs = delay) }
    fun setHttpHeaderBypass(enabled: Boolean) = updateConfig { it.copy(httpHeaderBypass = enabled) }
    fun setBlockQuic(enabled: Boolean) = updateConfig { it.copy(blockQuic = enabled) }
    fun setDohEnabled(enabled: Boolean) = updateConfig { it.copy(dohEnabled = enabled) }
    fun setDohProvider(provider: DohProvider) = updateConfig { it.copy(dohProvider = provider) }
    fun setCustomDohUrl(url: String) = updateConfig { it.copy(customDohUrl = url) }
    fun setCustomDohBootstrapIp(ip: String) = updateConfig { it.copy(customDohBootstrapIp = ip) }
    fun setSplitDohSni(enabled: Boolean) = updateConfig { it.copy(splitDohSni = enabled) }
    fun setFallbackToSystemDns(enabled: Boolean) = updateConfig { it.copy(fallbackToSystemDns = enabled) }
    fun setPreferIpv4(enabled: Boolean) = updateConfig { it.copy(preferIpv4 = enabled) }
    fun setListenPort(port: Int) = updateConfig { it.copy(listenPort = port) }
    fun setAllowLan(allow: Boolean) = updateConfig { it.copy(allowLan = allow) }
    fun setDomainRuleMode(mode: DomainRuleMode) = updateConfig { it.copy(domainRuleMode = mode) }
    fun setDomainRulesRaw(raw: String) = updateConfig { it.copy(domainRulesRaw = raw) }
    fun setVpnAppRuleMode(mode: VpnAppRuleMode) = updateConfig { it.copy(vpnAppRuleMode = mode) }
    fun setVpnAppPackages(packages: Set<String>) = updateConfig { it.copy(vpnAppPackages = packages) }
    fun setEnableConnectionLogs(enabled: Boolean) = updateConfig { it.copy(enableConnectionLogs = enabled) }
    fun setHapticsEnabled(enabled: Boolean) = updateConfig { it.copy(hapticsEnabled = enabled) }
    fun setThemePreset(preset: ThemePreset) = updateConfig { it.copy(themePreset = preset) }

    fun clearLogs() {
        ShieldRuntime.clearLogs()
    }

    fun clearDnsCache(): Boolean = ShieldRuntime.clearDnsCache()

    fun resetStats() {
        ShieldRuntime.resetCounters()
    }

    fun runSelfTest(onDone: (SelfTestResult) -> Unit = {}) {
        val snapshot = runtime.value
        if (!snapshot.isRunning) {
            _selfTest.value = SelfTestUiState(
                running = false,
                result = SelfTestResult(
                    success = false,
                    summary = "Start OmniShield first to run the self-test."
                )
            )
            return
        }

        if (snapshot.activeMode == OperationMode.FULL_TUNNEL_VPN) {
            if (_selfTest.value.running) return
            _selfTest.value = SelfTestUiState(running = true, result = null)
            viewModelScope.launch(Dispatchers.IO) {
                val result = ShieldRuntime.probeDoh()
                _selfTest.value = SelfTestUiState(running = false, result = result)
                onDone(result)
            }
            return
        }

        val port = if (snapshot.actualPort > 0) {
            snapshot.actualPort
        } else {
            _selfTest.value = SelfTestUiState(
                running = false,
                result = SelfTestResult(
                    success = false,
                    summary = "Proxy is not running on a valid port."
                )
            )
            return
        }

        if (_selfTest.value.running) return
        _selfTest.value = SelfTestUiState(running = true, result = null)
        viewModelScope.launch(Dispatchers.IO) {
            val result = SelfTestRunner.run(port)
            _selfTest.value = SelfTestUiState(running = false, result = result)
            onDone(result)
        }
    }

    @Suppress("DEPRECATION")
    fun loadInstalledApps(force: Boolean = false) {
        if (!force && _installedApps.value.isNotEmpty()) return
        if (_appsLoading.value) return
        _appsLoading.value = true
        viewModelScope.launch(Dispatchers.IO) {
            val pm = getApplication<Application>().packageManager
            val apps = try {
                val rawList = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
                } else {
                    pm.getInstalledApplications(0)
                }
                rawList
                    .map { info ->
                        val isSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                            (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                        val label = runCatching { pm.getApplicationLabel(info).toString() }
                            .getOrDefault(info.packageName)
                        val icon = runCatching { pm.getApplicationIcon(info) }.getOrNull()
                        InstalledAppInfo(
                            packageName = info.packageName,
                            label = label,
                            isSystemApp = isSys,
                            icon = icon
                        )
                    }
                    .sortedWith(compareBy<InstalledAppInfo> { it.isSystemApp }.thenBy { it.label.lowercase() })
            } catch (_: Exception) {
                emptyList()
            }
            _installedApps.value = apps
            _appsLoading.value = false
        }
    }
}
