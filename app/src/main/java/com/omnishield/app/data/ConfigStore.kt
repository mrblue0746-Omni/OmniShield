package com.omnishield.app.data

import android.content.Context
import android.content.SharedPreferences
import com.omnishield.app.core.BypassMode
import com.omnishield.app.core.DohProvider
import com.omnishield.app.core.DomainRuleMode
import com.omnishield.app.core.OperationMode
import com.omnishield.app.core.ShieldConfig
import com.omnishield.app.core.ThemePreset
import com.omnishield.app.core.VpnAppRuleMode
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class ConfigStore(context: Context) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _config = MutableStateFlow(load())
    val config: StateFlow<ShieldConfig> = _config.asStateFlow()

    fun current(): ShieldConfig = _config.value

    fun update(transform: (ShieldConfig) -> ShieldConfig): ShieldConfig {
        val next = transform(_config.value).sanitized()
        save(next)
        _config.value = next
        com.omnishield.app.service.ShieldRuntime.syncNativeConfig(next)
        return next
    }

    fun reload(): ShieldConfig {
        val loaded = load()
        _config.value = loaded
        return loaded
    }

    private fun load(): ShieldConfig {
        val opMode = enumOrDefault(
            prefs.getString(KEY_OPERATION_MODE, null),
            OperationMode.VPN_DOH_PROXY
        )
        val bypassMode = enumOrDefault(
            prefs.getString(KEY_BYPASS_MODE, null),
            BypassMode.TLS_RECORD_AND_TCP_SPLIT
        )
        val dohProvider = enumOrDefault(
            prefs.getString(KEY_DOH_PROVIDER, null),
            DohProvider.CLOUDFLARE
        )
        val domainRuleMode = enumOrDefault(
            prefs.getString(KEY_DOMAIN_RULE_MODE, null),
            DomainRuleMode.ALL_EXCEPT_EXCLUDED
        )
        val vpnAppRuleMode = enumOrDefault(
            prefs.getString(KEY_VPN_APP_RULE_MODE, null),
            VpnAppRuleMode.ALL_EXCEPT_EXCLUDED
        )
        val themePreset = enumOrDefault(
            prefs.getString(KEY_THEME_PRESET, null),
            ThemePreset.OBSIDIAN
        )
        // Defensive copy: Android warns against mutating the StringSet returned by SharedPreferences.
        val rawPackages = prefs.getStringSet(KEY_VPN_APP_PACKAGES, emptySet())
        val packagesCopy = if (rawPackages != null) HashSet(rawPackages) else emptySet()

        return ShieldConfig(
            operationMode = opMode,
            listenPort = prefs.getInt(KEY_LISTEN_PORT, ShieldConfig.DEFAULT_LISTEN_PORT),
            allowLan = prefs.getBoolean(KEY_ALLOW_LAN, false),
            bypassMode = bypassMode,
            tcpChunkSize = prefs.getInt(KEY_TCP_CHUNK_SIZE, ShieldConfig.DEFAULT_TCP_CHUNK_SIZE),
            chunkDelayMs = prefs.getInt(KEY_CHUNK_DELAY_MS, ShieldConfig.DEFAULT_CHUNK_DELAY_MS),
            httpHeaderBypass = prefs.getBoolean(KEY_HTTP_HEADER_BYPASS, true),
            blockQuic = prefs.getBoolean(KEY_BLOCK_QUIC, true),
            dohEnabled = prefs.getBoolean(KEY_DOH_ENABLED, true),
            dohProvider = dohProvider,
            customDohUrl = prefs.getString(KEY_CUSTOM_DOH_URL, "") ?: "",
            customDohBootstrapIp = prefs.getString(KEY_CUSTOM_DOH_BOOTSTRAP_IP, "") ?: "",
            splitDohSni = prefs.getBoolean(KEY_SPLIT_DOH_SNI, true),
            fallbackToSystemDns = prefs.getBoolean(KEY_FALLBACK_TO_SYSTEM_DNS, false),
            preferIpv4 = prefs.getBoolean(KEY_PREFER_IPV4, true),
            domainRuleMode = domainRuleMode,
            domainRulesRaw = prefs.getString(KEY_DOMAIN_RULES_RAW, "") ?: "",
            vpnAppRuleMode = vpnAppRuleMode,
            vpnAppPackages = packagesCopy,
            enableConnectionLogs = prefs.getBoolean(KEY_ENABLE_CONNECTION_LOGS, true),
            hapticsEnabled = prefs.getBoolean(KEY_HAPTICS_ENABLED, true),
            themePreset = themePreset
        ).sanitized()
    }

    private fun save(cfg: ShieldConfig) {
        prefs.edit()
            .putString(KEY_OPERATION_MODE, cfg.operationMode.name)
            .putInt(KEY_LISTEN_PORT, cfg.listenPort)
            .putBoolean(KEY_ALLOW_LAN, cfg.allowLan)
            .putString(KEY_BYPASS_MODE, cfg.bypassMode.name)
            .putInt(KEY_TCP_CHUNK_SIZE, cfg.tcpChunkSize)
            .putInt(KEY_CHUNK_DELAY_MS, cfg.chunkDelayMs)
            .putBoolean(KEY_HTTP_HEADER_BYPASS, cfg.httpHeaderBypass)
            .putBoolean(KEY_BLOCK_QUIC, cfg.blockQuic)
            .putBoolean(KEY_DOH_ENABLED, cfg.dohEnabled)
            .putString(KEY_DOH_PROVIDER, cfg.dohProvider.name)
            .putString(KEY_CUSTOM_DOH_URL, cfg.customDohUrl)
            .putString(KEY_CUSTOM_DOH_BOOTSTRAP_IP, cfg.customDohBootstrapIp)
            .putBoolean(KEY_SPLIT_DOH_SNI, cfg.splitDohSni)
            .putBoolean(KEY_FALLBACK_TO_SYSTEM_DNS, cfg.fallbackToSystemDns)
            .putBoolean(KEY_PREFER_IPV4, cfg.preferIpv4)
            .putString(KEY_DOMAIN_RULE_MODE, cfg.domainRuleMode.name)
            .putString(KEY_DOMAIN_RULES_RAW, cfg.domainRulesRaw)
            .putString(KEY_VPN_APP_RULE_MODE, cfg.vpnAppRuleMode.name)
            .putStringSet(KEY_VPN_APP_PACKAGES, HashSet(cfg.vpnAppPackages))
            .putBoolean(KEY_ENABLE_CONNECTION_LOGS, cfg.enableConnectionLogs)
            .putBoolean(KEY_HAPTICS_ENABLED, cfg.hapticsEnabled)
            .putString(KEY_THEME_PRESET, cfg.themePreset.name)
            .apply()
    }

    private inline fun <reified T : Enum<T>> enumOrDefault(raw: String?, default: T): T {
        if (raw.isNullOrBlank()) return default
        return runCatching { enumValueOf<T>(raw) }.getOrDefault(default)
    }

    companion object {
        private const val PREFS_NAME = "omnishield_prefs"
        private const val KEY_OPERATION_MODE = "operation_mode"
        private const val KEY_LISTEN_PORT = "listen_port"
        private const val KEY_ALLOW_LAN = "allow_lan"
        private const val KEY_BYPASS_MODE = "bypass_mode"
        private const val KEY_TCP_CHUNK_SIZE = "tcp_chunk_size"
        private const val KEY_CHUNK_DELAY_MS = "chunk_delay_ms"
        private const val KEY_HTTP_HEADER_BYPASS = "http_header_bypass"
        private const val KEY_BLOCK_QUIC = "block_quic"
        private const val KEY_DOH_ENABLED = "doh_enabled"
        private const val KEY_DOH_PROVIDER = "doh_provider"
        private const val KEY_CUSTOM_DOH_URL = "custom_doh_url"
        private const val KEY_CUSTOM_DOH_BOOTSTRAP_IP = "custom_doh_bootstrap_ip"
        private const val KEY_SPLIT_DOH_SNI = "split_doh_sni"
        private const val KEY_FALLBACK_TO_SYSTEM_DNS = "fallback_to_system_dns"
        private const val KEY_PREFER_IPV4 = "prefer_ipv4"
        private const val KEY_DOMAIN_RULE_MODE = "domain_rule_mode"
        private const val KEY_DOMAIN_RULES_RAW = "domain_rules_raw"
        private const val KEY_VPN_APP_RULE_MODE = "vpn_app_rule_mode"
        private const val KEY_VPN_APP_PACKAGES = "vpn_app_packages"
        private const val KEY_ENABLE_CONNECTION_LOGS = "enable_connection_logs"
        private const val KEY_HAPTICS_ENABLED = "haptics_enabled"
        private const val KEY_THEME_PRESET = "theme_preset"

        @Volatile
        private var instance: ConfigStore? = null

        fun get(context: Context): ConfigStore =
            instance ?: synchronized(this) {
                instance ?: ConfigStore(context).also { instance = it }
            }
    }
}
