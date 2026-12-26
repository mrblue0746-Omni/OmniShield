package com.omnishield.app.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.CleaningServices
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.omnishield.app.core.BypassMode
import com.omnishield.app.core.DohProvider
import com.omnishield.app.core.DomainRuleMatcher
import com.omnishield.app.core.DomainRuleMode
import com.omnishield.app.core.ShieldConfig
import com.omnishield.app.core.VpnAppRuleMode
import com.omnishield.app.ui.MainViewModel
import com.omnishield.app.ui.components.InstalledAppInfo
import com.omnishield.app.ui.components.InstalledAppPickerDialog
import com.omnishield.app.ui.components.LocalNotifier
import com.omnishield.app.ui.components.PillBadge
import com.omnishield.app.ui.components.SectionCard
import com.omnishield.app.ui.components.SettingToggleRow
import com.omnishield.app.ui.components.ThemeSwatchPicker
import com.omnishield.app.ui.theme.LocalOmniColors

@Composable
fun SettingsScreen(
    config: ShieldConfig,
    installedApps: List<InstalledAppInfo>,
    appsLoading: Boolean,
    vm: MainViewModel
) {
    val cs = MaterialTheme.colorScheme
    val omni = LocalOmniColors.current
    val notify = LocalNotifier.current

    var portText by remember(config.listenPort) { mutableStateOf(config.listenPort.toString()) }
    var chunkSlider by remember(config.tcpChunkSize) { mutableFloatStateOf(config.tcpChunkSize.toFloat()) }
    var delaySlider by remember(config.chunkDelayMs) { mutableFloatStateOf(config.chunkDelayMs.toFloat()) }
    var showAppPicker by remember { mutableStateOf(false) }

    val parsedRuleCount = remember(config.domainRulesRaw) {
        DomainRuleMatcher.parseRules(config.domainRulesRaw).size
    }
    val customUrlError = remember(config.customDohUrl) {
        DomainRuleMatcher.validateCustomDohUrl(config.customDohUrl)
    }
    val customIpValid = remember(config.customDohBootstrapIp) {
        config.customDohBootstrapIp.isBlank() || DomainRuleMatcher.isIpLiteral(config.customDohBootstrapIp)
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. DPI Bypass
        item {
            SectionCard(
                title = "Anti-DPI Engine",
                subtitle = config.bypassMode.description
            ) {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    BypassMode.entries.forEach { mode ->
                        FilterChip(
                            selected = config.bypassMode == mode,
                            onClick = { vm.setBypassMode(mode) },
                            label = { Text(mode.shortLabel) }
                        )
                    }
                }

                val usesChunks = config.bypassMode == BypassMode.TLS_RECORD_AND_TCP_SPLIT ||
                    config.bypassMode == BypassMode.TCP_CHUNK_SPLIT
                AnimatedVisibility(visible = usesChunks) {
                    Column(modifier = Modifier.padding(top = 10.dp)) {
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text("TCP chunk size", style = MaterialTheme.typography.bodyMedium)
                            PillBadge("${chunkSlider.toInt()} bytes", active = true)
                        }
                        Slider(
                            value = chunkSlider,
                            onValueChange = { chunkSlider = it },
                            onValueChangeFinished = { vm.setTcpChunkSize(chunkSlider.toInt()) },
                            valueRange = ShieldConfig.MIN_CHUNK_SIZE.toFloat()..ShieldConfig.MAX_CHUNK_SIZE.toFloat()
                        )

                        Spacer(Modifier.height(4.dp))
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text("Inter-chunk delay", style = MaterialTheme.typography.bodyMedium)
                            PillBadge("${delaySlider.toInt()} ms", active = delaySlider.toInt() > 0)
                        }
                        Slider(
                            value = delaySlider,
                            onValueChange = { delaySlider = it },
                            onValueChangeFinished = { vm.setChunkDelayMs(delaySlider.toInt()) },
                            valueRange = ShieldConfig.MIN_CHUNK_DELAY_MS.toFloat()..ShieldConfig.MAX_CHUNK_DELAY_MS.toFloat()
                        )
                    }
                }

                Spacer(Modifier.height(4.dp))
                SettingToggleRow(
                    title = "HTTP Host-Header Obfuscation",
                    description = "Rewrites Host: → hOsT: on plain HTTP requests",
                    checked = config.httpHeaderBypass,
                    onCheckedChange = vm::setHttpHeaderBypass
                )
                SettingToggleRow(
                    title = "Block QUIC (UDP 443)",
                    description = "Full-Tunnel Mode only (applies live): drops HTTP/3 UDP so apps fall back to TCP where SNI splitting works",
                    checked = config.blockQuic,
                    onCheckedChange = vm::setBlockQuic
                )
            }
        }

        // 2. Encrypted DNS (DoH)
        item {
            SectionCard(
                title = "Encrypted DNS (DoH)",
                subtitle = "RFC 8484 POST directly to bootstrap IP to prevent DNS poisoning"
            ) {
                SettingToggleRow(
                    title = "Enable DNS-over-HTTPS",
                    description = "Disable only if you already run encrypted DNS elsewhere",
                    checked = config.dohEnabled,
                    onCheckedChange = vm::setDohEnabled
                )

                AnimatedVisibility(visible = config.dohEnabled) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = "Provider preset",
                            style = MaterialTheme.typography.labelMedium,
                            color = cs.onSurfaceVariant
                        )
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            DohProvider.entries.forEach { provider ->
                                FilterChip(
                                    selected = config.dohProvider == provider,
                                    onClick = { vm.setDohProvider(provider) },
                                    label = { Text(provider.label) }
                                )
                            }
                        }

                        if (config.dohProvider != DohProvider.CUSTOM) {
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = cs.surfaceContainer,
                                border = BorderStroke(1.dp, cs.outlineVariant),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(Modifier.padding(12.dp)) {
                                    Text(
                                        config.dohProvider.url,
                                        style = MaterialTheme.typography.labelMedium.copy(fontFamily = FontFamily.Monospace),
                                        color = omni.accentCyan
                                    )
                                    Text(
                                        "Bootstrap ${config.dohProvider.bootstrapIp} · Fallback ${config.dohProvider.fallbackIp}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = cs.onSurfaceVariant
                                    )
                                }
                            }
                        } else {
                            OutlinedTextField(
                                value = config.customDohUrl,
                                onValueChange = vm::setCustomDohUrl,
                                label = { Text("Custom DoH URL (HTTPS)") },
                                placeholder = { Text("https://dns.example/dns-query") },
                                isError = customUrlError != null,
                                supportingText = customUrlError?.let { msg -> { Text(msg) } },
                                singleLine = true,
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedTextField(
                                value = config.customDohBootstrapIp,
                                onValueChange = vm::setCustomDohBootstrapIp,
                                label = { Text("Bootstrap IP (IPv4 or IPv6)") },
                                placeholder = { Text("1.1.1.1") },
                                isError = !customIpValid,
                                supportingText = if (!customIpValid) {
                                    { Text("Enter a valid numeric IPv4 or IPv6 literal") }
                                } else null,
                                singleLine = true,
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth()
                            )
                        }

                        SettingToggleRow(
                            title = "Split DoH SNI Handshake",
                            description = if (config.bypassMode == BypassMode.NONE) {
                                "Anti-DPI mode is None — DoH TLS splitting is currently skipped"
                            } else {
                                "Applies ${config.bypassMode.shortLabel} to the DoH resolver handshake"
                            },
                            checked = config.splitDohSni,
                            enabled = config.bypassMode != BypassMode.NONE,
                            onCheckedChange = vm::setSplitDohSni
                        )
                        SettingToggleRow(
                            title = "Prefer IPv4 (A before AAAA)",
                            description = "Queries A records first for faster dual-stack fallback",
                            checked = config.preferIpv4,
                            onCheckedChange = vm::setPreferIpv4
                        )
                        SettingToggleRow(
                            title = "Fallback to System DNS",
                            description = "Uses Android DNS if DoH fails (may expose blocked queries)",
                            checked = config.fallbackToSystemDns,
                            onCheckedChange = vm::setFallbackToSystemDns
                        )

                        OutlinedButton(
                            onClick = {
                                val cleared = vm.clearDnsCache()
                                notify(if (cleared) "DoH DNS cache cleared" else "Start OmniShield first to clear live DNS cache")
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Rounded.CleaningServices, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Clear DNS Cache")
                        }
                    }
                }
            }
        }

        // 3. Local Proxy Network
        item {
            SectionCard(
                title = "Local Proxy Network",
                subtitle = "Changes apply after restarting OmniShield"
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = portText,
                        onValueChange = { portText = it.filter(Char::isDigit).take(5) },
                        label = { Text("Listen Port (1024–65535)") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.weight(1f)
                    )
                    FilledTonalButton(onClick = {
                        val parsed = portText.toIntOrNull()
                        if (parsed == null || parsed !in ShieldConfig.MIN_PORT..ShieldConfig.MAX_PORT) {
                            notify("Port must be between 1024 and 65535")
                        } else {
                            vm.setListenPort(parsed)
                            notify("Listen port set to $parsed")
                        }
                    }) {
                        Text("Apply")
                    }
                }

                Spacer(Modifier.height(6.dp))
                SettingToggleRow(
                    title = "Allow LAN Connections",
                    description = "Binds Local Proxy to 0.0.0.0 instead of 127.0.0.1",
                    checked = config.allowLan,
                    onCheckedChange = vm::setAllowLan
                )
                AnimatedVisibility(visible = config.allowLan) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = omni.accentAmber.copy(alpha = 0.12f),
                        border = BorderStroke(1.dp, omni.accentAmber.copy(alpha = 0.35f)),
                        modifier = Modifier.fillMaxWidth().padding(top = 6.dp)
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                Icons.Rounded.WarningAmber,
                                contentDescription = null,
                                tint = omni.accentAmber,
                                modifier = Modifier.size(18.dp)
                            )
                            Text(
                                "Other devices on your Wi-Fi can route through this proxy while Local Proxy mode is active. Use only on trusted networks.",
                                style = MaterialTheme.typography.labelMedium,
                                color = cs.onSurface
                            )
                        }
                    }
                }
            }
        }

        // 4. VPN App Rules
        item {
            SectionCard(
                title = "VPN App Rules",
                subtitle = config.vpnAppRuleMode.description
            ) {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    VpnAppRuleMode.entries.forEach { mode ->
                        FilterChip(
                            selected = config.vpnAppRuleMode == mode,
                            onClick = { vm.setVpnAppRuleMode(mode) },
                            label = { Text(mode.label) }
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                val summary = when {
                    config.vpnAppRuleMode == VpnAppRuleMode.ALL_EXCEPT_EXCLUDED && config.vpnAppPackages.isEmpty() ->
                        "All apps routed (except OmniShield itself)."
                    config.vpnAppRuleMode == VpnAppRuleMode.ALL_EXCEPT_EXCLUDED ->
                        "${config.vpnAppPackages.size} app(s) excluded from VPN."
                    config.vpnAppPackages.isEmpty() ->
                        "Include list is empty — VPN safely falls back to all apps except OmniShield."
                    else ->
                        "Only ${config.vpnAppPackages.size} selected app(s) routed through VPN."
                }
                Text(
                    summary,
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (config.vpnAppRuleMode == VpnAppRuleMode.ONLY_INCLUDED && config.vpnAppPackages.isEmpty()) {
                        omni.accentAmber
                    } else {
                        cs.onSurfaceVariant
                    }
                )
                Spacer(Modifier.height(10.dp))
                FilledTonalButton(
                    onClick = {
                        vm.loadInstalledApps()
                        showAppPicker = true
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Rounded.Apps, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        if (config.vpnAppPackages.isEmpty()) "Choose Apps"
                        else "Choose Apps (${config.vpnAppPackages.size} selected)"
                    )
                }
            }
        }

        // 5. Domain Rules
        item {
            SectionCard(
                title = "Domain Rules",
                subtitle = config.domainRuleMode.description,
                trailing = { PillBadge("$parsedRuleCount active", active = parsedRuleCount > 0) }
            ) {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    DomainRuleMode.entries.forEach { mode ->
                        FilterChip(
                            selected = config.domainRuleMode == mode,
                            onClick = { vm.setDomainRuleMode(mode) },
                            label = { Text(mode.label) }
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = config.domainRulesRaw,
                    onValueChange = vm::setDomainRulesRaw,
                    label = { Text("One domain per line") },
                    placeholder = { Text("# Comments start with #\n*.example.com\ninternal.local") },
                    minLines = 3,
                    maxLines = 8,
                    shape = RoundedCornerShape(14.dp),
                    textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    "Supports *. wildcard prefix stripping, # comments, exact + subdomain matching. IP literals are skipped.",
                    style = MaterialTheme.typography.labelSmall,
                    color = cs.onSurfaceVariant
                )
            }
        }

        // 6. Privacy
        item {
            SectionCard(
                title = "Privacy",
                subtitle = "Zero ads, zero telemetry, zero remote servers"
            ) {
                SettingToggleRow(
                    title = "In-Memory Connection Logs",
                    description = "Keeps up to 250 recent entries in RAM only; cleared on exit",
                    checked = config.enableConnectionLogs,
                    onCheckedChange = vm::setEnableConnectionLogs
                )
                Spacer(Modifier.height(6.dp))
                OutlinedButton(
                    onClick = {
                        vm.clearLogs()
                        notify("In-memory logs cleared")
                    },
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = omni.accentRose),
                    border = BorderStroke(1.dp, omni.accentRose.copy(alpha = 0.45f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Rounded.DeleteOutline, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Clear In-Memory Logs")
                }
            }
        }

        // 7. Appearance (OmniCalc 5-theme swatch picker)
        item {
            SectionCard(
                title = "Appearance",
                subtitle = "Material 3 theme palette matching OmniCalc"
            ) {
                ThemeSwatchPicker(
                    selectedPreset = config.themePreset,
                    onSelect = { preset ->
                        vm.setThemePreset(preset)
                        notify("Theme set to ${preset.label}")
                    }
                )
                Spacer(Modifier.height(8.dp))
                SettingToggleRow(
                    title = "Haptic Feedback",
                    description = "Subtle tactile confirmation on toggles and controls",
                    checked = config.hapticsEnabled,
                    onCheckedChange = vm::setHapticsEnabled
                )
            }
        }
    }

    if (showAppPicker) {
        InstalledAppPickerDialog(
            apps = installedApps,
            loading = appsLoading,
            initialSelected = config.vpnAppPackages,
            selfPackage = vm.selfPackageName,
            onDismiss = { showAppPicker = false },
            onSave = { updated ->
                vm.setVpnAppPackages(updated)
                showAppPicker = false
                notify(
                    if (updated.isEmpty()) "VPN app rules reset to all apps"
                    else "Saved ${updated.size} app rule(s)"
                )
            }
        )
    }
}
