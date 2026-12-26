package com.omnishield.app.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.omnishield.app.core.OperationMode
import com.omnishield.app.core.ShieldConfig
import com.omnishield.app.service.RuntimeSnapshot
import com.omnishield.app.ui.SelfTestUiState
import com.omnishield.app.ui.components.LocalHapticsEnabled
import com.omnishield.app.ui.components.LocalNotifier
import com.omnishield.app.ui.components.MetricCard
import com.omnishield.app.ui.components.PillBadge
import com.omnishield.app.ui.components.SectionCard
import com.omnishield.app.ui.components.formatBytes
import com.omnishield.app.ui.theme.LocalOmniColors
import kotlinx.coroutines.delay

@Composable
fun HomeScreen(
    config: ShieldConfig,
    runtime: RuntimeSnapshot,
    selfTest: SelfTestUiState,
    onSelectMode: (OperationMode) -> Unit,
    onToggleShield: () -> Unit,
    onRestartShield: () -> Unit,
    onRunSelfTest: () -> Unit,
    onResetStats: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val omni = LocalOmniColors.current
    val clipboard = LocalClipboardManager.current
    val notify = LocalNotifier.current
    val haptic = LocalHapticFeedback.current
    val hapticsEnabled = LocalHapticsEnabled.current

    val isRunning = runtime.isRunning
    val needsRestart = runtime.needsRestart(config)
    val activeMode = runtime.activeMode ?: config.operationMode
    val endpointText = if (isRunning) runtime.endpointLabel else "${config.listenHost}:${config.listenPort}"

    var copiedEndpoint by remember { mutableStateOf(false) }
    LaunchedEffect(copiedEndpoint) {
        if (copiedEndpoint) {
            delay(1300)
            copiedEndpoint = false
        }
    }

    val pulse = rememberInfiniteTransition(label = "shieldPulse")
    val ringScale by pulse.animateFloat(
        initialValue = 1f,
        targetValue = 1.12f,
        animationSpec = infiniteRepeatable(tween(1500, easing = LinearEasing), RepeatMode.Reverse),
        label = "ringScale"
    )
    val accent by animateColorAsState(
        targetValue = if (isRunning) omni.accentEmerald else cs.primary,
        animationSpec = tween(300),
        label = "statusAccent"
    )
    val heroBg by animateColorAsState(
        targetValue = if (isRunning) omni.statusActiveBg else omni.statusInactiveBg,
        animationSpec = tween(300),
        label = "heroBg"
    )

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Hero Shield Status & Start/Stop Control
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(26.dp),
                color = heroBg,
                border = BorderStroke(1.2.dp, accent.copy(alpha = if (isRunning) 0.5f else 0.25f))
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 20.dp, vertical = 22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        PillBadge(
                            text = if (isRunning) "PROTECTED" else "STANDBY",
                            tint = if (isRunning) omni.accentEmerald else cs.onSurfaceVariant
                        )
                        PillBadge(
                            text = config.bypassMode.shortLabel,
                            tint = omni.accentCyan
                        )
                        PillBadge(
                            text = if (config.dohEnabled) config.dohProvider.label else "System DNS",
                            tint = if (config.dohEnabled) omni.accentViolet else omni.accentAmber
                        )
                    }

                    Spacer(Modifier.height(22.dp))

                    Box(contentAlignment = Alignment.Center, modifier = Modifier.size(134.dp)) {
                        if (isRunning) {
                            Box(
                                modifier = Modifier
                                    .size(118.dp)
                                    .scale(ringScale)
                                    .clip(CircleShape)
                                    .background(accent.copy(alpha = 0.16f))
                            )
                        }
                        Surface(
                            modifier = Modifier
                                .size(104.dp)
                                .clip(CircleShape)
                                .semantics {
                                    role = Role.Button
                                    stateDescription = if (isRunning) "Active (${activeMode.shortLabel})" else "Off"
                                    contentDescription = if (isRunning) "Stop OmniShield" else "Start OmniShield"
                                }
                                .clickable {
                                    if (hapticsEnabled) haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                    onToggleShield()
                                },
                            shape = CircleShape,
                            color = if (isRunning) accent else cs.surfaceContainerHigh,
                            border = BorderStroke(
                                2.dp,
                                Brush.linearGradient(
                                    listOf(accent.copy(alpha = 0.9f), cs.secondary.copy(alpha = 0.6f))
                                )
                            )
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    imageVector = Icons.Rounded.PowerSettingsNew,
                                    contentDescription = null,
                                    tint = if (isRunning) Color(0xFF04261B) else cs.onSurface,
                                    modifier = Modifier.size(44.dp)
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(16.dp))

                    Text(
                        text = if (isRunning) "${activeMode.shortLabel} Active" else "OmniShield Off",
                        style = MaterialTheme.typography.headlineMedium,
                        color = cs.onSurface
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = if (isRunning) {
                            if (activeMode == OperationMode.FULL_TUNNEL_VPN) {
                                "Capturing all app TCP/UDP via Rust ipstack + DoH"
                            } else {
                                "Routing DNS & TLS fragmentation locally on device"
                            }
                        } else {
                            "Tap the button above to start ${config.operationMode.shortLabel}"
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = cs.onSurfaceVariant
                    )

                    Spacer(Modifier.height(16.dp))

                    Button(
                        onClick = {
                            if (hapticsEnabled) haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                            onToggleShield()
                        },
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (isRunning) omni.accentRose else cs.primary,
                            contentColor = if (isRunning) Color(0xFF3A0513) else cs.onPrimary
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(
                            if (isRunning) Icons.Rounded.PowerSettingsNew else Icons.Rounded.PlayArrow,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (isRunning) "Stop Shield" else "Start ${config.operationMode.shortLabel}",
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }
        }

        // Restart-required banner when network or VPN app rules change while active
        item {
            AnimatedVisibility(visible = needsRestart) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = omni.accentAmber.copy(alpha = 0.14f),
                    border = BorderStroke(1.dp, omni.accentAmber.copy(alpha = 0.4f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            Icons.Rounded.WarningAmber,
                            contentDescription = null,
                            tint = omni.accentAmber,
                            modifier = Modifier.size(20.dp)
                        )
                        Text(
                            if (activeMode == OperationMode.FULL_TUNNEL_VPN) {
                                "Restart required to apply updated app rules."
                            } else {
                                "Restart required to apply updated port, LAN, or app rules."
                            },
                            style = MaterialTheme.typography.labelMedium,
                            color = cs.onSurface,
                            modifier = Modifier.weight(1f)
                        )
                        FilledTonalButton(onClick = onRestartShield) {
                            Text("Restart")
                        }
                    }
                }
            }
        }

        // Error or Status Banner
        item {
            AnimatedVisibility(visible = runtime.lastError != null || runtime.statusNote != null) {
                val isErr = runtime.lastError != null
                val bannerColor = if (isErr) omni.accentRose else omni.accentAmber
                val message = runtime.lastError ?: runtime.statusNote.orEmpty()
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = bannerColor.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, bannerColor.copy(alpha = 0.35f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            if (isErr) Icons.Rounded.ErrorOutline else Icons.Rounded.WarningAmber,
                            contentDescription = null,
                            tint = bannerColor,
                            modifier = Modifier.size(20.dp)
                        )
                        Text(message, style = MaterialTheme.typography.bodyMedium, color = cs.onSurface)
                    }
                }
            }
        }

        // Mode Switcher (VPN Mode default first, Local Proxy second, Full-Tunnel Rust third)
        item {
            SectionCard(
                title = "Operation Mode",
                subtitle = if (isRunning) "Stop the active service to switch modes." else null
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OperationMode.entries.forEach { mode ->
                        val selected = (if (isRunning) runtime.activeMode else config.operationMode) == mode
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = if (selected) cs.primaryContainer.copy(alpha = 0.55f) else cs.surfaceContainer,
                            border = BorderStroke(
                                1.dp,
                                if (selected) cs.primary.copy(alpha = 0.65f) else cs.outlineVariant
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(16.dp))
                                .clickable {
                                    if (hapticsEnabled) haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    if (isRunning && runtime.activeMode != mode) {
                                        notify("Stop OmniShield first to switch to ${mode.shortLabel}")
                                    } else {
                                        onSelectMode(mode)
                                    }
                                }
                        ) {
                            Row(
                                modifier = Modifier.padding(14.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(38.dp)
                                        .clip(RoundedCornerShape(12.dp))
                                        .background(
                                            if (selected) cs.primary.copy(alpha = 0.18f) else cs.surfaceContainerHigh
                                        ),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Icon(
                                        imageVector = when (mode) {
                                            OperationMode.VPN_DOH_PROXY -> Icons.Rounded.VpnKey
                                            OperationMode.LOCAL_PROXY -> Icons.Rounded.Lan
                                            OperationMode.FULL_TUNNEL_VPN -> Icons.Rounded.Speed
                                        },
                                        contentDescription = null,
                                        tint = if (selected) cs.primary else cs.onSurfaceVariant,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                                Spacer(Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Text(
                                            text = mode.label,
                                            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                                            color = cs.onSurface
                                        )
                                        if (mode == OperationMode.VPN_DOH_PROXY) {
                                            PillBadge("DEFAULT", tint = omni.accentCyan)
                                        } else if (mode == OperationMode.FULL_TUNNEL_VPN) {
                                            PillBadge("RUST", tint = omni.accentViolet)
                                        }
                                    }
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        text = mode.description,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = cs.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // Endpoint Card
        item {
            val isFullTunnel = activeMode == OperationMode.FULL_TUNNEL_VPN
            SectionCard(
                title = if (isFullTunnel) "Tunnel Path" else "Local Proxy Endpoint",
                trailing = {
                    if (isFullTunnel) {
                        PillBadge(
                            if (isRunning) "DIRECT" else "NO PORT",
                            tint = if (isRunning) omni.accentEmerald else omni.accentViolet
                        )
                    } else if (config.allowLan && (!isRunning || runtime.activeMode == OperationMode.LOCAL_PROXY)) {
                        PillBadge("LAN OPEN", tint = omni.accentAmber)
                    } else {
                        PillBadge(
                            if (isRunning) "LIVE" else "READY",
                            tint = if (isRunning) omni.accentEmerald else cs.onSurfaceVariant
                        )
                    }
                }
            ) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = cs.surfaceContainer,
                    border = BorderStroke(1.dp, cs.outlineVariant),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (isFullTunnel) {
                                    "IPv4/IPv6 TUN → Rust ipstack (no loopback hop)"
                                } else {
                                    "HTTP/HTTPS & SOCKS5 (auto-detect)"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = cs.onSurfaceVariant
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = if (isFullTunnel) "Direct In-Process" else endpointText,
                                style = MaterialTheme.typography.titleMedium.copy(
                                    fontFamily = if (isFullTunnel) FontFamily.Default else FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold
                                ),
                                color = if (isRunning) omni.accentEmerald else cs.primary
                            )
                        }
                        if (!isFullTunnel) {
                            IconButton(onClick = {
                                clipboard.setText(AnnotatedString(endpointText))
                                copiedEndpoint = true
                                notify("Copied $endpointText")
                            }) {
                                Icon(
                                    if (copiedEndpoint) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                                    contentDescription = "Copy endpoint",
                                    tint = if (copiedEndpoint) omni.accentEmerald else cs.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }
        }

        // Inline Self-Test Card
        item {
            val isFullTunnel = activeMode == OperationMode.FULL_TUNNEL_VPN
            SectionCard(
                title = "Connection Self-Test",
                subtitle = if (isFullTunnel) {
                    "Verifies live encrypted DoH (no loopback proxy port in Full-Tunnel)"
                } else {
                    "Probes https://www.cloudflare.com/cdn-cgi/trace via local proxy"
                },
                trailing = {
                    FilledTonalButton(
                        onClick = {
                            if (hapticsEnabled) haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            onRunSelfTest()
                        },
                        enabled = !selfTest.running
                    ) {
                        if (selfTest.running) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp
                            )
                            Spacer(Modifier.width(8.dp))
                            Text("Testing…")
                        } else {
                            Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Test")
                        }
                    }
                }
            ) {
                val res = selfTest.result
                if (res == null) {
                    Text(
                        text = if (isRunning) {
                            if (isFullTunnel) {
                                "Tap Test to probe DoH resolution; check Live Metrics below for TCP/TLS splits."
                            } else {
                                "Tap Test to verify end-to-end DoH + TLS fragmentation."
                            }
                        } else {
                            "Start OmniShield first, then run a self-test."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = cs.onSurfaceVariant
                    )
                } else {
                    val tone = if (res.success) omni.accentEmerald else omni.accentRose
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = tone.copy(alpha = 0.1f),
                        border = BorderStroke(1.dp, tone.copy(alpha = 0.3f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(
                                    if (res.success) Icons.Rounded.CheckCircle else Icons.Rounded.ErrorOutline,
                                    contentDescription = null,
                                    tint = tone,
                                    modifier = Modifier.size(20.dp)
                                )
                                Text(
                                    res.summary,
                                    style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                                    color = cs.onSurface
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                res.httpStatus?.let { PillBadge("HTTP $it", tint = tone) }
                                if (res.latencyMs > 0) PillBadge("${res.latencyMs} ms", tint = omni.accentCyan)
                                res.tls?.let { PillBadge("TLS $it", tint = omni.accentViolet) }
                            }
                            if (res.rawSnippet.isNotBlank()) {
                                Text(
                                    text = res.rawSnippet,
                                    style = MaterialTheme.typography.labelMedium.copy(fontFamily = FontFamily.Monospace),
                                    color = cs.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }
        }

        // Live Metrics Cards
        item {
            SectionCard(
                title = "Live Metrics",
                subtitle = "Strictly on-device counters",
                trailing = {
                    TextButton(onClick = {
                        onResetStats()
                        notify("Counters reset")
                    }) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Reset")
                    }
                }
            ) {
                val s = runtime.stats
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricCard(
                            label = "ACTIVE CONN",
                            value = s.activeConnections.toString(),
                            accent = if (s.activeConnections > 0) omni.accentEmerald else cs.onSurface,
                            detail = "${s.totalConnections} total",
                            modifier = Modifier.weight(1f)
                        )
                        MetricCard(
                            label = "DATA TRANSFERRED",
                            value = formatBytes(s.bytesSent + s.bytesReceived),
                            accent = omni.accentCyan,
                            detail = "↑ ${formatBytes(s.bytesSent)} · ↓ ${formatBytes(s.bytesReceived)}",
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricCard(
                            label = "TLS SPLITS",
                            value = s.tlsSplitCount.toString(),
                            accent = omni.accentViolet,
                            detail = "${s.httpBypassCount} HTTP · ${s.dohTlsSplitCount} DoH",
                            modifier = Modifier.weight(1f)
                        )
                        MetricCard(
                            label = "DOH QUERIES",
                            value = s.dohQueries.toString(),
                            accent = omni.accentEmerald,
                            detail = "${s.dohCacheHits} cache hits",
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricCard(
                            label = "DOH ERRORS",
                            value = s.dohErrors.toString(),
                            accent = if (s.dohErrors > 0) omni.accentAmber else cs.onSurfaceVariant,
                            modifier = Modifier.weight(1f)
                        )
                        MetricCard(
                            label = "FAILED CONNS",
                            value = s.failedConnections.toString(),
                            accent = if (s.failedConnections > 0) omni.accentRose else cs.onSurfaceVariant,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    if (activeMode == OperationMode.FULL_TUNNEL_VPN || s.quicBlockedCount > 0) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            MetricCard(
                                label = "QUIC BLOCKED",
                                value = s.quicBlockedCount.toString(),
                                accent = if (s.quicBlockedCount > 0) omni.accentViolet else cs.onSurfaceVariant,
                                detail = if (config.blockQuic) "UDP/443 dropped" else "Allowing UDP/443",
                                modifier = Modifier.weight(1f)
                            )
                            MetricCard(
                                label = "TUNNEL ENGINE",
                                value = if (activeMode == OperationMode.FULL_TUNNEL_VPN) "Rust" else "Kotlin",
                                accent = if (activeMode == OperationMode.FULL_TUNNEL_VPN) omni.accentCyan else cs.onSurfaceVariant,
                                detail = if (activeMode == OperationMode.FULL_TUNNEL_VPN) "ipstack 1.1.1 (direct)" else "TUN DNS + proxy",
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }
        }
    }
}
