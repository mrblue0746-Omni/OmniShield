package com.omnishield.app.ui.screens

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DoNotDisturbOn
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.omnishield.app.core.DohProvider
import com.omnishield.app.core.ShieldConfig
import com.omnishield.app.ui.components.LocalNotifier
import com.omnishield.app.ui.components.PillBadge
import com.omnishield.app.ui.components.SectionCard
import com.omnishield.app.ui.theme.LocalOmniColors

@Composable
fun SetupGuideScreen(config: ShieldConfig) {
    val cs = MaterialTheme.colorScheme
    val omni = LocalOmniColors.current
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val notify = LocalNotifier.current

    val endpoint = "${config.listenHost}:${config.listenPort}"
    val loopbackEndpoint = "127.0.0.1:${config.listenPort}"

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // VPN Mode Guide
        item {
            SectionCard(
                title = "1. VPN Mode (Recommended)",
                subtitle = "No manual proxy config needed on Android 10+"
            ) {
                StepBullet("1", "Select VPN Mode (DoH + Proxy) on the Shield tab and tap Start.")
                Spacer(Modifier.height(6.dp))
                StepBullet("2", "Accept the local Android VPN prompt (no remote server is involved).")
                Spacer(Modifier.height(6.dp))
                StepBullet("3", "IPv4/UDP DNS queries route through encrypted RFC 8484 DoH on 10.111.222.2.")
                Spacer(Modifier.height(6.dp))
                StepBullet("4", "On Android 10+, proxy-aware apps automatically use 127.0.0.1:${config.listenPort} via setHttpProxy().")
            }
        }

        // Full-Tunnel VPN (Rust) Guide
        item {
            SectionCard(
                title = "2. Full-Tunnel VPN (Rust, Opt-In)",
                subtitle = "Direct in-process TCP/UDP engine — no loopback SOCKS5 hop or proxy port"
            ) {
                StepBullet("1", "Select Full-Tunnel VPN (Rust) on the Shield tab and tap Start.")
                Spacer(Modifier.height(6.dp))
                StepBullet("2", "All app IPv4/IPv6 TCP streams are processed directly in Rust ipstack with TLS SNI splitting, HTTP Host obfuscation, and domain rules (no 127.0.0.1 hop).")
                Spacer(Modifier.height(6.dp))
                StepBullet("3", "DNS (UDP/53) routes through DoH, and UDP/443 (QUIC) is dropped by default so browsers fall back to TCP/TLS 1.3 for SNI splitting.")
                Spacer(Modifier.height(6.dp))
                Text(
                    "Note: DPI mode, chunking, domain rules, and Block QUIC apply live without restarting Full-Tunnel. Only per-app VPN rule changes require a restart.",
                    style = MaterialTheme.typography.labelMedium,
                    color = cs.onSurfaceVariant
                )
            }
        }

        // Wi-Fi Manual Proxy Guide
        item {
            SectionCard(
                title = "3. Wi-Fi Manual Proxy",
                subtitle = "Useful for Local Proxy mode or Android 7–9"
            ) {
                StepBullet("1", "Switch to Local Proxy mode and start OmniShield.")
                Spacer(Modifier.height(6.dp))
                StepBullet("2", "Open Wi-Fi Settings → edit your connected network → Proxy → Manual.")
                Spacer(Modifier.height(6.dp))
                StepBullet("3", "Set Hostname to 127.0.0.1 and Port to ${config.listenPort}.")
                Spacer(Modifier.height(10.dp))
                CopyBox(label = "Manual Proxy Endpoint", value = loopbackEndpoint) {
                    clipboard.setText(AnnotatedString(loopbackEndpoint))
                    notify("Copied $loopbackEndpoint")
                }
                Spacer(Modifier.height(10.dp))
                FilledTonalButton(
                    onClick = {
                        runCatching {
                            context.startActivity(
                                Intent(Settings.ACTION_WIFI_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            )
                        }.onFailure {
                            notify("Unable to open Wi-Fi Settings")
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Rounded.Wifi, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Open Wi-Fi Settings")
                }
            }
        }

        // Browser / SOCKS5 Setup
        item {
            SectionCard(
                title = "4. Browser & SOCKS5 Apps",
                subtitle = "Auto-detects SOCKS5 (0x05) or HTTP/HTTPS on the same port"
            ) {
                Text(
                    "Point Firefox/FoxyProxy, Telegram, or any SOCKS5/HTTP-capable client at the local listener:",
                    style = MaterialTheme.typography.bodyMedium,
                    color = cs.onSurfaceVariant
                )
                Spacer(Modifier.height(8.dp))
                CopyBox(label = "SOCKS5 / HTTP Proxy", value = endpoint) {
                    clipboard.setText(AnnotatedString(endpoint))
                    notify("Copied $endpoint")
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    "Tip: Enable \"Proxy DNS when using SOCKS v5\" in your client so DNS resolution stays inside OmniShield's DoH resolver.",
                    style = MaterialTheme.typography.labelMedium,
                    color = cs.onSurfaceVariant
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    "QUIC Tip: In lightweight VPN Mode or Local Proxy mode, disable HTTP/3 (QUIC) in your browser if needed: chrome://flags/#enable-quic (Chrome) or network.http.http3.enable = false (Firefox).",
                    style = MaterialTheme.typography.labelMedium,
                    color = cs.onSurfaceVariant
                )
                if (config.allowLan) {
                    val lanIp = androidx.compose.runtime.remember { findLocalLanIpv4() }
                    if (lanIp != null) {
                        val lanEndpoint = "$lanIp:${config.listenPort}"
                        Spacer(Modifier.height(10.dp))
                        CopyBox(label = "LAN Device Proxy (Wi-Fi)", value = lanEndpoint) {
                            clipboard.setText(AnnotatedString(lanEndpoint))
                            notify("Copied $lanEndpoint")
                        }
                    }
                }
            }
        }

        // DoH Provider Tips
        item {
            SectionCard(
                title = "5. DoH Provider Tips",
                subtitle = "All built-in presets connect straight to bootstrap IPs"
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    DohProvider.entries.filter { it != DohProvider.CUSTOM }.forEach { p ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(p.label, style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium))
                                Text(
                                    "${p.bootstrapIp} · ${p.fallbackIp}",
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                    color = cs.onSurfaceVariant
                                )
                            }
                            PillBadge(
                                text = when (p) {
                                    DohProvider.CLOUDFLARE -> "Fast"
                                    DohProvider.GOOGLE -> "Reliable"
                                    DohProvider.QUAD9 -> "Security"
                                    DohProvider.ADGUARD -> "Ad-filter"
                                    DohProvider.CUSTOM -> "Custom"
                                },
                                tint = omni.accentCyan
                            )
                        }
                    }
                }
            }
        }

        // Honest Limitations
        item {
            SectionCard(
                title = "Honest Limitations",
                subtitle = "OmniShield is an on-device anti-DPI tool — not a remote VPN"
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    LimitRow(
                        positive = true,
                        text = "Bypasses ISP DNS poisoning & hijacking via encrypted RFC 8484 DoH to bootstrap IPs."
                    )
                    LimitRow(
                        positive = true,
                        text = "Bypasses SNI-based TLS inspection by splitting ClientHello inside the SNI hostname and chunking TCP writes."
                    )
                    LimitRow(
                        positive = true,
                        text = "Bypasses naive plain HTTP Host-header DPI by rewriting Host: to hOsT:."
                    )
                    LimitRow(
                        positive = false,
                        text = "Does NOT bypass server IP-based blocking (traffic still connects directly to the destination IP)."
                    )
                    LimitRow(
                        positive = false,
                        text = "Does NOT hide your public IP address, destination IPs, or traffic volume from your ISP or websites."
                    )
                    LimitRow(
                        positive = false,
                        text = "In default lightweight VPN Mode, apps that ignore Android's HTTP proxy hint need manual SOCKS5/HTTP settings — or switch to Full-Tunnel VPN (Rust)."
                    )
                }
            }
        }
    }
}

@Composable
private fun StepBullet(number: String, text: String) {
    val cs = MaterialTheme.colorScheme
    Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        PillBadge(number, active = true)
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium,
            color = cs.onSurface,
            modifier = Modifier.padding(top = 2.dp)
        )
    }
}

@Composable
private fun CopyBox(label: String, value: String, onCopy: () -> Unit) {
    val cs = MaterialTheme.colorScheme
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
                Text(label, style = MaterialTheme.typography.labelSmall, color = cs.onSurfaceVariant)
                Text(
                    value,
                    style = MaterialTheme.typography.bodyMedium.copy(
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold
                    ),
                    color = cs.primary
                )
            }
            IconButton(onClick = onCopy) {
                Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy $label", tint = cs.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun LimitRow(positive: Boolean, text: String) {
    val omni = LocalOmniColors.current
    val cs = MaterialTheme.colorScheme
    val color = if (positive) omni.accentEmerald else omni.accentRose
    Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Icon(
            imageVector = if (positive) Icons.Rounded.CheckCircle else Icons.Rounded.DoNotDisturbOn,
            contentDescription = null,
            tint = color,
            modifier = Modifier.size(18.dp).padding(top = 2.dp)
        )
        Text(text, style = MaterialTheme.typography.bodyMedium, color = cs.onSurface)
    }
}

private fun findLocalLanIpv4(): String? = runCatching {
    val interfaces = java.net.NetworkInterface.getNetworkInterfaces() ?: return null
    for (iface in interfaces) {
        if (!iface.isUp || iface.isLoopback || iface.name.startsWith("tun")) continue
        val addrs = iface.inetAddresses
        for (addr in addrs) {
            if (addr is java.net.Inet4Address && !addr.isLoopbackAddress && addr.isSiteLocalAddress) {
                return addr.hostAddress
            }
        }
    }
    null
}.getOrNull()
