package com.omnishield.app.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.omnishield.app.core.ConnectionLogEntry
import com.omnishield.app.core.LogSeverity
import com.omnishield.app.ui.components.LocalNotifier
import com.omnishield.app.ui.components.PillBadge
import com.omnishield.app.ui.components.formatTimestamp
import com.omnishield.app.ui.theme.LocalOmniColors

private enum class LogFilter(val label: String) {
    ALL("All"),
    SUCCESS("Success"),
    INFO("Info"),
    WARNING("Warning"),
    ERROR("Error"),
    TLS("TLS"),
    HTTP("HTTP"),
    DOH("DoH")
}

@Composable
fun LogsScreen(
    logs: List<ConnectionLogEntry>,
    loggingEnabled: Boolean,
    onClearLogs: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val omni = LocalOmniColors.current
    val clipboard = LocalClipboardManager.current
    val notify = LocalNotifier.current

    var filter by remember { mutableStateOf(LogFilter.ALL) }
    var search by remember { mutableStateOf("") }
    var expandedId by remember { mutableStateOf<Long?>(null) }

    val filtered = remember(logs, filter, search) {
        val q = search.trim()
        logs.filter { entry ->
            val matchFilter = when (filter) {
                LogFilter.ALL -> true
                LogFilter.SUCCESS -> entry.severity == LogSeverity.SUCCESS
                LogFilter.INFO -> entry.severity == LogSeverity.INFO
                LogFilter.WARNING -> entry.severity == LogSeverity.WARNING
                LogFilter.ERROR -> entry.severity == LogSeverity.ERROR
                LogFilter.TLS -> entry.action.contains("TLS", true) || entry.action.contains("Record", true) || entry.action.contains("TCP", true) || entry.detail.contains("SNI", true)
                LogFilter.HTTP -> entry.protocol.contains("HTTP", true)
                LogFilter.DOH -> entry.protocol.contains("DoH", true) || entry.protocol.contains("DNS", true) || entry.dnsSource.equals("DoH", true)
            }
            val matchSearch = q.isEmpty() ||
                entry.target.contains(q, true) ||
                entry.protocol.contains(q, true) ||
                entry.action.contains(q, true) ||
                entry.detail.contains(q, true)
            matchFilter && matchSearch
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp)
            .padding(top = 12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text("Connection Logs", style = MaterialTheme.typography.titleMedium)
                Text(
                    text = if (loggingEnabled) {
                        "${filtered.size} of ${logs.size} in-memory entries (max 250)"
                    } else {
                        "Logging paused in Bypass → Privacy"
                    },
                    style = MaterialTheme.typography.labelMedium,
                    color = cs.onSurfaceVariant
                )
            }
            TextButton(
                onClick = {
                    onClearLogs()
                    notify("Logs cleared")
                },
                enabled = logs.isNotEmpty()
            ) {
                Icon(Icons.Rounded.DeleteSweep, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(4.dp))
                Text("Clear")
            }
        }

        Spacer(Modifier.height(8.dp))

        OutlinedTextField(
            value = search,
            onValueChange = { search = it },
            placeholder = { Text("Filter by host, action, or protocol…") },
            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
            trailingIcon = {
                if (search.isNotEmpty()) {
                    IconButton(onClick = { search = "" }) {
                        Icon(Icons.Rounded.Close, contentDescription = "Clear search")
                    }
                }
            },
            singleLine = true,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        )

        Spacer(Modifier.height(8.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            LogFilter.entries.forEach { f ->
                FilterChip(
                    selected = filter == f,
                    onClick = { filter = f },
                    label = { Text(f.label) }
                )
            }
        }

        Spacer(Modifier.height(8.dp))

        if (filtered.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentAlignment = Alignment.Center
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        text = if (logs.isEmpty()) "No connections logged yet" else "No entries match filter",
                        style = MaterialTheme.typography.titleMedium,
                        color = cs.onSurfaceVariant
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Logs live strictly in RAM and never leave your device.",
                        style = MaterialTheme.typography.labelMedium,
                        color = cs.onSurfaceVariant.copy(alpha = 0.75f)
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(bottom = 16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(filtered, key = { it.id }) { entry ->
                    val expanded = expandedId == entry.id
                    val sevColor = when (entry.severity) {
                        LogSeverity.SUCCESS -> omni.accentEmerald
                        LogSeverity.INFO -> omni.accentCyan
                        LogSeverity.WARNING -> omni.accentAmber
                        LogSeverity.ERROR -> omni.accentRose
                    }
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = cs.surfaceContainerLow,
                        border = BorderStroke(
                            1.dp,
                            if (expanded) sevColor.copy(alpha = 0.45f) else cs.outlineVariant
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(16.dp))
                            .clickable { expandedId = if (expanded) null else entry.id }
                    ) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(8.dp)
                                        .clip(CircleShape)
                                        .background(sevColor)
                                )
                                PillBadge(entry.protocol, tint = sevColor)
                                Text(
                                    text = entry.target,
                                    style = MaterialTheme.typography.bodyMedium.copy(
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.Medium
                                    ),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                Icon(
                                    if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                    contentDescription = if (expanded) "Collapse" else "Expand",
                                    tint = cs.onSurfaceVariant,
                                    modifier = Modifier.size(18.dp)
                                )
                            }

                            Spacer(Modifier.height(6.dp))

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text(
                                        text = entry.action,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = sevColor
                                    )
                                    Text(
                                        text = "DNS: ${entry.dnsSource}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = cs.onSurfaceVariant
                                    )
                                    if (entry.latencyMs > 0) {
                                        Text(
                                            text = "${entry.latencyMs}ms",
                                            style = MaterialTheme.typography.labelMedium.copy(fontFamily = FontFamily.Monospace),
                                            color = cs.onSurfaceVariant
                                        )
                                    }
                                }
                                Text(
                                    text = formatTimestamp(entry.timestampMs),
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                    color = cs.onSurfaceVariant
                                )
                            }

                            AnimatedVisibility(visible = expanded) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(top = 10.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Surface(
                                        shape = RoundedCornerShape(12.dp),
                                        color = cs.surfaceContainer,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text(
                                            text = buildString {
                                                append("Target: ").append(entry.target).append('\n')
                                                append("Protocol: ").append(entry.protocol).append('\n')
                                                append("Action: ").append(entry.action).append('\n')
                                                append("Severity: ").append(entry.severity.label).append('\n')
                                                append("DNS Source: ").append(entry.dnsSource).append('\n')
                                                append("Latency: ").append(entry.latencyMs).append(" ms")
                                                if (entry.detail.isNotBlank()) {
                                                    append("\nDetail: ").append(entry.detail)
                                                }
                                            },
                                            style = MaterialTheme.typography.labelMedium.copy(fontFamily = FontFamily.Monospace),
                                            color = cs.onSurface,
                                            modifier = Modifier.padding(10.dp)
                                        )
                                    }
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.End
                                    ) {
                                        TextButton(onClick = {
                                            val text = "[${formatTimestamp(entry.timestampMs)}] ${entry.protocol} ${entry.target} · ${entry.action} · DNS=${entry.dnsSource} · ${entry.latencyMs}ms ${entry.detail}".trim()
                                            clipboard.setText(AnnotatedString(text))
                                            notify("Copied log entry")
                                        }) {
                                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text("Copy Details")
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
