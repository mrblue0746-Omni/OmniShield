package com.omnishield.app

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.Crossfade
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ListAlt
import androidx.compose.material.icons.automirrored.rounded.MenuBook
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.omnishield.app.core.LogSeverity
import com.omnishield.app.core.OperationMode
import com.omnishield.app.core.ThemePreset
import com.omnishield.app.service.ShieldRuntime
import com.omnishield.app.ui.MainViewModel
import com.omnishield.app.ui.components.LocalHapticsEnabled
import com.omnishield.app.ui.components.LocalNotifier
import com.omnishield.app.ui.components.PillBadge
import com.omnishield.app.ui.screens.HomeScreen
import com.omnishield.app.ui.screens.LogsScreen
import com.omnishield.app.ui.screens.SettingsScreen
import com.omnishield.app.ui.screens.SetupGuideScreen
import com.omnishield.app.ui.theme.LocalOmniColors
import com.omnishield.app.ui.theme.OmniShieldTheme
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

private enum class ShieldTab(val label: String, val icon: ImageVector) {
    SHIELD("Shield", Icons.Rounded.Shield),
    BYPASS("Bypass", Icons.Rounded.Tune),
    LOGS("Logs", Icons.AutoMirrored.Rounded.ListAlt),
    SETUP("Setup", Icons.AutoMirrored.Rounded.MenuBook)
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val vm: MainViewModel = viewModel()
            val config by vm.config.collectAsState()
            val systemDark = isSystemInDarkTheme()
            val isDark = when (config.themePreset) {
                ThemePreset.PAPER -> false
                ThemePreset.DYNAMIC -> systemDark
                else -> true
            }

            SideEffect {
                enableEdgeToEdge(
                    statusBarStyle = if (isDark) {
                        SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    } else {
                        SystemBarStyle.light(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT)
                    },
                    navigationBarStyle = if (isDark) {
                        SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    } else {
                        SystemBarStyle.light(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT)
                    }
                )
            }

            OmniShieldTheme(preset = config.themePreset) {
                OmniShieldAppShell(vm)
            }
        }
    }
}

@Composable
private fun OmniShieldAppShell(vm: MainViewModel) {
    val cs = MaterialTheme.colorScheme
    val omni = LocalOmniColors.current
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val haptic = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    val config by vm.config.collectAsState()
    val runtime by vm.runtime.collectAsState()
    val logs by vm.logs.collectAsState()
    val selfTest by vm.selfTest.collectAsState()
    val installedApps by vm.installedApps.collectAsState()
    val appsLoading by vm.appsLoading.collectAsState()

    var activeTab by remember { mutableStateOf(ShieldTab.SHIELD) }

    val alertCount = remember(logs) {
        logs.count { it.severity == LogSeverity.ERROR || it.severity == LogSeverity.WARNING }
    }

    // Lifecycle-gated polling: refreshes immediately on resume, polls every 500ms only while active.
    LaunchedEffect(lifecycleOwner, runtime.isRunning) {
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
            vm.refreshSnapshot()
            if (runtime.isRunning) {
                while (isActive) {
                    delay(500)
                    vm.refreshSnapshot()
                }
            }
        }
    }

    val notify: (String) -> Unit = remember(snackbarHostState, scope) {
        { message ->
            scope.launch {
                snackbarHostState.currentSnackbarData?.dismiss()
                snackbarHostState.showSnackbar(
                    message = message,
                    duration = SnackbarDuration.Short
                )
            }
        }
    }

    var pendingVpnMode by remember { mutableStateOf(OperationMode.VPN_DOH_PROXY) }
    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            val mode = pendingVpnMode
            ShieldRuntime.startService(context, mode)
            notify("Starting ${mode.shortLabel}…")
        } else {
            notify("VPN permission denied")
        }
    }

    val startSelectedMode: (OperationMode) -> Unit = { mode ->
        if (mode == OperationMode.VPN_DOH_PROXY || mode == OperationMode.FULL_TUNNEL_VPN) {
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                pendingVpnMode = mode
                vpnPrepareLauncher.launch(prepareIntent)
            } else {
                ShieldRuntime.startService(context, mode)
                notify("Starting ${mode.shortLabel}…")
            }
        } else {
            ShieldRuntime.startService(context, OperationMode.LOCAL_PROXY)
            notify("Starting Local Proxy…")
        }
    }

    var pendingStartMode by remember { mutableStateOf<OperationMode?>(null) }
    val notificationPermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) {
        val next = pendingStartMode
        pendingStartMode = null
        if (next != null) {
            startSelectedMode(next)
        }
    }

    val toggleShield: () -> Unit = {
        if (runtime.isRunning) {
            ShieldRuntime.stopActiveService(context)
            notify("Stopping OmniShield…")
        } else {
            val mode = config.operationMode
            val needsNotifPerm = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
            if (needsNotifPerm) {
                pendingStartMode = mode
                notificationPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                startSelectedMode(mode)
            }
        }
    }

    val restartShield: () -> Unit = {
        val targetMode = runtime.activeMode ?: config.operationMode
        scope.launch {
            notify("Restarting OmniShield…")
            ShieldRuntime.stopActiveService(context)
            var waited = 0
            while (ShieldRuntime.state.value.isRunning && waited < 3000) {
                delay(100)
                waited += 100
            }
            startSelectedMode(targetMode)
        }
    }

    CompositionLocalProvider(
        LocalNotifier provides notify,
        LocalHapticsEnabled provides config.hapticsEnabled
    ) {
        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = cs.background,
            snackbarHost = {
                SnackbarHost(hostState = snackbarHostState) { data ->
                    Snackbar(
                        snackbarData = data,
                        shape = RoundedCornerShape(14.dp),
                        containerColor = cs.surfaceContainerHighest,
                        contentColor = cs.onSurface
                    )
                }
            },
            topBar = {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(cs.background)
                        .windowInsetsPadding(WindowInsets.statusBars)
                        .padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(34.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(cs.primaryContainer),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                Icons.Rounded.Shield,
                                contentDescription = null,
                                tint = cs.onPrimaryContainer,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                        Column {
                            Text(
                                text = "OmniShield",
                                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                                color = cs.onSurface
                            )
                            Text(
                                text = "On-device anti-DPI & DoH",
                                style = MaterialTheme.typography.labelSmall,
                                color = cs.onSurfaceVariant
                            )
                        }
                    }
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        PillBadge(
                            text = if (runtime.isRunning) runtime.endpointLabel else "Off",
                            tint = if (runtime.isRunning) omni.accentEmerald else cs.onSurfaceVariant
                        )
                        PillBadge(text = "v${BuildConfig.VERSION_NAME}")
                    }
                }
            },
            bottomBar = {
                NavigationBar(containerColor = cs.surfaceContainerLow) {
                    ShieldTab.entries.forEach { tab ->
                        val selected = activeTab == tab
                        NavigationBarItem(
                            selected = selected,
                            onClick = {
                                if (config.hapticsEnabled && !selected) {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                }
                                activeTab = tab
                            },
                            icon = {
                                if (tab == ShieldTab.LOGS && alertCount > 0) {
                                    BadgedBox(
                                        badge = {
                                            Badge(
                                                containerColor = omni.accentAmber,
                                                contentColor = cs.surfaceContainerLowest
                                            ) {
                                                Text(if (alertCount > 99) "99+" else "$alertCount")
                                            }
                                        }
                                    ) {
                                        Icon(tab.icon, contentDescription = tab.label)
                                    }
                                } else {
                                    Icon(tab.icon, contentDescription = tab.label)
                                }
                            },
                            label = { Text(tab.label) }
                        )
                    }
                }
            }
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                Crossfade(targetState = activeTab, label = "tabCrossfade") { tab ->
                    when (tab) {
                        ShieldTab.SHIELD -> HomeScreen(
                            config = config,
                            runtime = runtime,
                            selfTest = selfTest,
                            onSelectMode = { mode -> vm.setOperationMode(mode) },
                            onToggleShield = toggleShield,
                            onRestartShield = restartShield,
                            onRunSelfTest = {
                                vm.runSelfTest { res ->
                                    notify(if (res.success) "Self-test passed (${res.latencyMs} ms)" else res.summary)
                                }
                            },
                            onResetStats = { vm.resetStats() }
                        )
                        ShieldTab.BYPASS -> SettingsScreen(
                            config = config,
                            installedApps = installedApps,
                            appsLoading = appsLoading,
                            vm = vm
                        )
                        ShieldTab.LOGS -> LogsScreen(
                            logs = logs,
                            loggingEnabled = config.enableConnectionLogs,
                            onClearLogs = { vm.clearLogs() }
                        )
                        ShieldTab.SETUP -> SetupGuideScreen(config = config)
                    }
                }
            }
        }
    }
}
