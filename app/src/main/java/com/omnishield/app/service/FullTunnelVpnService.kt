package com.omnishield.app.service

import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.omnishield.app.core.DnsPacketHelper
import com.omnishield.app.core.DohResolver
import com.omnishield.app.core.LocalProxyServer
import com.omnishield.app.core.LogSeverity
import com.omnishield.app.core.OperationMode
import com.omnishield.app.core.ShieldConfig
import com.omnishield.app.core.SocketProtector
import com.omnishield.app.core.VpnAppRuleResolver
import com.omnishield.app.data.ConfigStore
import com.omnishield.app.tunnel.NativeTunnel
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class FullTunnelVpnService : VpnService() {
    private lateinit var configStore: ConfigStore
    @Volatile
    private var proxyServer: LocalProxyServer? = null
    @Volatile
    private var dohResolver: DohResolver? = null
    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null
    private val startingOrRunning = AtomicBoolean(false)
    private val generation = AtomicLong(0)
    private val startupExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "omnishield-full-start").apply { isDaemon = true }
    }

    override fun onCreate() {
        super.onCreate()
        configStore = ConfigStore.get(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ShieldRuntime.ACTION_STOP) {
            stopTunnelAndSelf()
            return START_NOT_STICKY
        }

        val config = configStore.current()
        val initialNotif = ProxyNotificationHelper.buildNotification(
            context = this,
            title = "OmniShield · Full-Tunnel VPN",
            contentText = "Starting Rust ipstack + local proxy…",
            stopServiceClass = FullTunnelVpnService::class.java
        )
        ProxyNotificationHelper.startForegroundCompat(this, initialNotif)

        if (!startingOrRunning.compareAndSet(false, true)) {
            return START_STICKY
        }
        val myGen = generation.incrementAndGet()

        startupExecutor.execute {
            startFullTunnelAsync(myGen, config)
        }
        return START_STICKY
    }

    private fun startFullTunnelAsync(myGen: Long, config: ShieldConfig) {
        runCatching { pendingTeardown?.join(500) }
        if (generation.get() != myGen) return

        var localServer: LocalProxyServer? = null
        var localTun: ParcelFileDescriptor? = null
        try {
            if (!NativeTunnel.isAvailable) {
                throw IllegalStateException(
                    "Native Rust tunnel library unavailable: ${NativeTunnel.loadError ?: "unknown error"}"
                )
            }

            val protector = SocketProtector { socket -> protect(socket) }
            val resolver = DohResolver(
                configProvider = { configStore.current() },
                socketProtector = protector,
                stats = ShieldRuntime.stats
            )
            dohResolver = resolver

            val server = LocalProxyServer(
                configProvider = { configStore.current() },
                dohResolver = resolver,
                socketProtector = protector,
                stats = ShieldRuntime.stats
            )
            val actualPort = server.start(bindHost = "127.0.0.1", port = config.listenPort)
            localServer = server

            if (generation.get() != myGen) {
                resolver.cancelInFlight()
                server.stop()
                return
            }

            val builder = Builder()
                .setSession("OmniShield Full-Tunnel")
                .setMtu(VPN_MTU)
                .addAddress(TUN_IPV4_ADDRESS, 32)
                .addAddress(TUN_IPV6_ADDRESS, 128)
                .addDnsServer(TUN_IPV4_DNS)
                .addDnsServer(TUN_IPV6_DNS)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)

            val installedPackages = getInstalledPackageNames()
            val rulePlan = VpnAppRuleResolver.resolve(
                mode = config.vpnAppRuleMode,
                selectedPackages = config.vpnAppPackages,
                installedPackages = installedPackages,
                selfPackage = packageName
            )

            // Android forbids calling both addAllowedApplication and addDisallowedApplication.
            if (rulePlan.allowedPackages.isNotEmpty()) {
                for (pkg in rulePlan.allowedPackages) {
                    runCatching { builder.addAllowedApplication(pkg) }
                }
            } else {
                for (pkg in rulePlan.disallowedPackages) {
                    runCatching { builder.addDisallowedApplication(pkg) }
                }
            }

            if (rulePlan.fallbackReason != null) {
                ShieldRuntime.stats.log(
                    enabled = config.enableConnectionLogs,
                    severity = LogSeverity.WARNING,
                    protocol = "FullTunnel",
                    target = "App Rules",
                    action = "Fallback",
                    detail = rulePlan.fallbackReason
                )
            }

            if (generation.get() != myGen) {
                resolver.cancelInFlight()
                server.stop()
                return
            }

            val tun = builder.establish()
                ?: throw IllegalStateException("VPN permission denied or revoked by system.")
            localTun = tun

            if (generation.get() != myGen) {
                runCatching { tun.close() }
                resolver.cancelInFlight()
                server.stop()
                return
            }

            val callback = object : NativeTunnel.Callback {
                override fun protectSocket(fd: Int): Boolean = protect(fd)

                override fun resolveDns(query: ByteArray): ByteArray? {
                    val startMs = System.currentTimeMillis()
                    val cfg = configStore.current()
                    val raw = resolver.resolveRawDnsQuery(query)
                    if (raw != null) return raw
                    val q = DnsPacketHelper.parseQuestion(query)
                    ShieldRuntime.stats.log(
                        enabled = cfg.enableConnectionLogs,
                        severity = LogSeverity.WARNING,
                        protocol = "DNS",
                        target = q?.domain ?: "unknown",
                        action = "SERVFAIL",
                        dnsSource = if (cfg.dohEnabled) cfg.dohProvider.label else "System",
                        latencyMs = System.currentTimeMillis() - startMs,
                        detail = "DoH query returned no answer (Full-Tunnel)"
                    )
                    return DnsPacketHelper.buildDnsErrorResponse(query, rcode = 2)
                }
            }

            val started = NativeTunnel.nativeStart(
                tunFd = tun.fd,
                socksPort = actualPort,
                blockQuic = config.blockQuic,
                mtu = VPN_MTU,
                callback = callback
            )
            if (!started) {
                throw IllegalStateException("Failed to initialize Rust ipstack tunnel.")
            }

            proxyServer = server
            tunInterface = tun
            ShieldRuntime.attachDohResolver(resolver)

            val endpoint = "127.0.0.1:$actualPort"
            val quicLabel = if (config.blockQuic) "QUIC blocked" else "QUIC allowed"
            val engineVer = runCatching { NativeTunnel.nativeVersion() }.getOrDefault("ipstack")

            ShieldRuntime.stats.log(
                enabled = config.enableConnectionLogs,
                severity = LogSeverity.SUCCESS,
                protocol = "FullTunnel",
                target = endpoint,
                action = "Started",
                dnsSource = if (config.dohEnabled) config.dohProvider.label else "System",
                detail = "$engineVer · $quicLabel · ${config.bypassMode.shortLabel}"
            )

            val activeNotif = ProxyNotificationHelper.buildNotification(
                context = this,
                title = "OmniShield · Full-Tunnel Active",
                contentText = "All apps via Rust ipstack ($quicLabel)",
                stopServiceClass = FullTunnelVpnService::class.java
            )
            ProxyNotificationHelper.startForegroundCompat(this, activeNotif)
            ShieldRuntime.markRunning(
                context = this,
                mode = OperationMode.FULL_TUNNEL_VPN,
                boundHost = "127.0.0.1",
                actualPort = actualPort,
                configSnapshot = config,
                statusNote = rulePlan.fallbackReason
            )
        } catch (e: Exception) {
            runCatching { NativeTunnel.nativeStop() }
            runCatching { localTun?.close() }
            runCatching { dohResolver?.cancelInFlight() }
            runCatching { localServer?.stop() }
            if (generation.get() != myGen) return
            val msg = e.message ?: e.javaClass.simpleName
            ShieldRuntime.stats.log(
                enabled = config.enableConnectionLogs,
                severity = LogSeverity.ERROR,
                protocol = "FullTunnel",
                target = "TUN",
                action = "Start Failed",
                detail = msg
            )
            cleanupResourcesAsync()
            startingOrRunning.set(false)
            ShieldRuntime.markStopped(this, error = "Full-Tunnel start failed: $msg")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    @Suppress("DEPRECATION")
    private fun getInstalledPackageNames(): Set<String> {
        return try {
            val apps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                packageManager.getInstalledApplications(0)
            }
            apps.map { it.packageName }.toSet()
        } catch (_: Exception) {
            setOf(packageName)
        }
    }

    private fun stopTunnelAndSelf(error: String? = null) {
        generation.incrementAndGet()
        val wasRunning = startingOrRunning.getAndSet(false) || tunInterface != null || proxyServer?.isRunning == true
        cleanupResourcesAsync()
        if (wasRunning) {
            ShieldRuntime.stats.log(
                enabled = configStore.current().enableConnectionLogs,
                severity = LogSeverity.INFO,
                protocol = "FullTunnel",
                target = "TUN",
                action = "Stopped",
                detail = "Full-Tunnel session closed"
            )
            ShieldRuntime.markStopped(this, error = error)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun cleanupResourcesAsync() {
        val tun = tunInterface
        tunInterface = null
        val resolver = dohResolver
        dohResolver = null
        val server = proxyServer
        proxyServer = null

        val teardown = Thread({
            if (NativeTunnel.isAvailable) {
                runCatching { NativeTunnel.nativeStop() }
            }
            runCatching { tun?.close() }
            resolver?.cancelInFlight()
            runCatching { server?.stop() }
        }, "omnishield-full-stop").apply {
            isDaemon = true
            start()
        }
        pendingTeardown = teardown
    }

    override fun onRevoke() {
        stopTunnelAndSelf(error = "VPN permission was revoked by Android.")
        super.onRevoke()
    }

    override fun onDestroy() {
        generation.incrementAndGet()
        val wasActive = startingOrRunning.getAndSet(false) || tunInterface != null || proxyServer?.isRunning == true
        cleanupResourcesAsync()
        startupExecutor.shutdownNow()
        if (wasActive && ShieldRuntime.state.value.activeMode == OperationMode.FULL_TUNNEL_VPN) {
            ShieldRuntime.markStopped(this)
        }
        super.onDestroy()
    }

    companion object {
        const val VPN_MTU = 1500
        const val TUN_IPV4_ADDRESS = "10.111.222.1"
        const val TUN_IPV4_DNS = "10.111.222.2"
        const val TUN_IPV6_ADDRESS = "fd11:222::1"
        const val TUN_IPV6_DNS = "fd11:222::2"

        @Volatile
        private var pendingTeardown: Thread? = null
    }
}
