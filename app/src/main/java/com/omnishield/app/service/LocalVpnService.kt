package com.omnishield.app.service

import android.content.Intent
import android.content.pm.PackageManager
import android.net.ProxyInfo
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
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class LocalVpnService : VpnService() {
    private lateinit var configStore: ConfigStore
    @Volatile
    private var proxyServer: LocalProxyServer? = null
    @Volatile
    private var dohResolver: DohResolver? = null
    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null
    @Volatile
    private var tunReaderThread: Thread? = null
    @Volatile
    private var dnsPool: ExecutorService? = null
    private val tunRunning = AtomicBoolean(false)
    private val startingOrRunning = AtomicBoolean(false)
    private val generation = AtomicLong(0)
    private val tunWriteLock = Any()
    private val startupExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "omnishield-vpn-start").apply { isDaemon = true }
    }

    override fun onCreate() {
        super.onCreate()
        configStore = ConfigStore.get(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ShieldRuntime.ACTION_STOP) {
            stopVpnAndSelf()
            return START_NOT_STICKY
        }

        val config = configStore.current()
        val initialNotif = ProxyNotificationHelper.buildNotification(
            context = this,
            title = "OmniShield · VPN Mode",
            contentText = "Starting DoH + local proxy…",
            stopServiceClass = LocalVpnService::class.java
        )
        ProxyNotificationHelper.startForegroundCompat(this, initialNotif)

        if (!startingOrRunning.compareAndSet(false, true)) {
            return START_STICKY
        }
        val myGen = generation.incrementAndGet()

        startupExecutor.execute {
            startVpnAsync(myGen, config)
        }
        return START_STICKY
    }

    private fun startVpnAsync(myGen: Long, config: ShieldConfig) {
        // Ensure any prior teardown closes the listening port off the main thread before rebinding.
        runCatching { pendingTeardown?.join(500) }
        if (generation.get() != myGen) return

        var localServer: LocalProxyServer? = null
        var localTun: ParcelFileDescriptor? = null
        try {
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
                .setSession("OmniShield")
                .setMtu(VPN_MTU)
                .addAddress(TUN_ADDRESS, 32)
                .addDnsServer(TUN_DNS_ADDRESS)
                .addRoute(TUN_DNS_ADDRESS, 32)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", actualPort))
            }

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
                    protocol = "VPN",
                    target = "App Rules",
                    action = "Fallback",
                    detail = rulePlan.fallbackReason
                )
            }

            if (generation.get() != myGen) {
                server.stop()
                return
            }

            val tun = builder.establish()
                ?: throw IllegalStateException("VPN permission denied or revoked by system.")
            localTun = tun

            if (generation.get() != myGen) {
                runCatching { tun.close() }
                server.stop()
                return
            }

            proxyServer = server
            tunInterface = tun
            ShieldRuntime.attachDohResolver(resolver)

            val pool = Executors.newFixedThreadPool(DNS_WORKER_THREADS) { r ->
                Thread(r, "omnishield-doh-tun").apply { isDaemon = true }
            }
            dnsPool = pool
            tunRunning.set(true)

            val reader = Thread({ runTunLoop(tun, resolver, pool) }, "omnishield-tun-reader").apply {
                isDaemon = true
                start()
            }
            tunReaderThread = reader

            val endpoint = "127.0.0.1:$actualPort"
            val note = buildString {
                if (rulePlan.fallbackReason != null) append(rulePlan.fallbackReason)
                else if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                    append("Android 9 or older: VPN handles DoH DNS; set Wi-Fi manual proxy to $endpoint for HTTP/TLS bypass.")
                }
            }.ifBlank { null }

            ShieldRuntime.stats.log(
                enabled = config.enableConnectionLogs,
                severity = LogSeverity.SUCCESS,
                protocol = "VPN",
                target = endpoint,
                action = "Started",
                dnsSource = if (config.dohEnabled) config.dohProvider.label else "System",
                detail = "TUN $TUN_ADDRESS → DNS $TUN_DNS_ADDRESS (${config.bypassMode.shortLabel})"
            )

            val activeNotif = ProxyNotificationHelper.buildNotification(
                context = this,
                title = "OmniShield · VPN Active",
                contentText = "DoH + Proxy on $endpoint",
                stopServiceClass = LocalVpnService::class.java
            )
            ProxyNotificationHelper.startForegroundCompat(this, activeNotif)
            ShieldRuntime.markRunning(
                context = this,
                mode = OperationMode.VPN_DOH_PROXY,
                boundHost = "127.0.0.1",
                actualPort = actualPort,
                configSnapshot = config,
                statusNote = note
            )
        } catch (e: Exception) {
            runCatching { localTun?.close() }
            runCatching { localServer?.stop() }
            if (generation.get() != myGen) return
            val msg = e.message ?: e.javaClass.simpleName
            ShieldRuntime.stats.log(
                enabled = config.enableConnectionLogs,
                severity = LogSeverity.ERROR,
                protocol = "VPN",
                target = "TUN",
                action = "Start Failed",
                detail = msg
            )
            cleanupResources()
            startingOrRunning.set(false)
            ShieldRuntime.markStopped(this, error = "VPN start failed: $msg")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun runTunLoop(
        tun: ParcelFileDescriptor,
        resolver: DohResolver,
        pool: ExecutorService
    ) {
        val input = FileInputStream(tun.fileDescriptor)
        val output = FileOutputStream(tun.fileDescriptor)
        val packet = ByteArray(VPN_MTU + 128)

        while (tunRunning.get()) {
            val readLen = try {
                input.read(packet)
            } catch (_: IOException) {
                break
            }
            if (readLen <= 0) continue

            val query = DnsPacketHelper.parseIpv4UdpDnsQuery(packet, readLen) ?: continue
            val queryCopy = query.copy(
                srcIp = query.srcIp.copyOf(),
                dstIp = query.dstIp.copyOf(),
                dnsPayload = query.dnsPayload.copyOf()
            )
            try {
                pool.execute {
                    val startMs = System.currentTimeMillis()
                    val cfg = configStore.current()
                    val rawResp = resolver.resolveRawDnsQuery(queryCopy.dnsPayload)
                    val dnsResp = rawResp ?: DnsPacketHelper.buildDnsErrorResponse(queryCopy.dnsPayload, rcode = 2)
                    val ipPacket = DnsPacketHelper.buildIpv4UdpDnsResponse(queryCopy, dnsResp)
                    synchronized(tunWriteLock) {
                        if (tunRunning.get()) {
                            runCatching { output.write(ipPacket) }
                        }
                    }
                    if (rawResp == null) {
                        ShieldRuntime.stats.log(
                            enabled = cfg.enableConnectionLogs,
                            severity = LogSeverity.WARNING,
                            protocol = "DNS",
                            target = queryCopy.queryDomain ?: "unknown",
                            action = "SERVFAIL",
                            dnsSource = if (cfg.dohEnabled) cfg.dohProvider.label else "System",
                            latencyMs = System.currentTimeMillis() - startMs,
                            detail = "DoH query returned no answer"
                        )
                    }
                }
            } catch (_: Exception) {
                break
            }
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

    private fun stopVpnAndSelf(error: String? = null) {
        generation.incrementAndGet()
        val wasRunning = startingOrRunning.getAndSet(false) || tunRunning.get() || proxyServer?.isRunning == true
        cleanupResourcesAsync()
        if (wasRunning) {
            ShieldRuntime.stats.log(
                enabled = configStore.current().enableConnectionLogs,
                severity = LogSeverity.INFO,
                protocol = "VPN",
                target = "TUN",
                action = "Stopped",
                detail = "VPN session closed"
            )
            ShieldRuntime.markStopped(this, error = error)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun cleanupResources() {
        cleanupResourcesAsync()
    }

    private fun cleanupResourcesAsync() {
        tunRunning.set(false)
        val tun = tunInterface
        tunInterface = null
        val reader = tunReaderThread
        tunReaderThread = null
        val pool = dnsPool
        dnsPool = null
        val resolver = dohResolver
        dohResolver = null
        val server = proxyServer
        proxyServer = null

        if (tun == null && reader == null && pool == null && resolver == null && server == null) {
            return
        }

        val teardown = Thread({
            // Close TUN first so Android removes the VPN status icon immediately.
            runCatching { tun?.close() }
            resolver?.cancelInFlight()
            runCatching { server?.stop() }
            reader?.interrupt()
            pool?.shutdownNow()
        }, "omnishield-vpn-stop").apply {
            isDaemon = true
            start()
        }
        pendingTeardown = teardown
    }

    override fun onRevoke() {
        stopVpnAndSelf(error = "VPN permission was revoked by Android.")
        super.onRevoke()
    }

    override fun onDestroy() {
        generation.incrementAndGet()
        val wasActive = startingOrRunning.getAndSet(false) || tunRunning.get() || proxyServer?.isRunning == true
        cleanupResourcesAsync()
        startupExecutor.shutdownNow()
        if (wasActive && ShieldRuntime.state.value.activeMode == OperationMode.VPN_DOH_PROXY) {
            ShieldRuntime.markStopped(this)
        }
        super.onDestroy()
    }

    companion object {
        const val VPN_MTU = 1500
        const val TUN_ADDRESS = "10.111.222.1"
        const val TUN_DNS_ADDRESS = "10.111.222.2"
        const val DNS_WORKER_THREADS = 8

        @Volatile
        private var pendingTeardown: Thread? = null
    }
}
