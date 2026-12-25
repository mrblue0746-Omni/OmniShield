package com.omnishield.app.service

import android.app.Service
import android.content.Intent
import android.os.IBinder
import com.omnishield.app.core.DohResolver
import com.omnishield.app.core.LocalProxyServer
import com.omnishield.app.core.LogSeverity
import com.omnishield.app.core.OperationMode
import com.omnishield.app.core.SocketProtector
import com.omnishield.app.data.ConfigStore
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class ProxyService : Service() {
    private lateinit var configStore: ConfigStore
    @Volatile
    private var proxyServer: LocalProxyServer? = null
    private val startingOrRunning = AtomicBoolean(false)
    private val generation = AtomicLong(0)
    private val startupExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "omnishield-proxy-start").apply { isDaemon = true }
    }

    override fun onCreate() {
        super.onCreate()
        configStore = ConfigStore.get(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ShieldRuntime.ACTION_STOP) {
            stopProxyAndSelf()
            return START_NOT_STICKY
        }

        val config = configStore.current()
        val initialNotif = ProxyNotificationHelper.buildNotification(
            context = this,
            title = "OmniShield · Local Proxy",
            contentText = "Starting on ${config.listenHost}:${config.listenPort}…",
            stopServiceClass = ProxyService::class.java
        )
        ProxyNotificationHelper.startForegroundCompat(this, initialNotif)

        if (!startingOrRunning.compareAndSet(false, true)) {
            return START_STICKY
        }
        val myGen = generation.incrementAndGet()

        startupExecutor.execute {
            startProxyAsync(myGen, config)
        }
        return START_STICKY
    }

    private fun startProxyAsync(myGen: Long, config: com.omnishield.app.core.ShieldConfig) {
        runCatching { pendingTeardown?.join(500) }
        if (generation.get() != myGen) return

        try {
            val resolver = DohResolver(
                configProvider = { configStore.current() },
                socketProtector = SocketProtector.NO_OP,
                stats = ShieldRuntime.stats
            )
            val server = LocalProxyServer(
                configProvider = { configStore.current() },
                dohResolver = resolver,
                socketProtector = SocketProtector.NO_OP,
                stats = ShieldRuntime.stats
            )
            val port = server.start()

            if (generation.get() != myGen) {
                resolver.cancelInFlight()
                server.stop()
                return
            }

            proxyServer = server
            ShieldRuntime.attachDohResolver(resolver)

            val endpoint = "${server.boundHost}:$port"
            ShieldRuntime.stats.log(
                enabled = config.enableConnectionLogs,
                severity = LogSeverity.SUCCESS,
                protocol = "Proxy",
                target = endpoint,
                action = "Started",
                dnsSource = if (config.dohEnabled) config.dohProvider.label else "System",
                detail = "Local Proxy active (${config.bypassMode.shortLabel})"
            )
            val activeNotif = ProxyNotificationHelper.buildNotification(
                context = this,
                title = "OmniShield · Local Proxy",
                contentText = "Listening on $endpoint",
                stopServiceClass = ProxyService::class.java
            )
            ProxyNotificationHelper.startForegroundCompat(this, activeNotif)
            ShieldRuntime.markRunning(
                context = this,
                mode = OperationMode.LOCAL_PROXY,
                boundHost = server.boundHost,
                actualPort = port,
                configSnapshot = config,
                statusNote = if (config.allowLan) "LAN access enabled on $endpoint" else null
            )
        } catch (e: Exception) {
            if (generation.get() != myGen) return
            val msg = e.message ?: e.javaClass.simpleName
            ShieldRuntime.stats.log(
                enabled = config.enableConnectionLogs,
                severity = LogSeverity.ERROR,
                protocol = "Proxy",
                target = "${config.listenHost}:${config.listenPort}",
                action = "Start Failed",
                detail = msg
            )
            startingOrRunning.set(false)
            ShieldRuntime.markStopped(this, error = "Failed to bind proxy: $msg")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun stopProxyAndSelf(error: String? = null) {
        generation.incrementAndGet()
        val server = proxyServer
        proxyServer = null
        val wasActive = startingOrRunning.getAndSet(false) || server?.isRunning == true
        if (server != null) {
            val teardown = Thread({
                runCatching { server.stop() }
            }, "omnishield-proxy-stop").apply {
                isDaemon = true
                start()
            }
            pendingTeardown = teardown
        }
        if (wasActive) {
            ShieldRuntime.stats.log(
                enabled = configStore.current().enableConnectionLogs,
                severity = LogSeverity.INFO,
                protocol = "Proxy",
                target = "local",
                action = "Stopped",
                detail = "Local Proxy shut down"
            )
            ShieldRuntime.markStopped(this, error = error)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        generation.incrementAndGet()
        val server = proxyServer
        proxyServer = null
        val wasActive = startingOrRunning.getAndSet(false) || server?.isRunning == true
        if (server != null) {
            val teardown = Thread({
                runCatching { server.stop() }
            }, "omnishield-proxy-stop").apply {
                isDaemon = true
                start()
            }
            pendingTeardown = teardown
        }
        startupExecutor.shutdownNow()
        if (wasActive && ShieldRuntime.state.value.activeMode == OperationMode.LOCAL_PROXY) {
            ShieldRuntime.markStopped(this)
        }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        @Volatile
        private var pendingTeardown: Thread? = null
    }
}
