package cc.xlei.fuckipv6.android.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import cc.xlei.fuckipv6.android.MainActivity
import cc.xlei.fuckipv6.android.R
import cc.xlei.fuckipv6.android.bridge.CommandJson
import cc.xlei.fuckipv6.android.bridge.CommandOutcome
import cc.xlei.fuckipv6.android.bridge.NetworkWorkflowSurface
import cc.xlei.fuckipv6.android.bridge.NodeApiConfig
import cc.xlei.fuckipv6.android.bridge.NodeCommandClient
import java.io.File
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import org.json.JSONObject

/**
 * Foreground VpnService hosting both the embedded Rust node runtime and the
 * Android TUN data plane.
 *
 * Lifecycle guarantees (W16-02):
 * - Owns the native embedded node handle independently of `MainActivity` so
 *   closing the Activity never drops the tunnel or control service.
 * - Uses `addDisallowedApplication(packageName)` on every TUN establishment so
 *   the node's own QUIC/UDP/TCP/WS sockets bypass Android VPN without routing
 *   loops.
 * - `ACTION_STOP_DATA_PLANE` (`stop node`) stops active networks and releases
 *   TUN/routes/DNS while keeping the loopback control HTTP API reachable.
 * - `ACTION_STOP` releases TUN, routes, DNS, stops the foreground notification
 *   and exits cleanly.
 */
class FuckIpv6VpnService : VpnService(), NativeNodeBridge.HostVpnCallback {
    @Volatile
    private var preparedNetwork: String? = null
    private val tunnelStateLock = Any()
    private val activeNetworks = ConcurrentHashMap.newKeySet<String>()
    private val worker = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "fv6-vpn-ctl").apply { isDaemon = true }
    }
    private var recoveryObserver: cc.xlei.fuckipv6.android.platform.AndroidNetworkRecoveryObserver? = null

    @Volatile
    private var lastAlert: String? = null

    @Volatile
    private var closingService = false

    private fun vpnAuthorized() = !closingService && prepare(this) == null

    private fun rememberTunnel(running: Boolean) {
        getSharedPreferences(BootRecoveryReceiver.PREFERENCES, MODE_PRIVATE)
            .edit().putBoolean(KEY_WAS_RUNNING, running).apply()
    }

    private val engine: TunnelEngine by lazy {
        TunnelEngine(
            interfaces = TunnelInterfaceFactory { config -> establishInterface(config) },
            transport = {
                TunnelTransports.current?.let { transport -> TransportAdapter(transport) }
            },
        )
    }

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
        if (NativeNodeBridge.isLibraryLoaded && TunnelTransports.current == null) {
            TunnelTransports.bind(EmbeddedTunnelTransport(this))
        }
        recoveryObserver = cc.xlei.fuckipv6.android.platform.AndroidNetworkRecoveryObserver(
            context = this,
            onPathReconnect = {
                val ok = EmbeddedNodeHost.notifyNetworkPathChanged()
                refreshNotification()
                ok
            },
            onCleanupRequired = { stopCompletely, reason ->
                lastAlert = reason
                if (stopCompletely) {
                    stopDataPlaneKeepControl()
                } else {
                    refreshNotification()
                }
            },
        ).also { it.start() }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        // System restart after process kill with null intent (START_STICKY):
        // restore only if the owner enabled recovery and a tunnel was previously active.
        if (action == null) {
            val prefs = getSharedPreferences(BootRecoveryReceiver.PREFERENCES, MODE_PRIVATE)
            if (prefs.getBoolean(KEY_WAS_RUNNING, false) && vpnAuthorized()) {
                promoteToForeground(
                    title = getString(R.string.app_name),
                    detail = getString(R.string.vpn_notification_restoring),
                )
                startEmbeddedControlAsync(autoStartNetworks = true)
                return START_STICKY
            }
            stopSelf()
            return START_NOT_STICKY
        }

        when (action) {
            ACTION_START_CONTROL -> {
                val restore = intent.getBooleanExtra(EXTRA_AUTO_RESTORE, true)
                promoteToForeground(
                    title = getString(R.string.app_name),
                    detail = getString(R.string.vpn_notification_control_running),
                )
                startEmbeddedControlAsync(autoStartNetworks = restore)
                return START_STICKY
            }
            TunnelActions.ACTION_START -> {
                startTunnel(intent)
                return START_STICKY
            }
            ACTION_STOP_DATA_PLANE -> {
                stopDataPlaneKeepControl()
                return START_STICKY
            }
            TunnelActions.ACTION_STOP -> {
                stopTunnelAndService()
                return START_NOT_STICKY
            }
            ACTION_NETWORK_CHANGED -> {
                worker.execute {
                    EmbeddedNodeHost.notifyNetworkPathChanged()
                    refreshNotification()
                }
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    private fun startEmbeddedControlAsync(autoStartNetworks: Boolean) {
        val storageRoot = File(filesDir, "fuckipv6-node").absolutePath
        worker.execute {
            val started = EmbeddedNodeHost.ensureStarted(storageRoot, this) { !closingService }
            started.onSuccess { endpoint ->
                if (closingService) return@onSuccess
                lastAlert = null
                if (autoStartNetworks && vpnAuthorized() && activeNetworks.isEmpty()) {
                    // Ask the authoritative embedded node to start any configured networks.
                    submitLocalCommand(endpoint, NetworkWorkflowSurface.startNodeCommand())
                }
                refreshNotification()
            }.onFailure { error ->
                if (closingService) return@onFailure
                Log.w(TAG, "embedded runtime start failed: ${error.message}")
                lastAlert = error.message
                TunnelStateStore.apply(TunnelState.Failed("state.error.detail"))
                refreshNotification()
            }
        }
    }

    private fun startTunnel(intent: Intent) {
        if (!vpnAuthorized()) {
            promoteToForeground(getString(R.string.app_name), getString(R.string.vpn_notification_need_permission))
            TunnelStateStore.apply(TunnelState.Failed("state.permission_denied.detail"))
            finish(TunnelStateStore.state)
            return
        }
        val config = configFrom(intent)
        if (NativeNodeBridge.isLibraryLoaded) {
            preparedNetwork = config?.networkName ?: getString(R.string.app_name)
            promoteToForeground(
                title = preparedNetwork ?: getString(R.string.app_name),
                detail = getString(R.string.vpn_notification_establishing),
            )
            TunnelStateStore.apply(TunnelState.Preparing)
            val storageRoot = File(filesDir, "fuckipv6-node").absolutePath
            worker.execute {
                val started = EmbeddedNodeHost.ensureStarted(storageRoot, this) { !closingService }
                started.onSuccess { endpoint ->
                    if (closingService) return@onSuccess
                    val targetNetwork = config?.networkName
                    val command = if (!targetNetwork.isNullOrBlank()) {
                        NetworkWorkflowSurface.startNetworksCommand(
                            listOf(targetNetwork),
                        )
                    } else {
                        NetworkWorkflowSurface.startNodeCommand()
                    }
                    val outcome = submitLocalCommand(endpoint, command)
                    if (closingService) return@onSuccess
                    if (activeNetworks.isNotEmpty()) {
                        TunnelStateStore.apply(TunnelState.Running)
                    } else {
                        reportCommandFailure(outcome)
                    }
                    refreshNotification()
                }.onFailure { error ->
                    if (closingService) return@onFailure
                    lastAlert = error.message
                    finish(TunnelStateStore.apply(TunnelState.Failed("state.error.detail")))
                }
            }
            return
        }

        // Fallback pure TunnelEngine path (used when custom TunnelTransport is injected).
        if (config == null) {
            finish(TunnelState.Failed("state.error.detail"))
            return
        }
        preparedNetwork = config.networkName
        promoteToForeground(config.networkName, getString(R.string.vpn_notification_establishing))
        finish(engine.start(config))
    }

    /**
     * Stops only the data-plane networks (releasing TUN, routes and DNS) while
     * keeping the embedded loopback HTTP control service reachable (W16-02 #4).
     */
    private fun stopDataPlaneKeepControl() {
        TunnelStateStore.apply(TunnelState.Stopping)
        worker.execute {
            if (closingService) return@execute
            val endpoint = EmbeddedNodeHost.endpoint.value
            if (endpoint != null) {
                val result = submitLocalCommand(endpoint, JSONObject().put("command", "stop_node"))
                if (!result.isTerminalSuccess || activeNetworks.isNotEmpty()) {
                    reportCommandFailure(result)
                    refreshNotification()
                    return@execute
                }
            }
            if (closingService) return@execute
            rememberTunnel(false)
            preparedNetwork = null
            TunnelStateStore.apply(TunnelState.Stopped)
            promoteToForeground(
                title = getString(R.string.app_name),
                detail = getString(R.string.vpn_notification_data_plane_stopped),
            )
        }
    }

    private fun stopTunnelAndService(permissionRevoked: Boolean = false) {
        synchronized(tunnelStateLock) {
            if (closingService) return
            closingService = true
            rememberTunnel(false)
            TunnelStateStore.apply(TunnelState.Stopping)
        }
        if (!NativeNodeBridge.isLibraryLoaded) {
            finish(if (permissionRevoked) engine.revoked() else engine.stop())
            return
        }
        worker.execute {
            val stop = EmbeddedNodeHost.stopAll()
            stop.exceptionOrNull()?.let { Log.w(TAG, "embedded runtime stop failed", it) }
            activeNetworks.clear()
            preparedNetwork = null
            TunnelStateStore.apply(when {
                permissionRevoked -> TunnelState.Failed("state.permission_denied.detail")
                stop.isFailure -> TunnelState.Failed("state.error.detail")
                else -> TunnelState.Stopped
            })
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun submitLocalCommand(endpoint: EmbeddedNodeEndpoint, command: JSONObject): CommandOutcome =
        runCatching {
            val client = NodeCommandClient(NodeApiConfig(endpoint.apiUrl, endpoint.token))
            val envelope = CommandJson.envelope(
                command = command,
                requestId = System.currentTimeMillis().coerceAtLeast(1L),
                idempotencyKey = "android-vpn-${UUID.randomUUID()}",
            )
            val deadline = SystemClock.elapsedRealtime() + 65_000
            var result = client.submit(envelope)
            while (result is CommandOutcome.InProgress && SystemClock.elapsedRealtime() < deadline) {
                if (closingService) break
                val operationId = result.operationId ?: break
                Thread.sleep(250)
                result = client.operation(operationId)
            }
            result
        }.getOrElse { error ->
            Log.w(TAG, "local command failed: ${error.javaClass.simpleName}")
            CommandOutcome.Failed(cc.xlei.fuckipv6.android.bridge.BridgeFailure.Unreachable)
        }

    private fun reportCommandFailure(outcome: CommandOutcome) {
        val key = when (outcome) {
            is CommandOutcome.Rejected -> outcome.messageKey
            is CommandOutcome.Failed -> outcome.failure.uiStateKey
            else -> "state.error.detail"
        }
        lastAlert = key
        TunnelStateStore.apply(TunnelState.Failed(key))
    }

    /**
     * Called from Rust's `AndroidEmbeddedPlatform::open_network` on a blocking worker thread.
     * Establishes the Android TUN via `VpnService.Builder`, excludes this app package to prevent
     * routing loops, and hands the detached fd to Rust's `TunPump`.
     */
    override fun openNetwork(settingsJson: String): Int {
        if (!vpnAuthorized()) return -3
        val settings = NativeTunnelSettings.parse(settingsJson) ?: run {
            Log.w(TAG, "rejected invalid tunnel settings JSON from native node")
            return -1
        }
        val pfd = try {
            establishTunnel(settings)
        } catch (failure: TunnelSetupFailure) {
            reportTunnelSetupFailure(failure)
            return failure.step.code
        }

        val detachedFd = synchronized(tunnelStateLock) {
            if (!vpnAuthorized()) {
                pfd.close()
                return -3
            }
            val fd = pfd.detachFd()
            activeNetworks.add(settings.network)
            rememberTunnel(true)
            preparedNetwork = settings.network
            lastAlert = null
            TunnelStateStore.apply(TunnelState.Preparing)
            TunnelStateStore.apply(TunnelState.Running)
            fd
        }
        refreshNotification(collectTelemetry = false)
        Log.i(
            TAG,
            "established Android TUN fd=$detachedFd net=${settings.network} mode=${settings.routingMode} routes=${settings.routes.size} dns=${settings.dns.size}",
        )
        return detachedFd
    }

    override fun closeNetwork(networkName: String) {
        synchronized(tunnelStateLock) {
            activeNetworks.remove(networkName)
            if (activeNetworks.isEmpty()) {
                rememberTunnel(false)
                preparedNetwork = null
                if (!closingService && TunnelStateStore.state.isActive) {
                    TunnelStateStore.apply(TunnelState.Stopped)
                }
            }
        }
        refreshNotification(collectTelemetry = false)
        Log.i(TAG, "closed Android TUN metadata for network=$networkName remaining=${activeNetworks.size}")
    }

    private fun finish(state: TunnelState) {
        when (state) {
            is TunnelState.Running -> refreshNotification()
            else -> {
                preparedNetwork = null
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    override fun onRevoke() {
        Log.w(TAG, "OS revoked VPN permission; cleaning up TUN and data plane")
        lastAlert = "vpn_revoked"
        stopTunnelAndService(permissionRevoked = true)
    }

    override fun onDestroy() {
        synchronized(tunnelStateLock) {
            closingService = true
        }
        recoveryObserver?.stop()
        recoveryObserver = null
        if (NativeNodeBridge.isLibraryLoaded) {
            worker.execute {
                EmbeddedNodeHost.stopAll().exceptionOrNull()?.let {
                    Log.w(TAG, "embedded runtime cleanup failed", it)
                }
            }
        }
        activeNetworks.clear()
        if (TunnelStateStore.state.isActive) {
            TunnelStateStore.apply(TunnelState.Stopped)
        }
        worker.shutdown()
        super.onDestroy()
    }

    private fun establishTunnel(settings: NativeTunnelSettings): ParcelFileDescriptor {
        val builder = Builder()
        return installTunnel(
            settings = settings,
            configureInterface = {
                builder.setSession(settings.network).setMtu(settings.mtu)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
                settings.ipv4Address?.let { builder.addAddress(it, settings.ipv4Prefix) }
                settings.ipv6Address?.let { builder.addAddress(it, settings.ipv6Prefix) }
            },
            excludeApp = { builder.addDisallowedApplication(packageName) },
            addRoute = { address, prefix -> builder.addRoute(address, prefix) },
            addDns = { address -> builder.addDnsServer(address) },
            establish = { builder.establish() },
        )
    }

    private fun reportTunnelSetupFailure(failure: TunnelSetupFailure) {
        Log.w(TAG, "VPN setup failed at ${failure.step}", failure.cause)
        lastAlert = failure.step.messageKey
    }

    /** The injected transport uses the same required Android settings as the embedded node. */
    private fun establishInterface(config: TunnelConfig): TunnelInterfaceHandle? {
        val settings = NativeTunnelSettings(
            network = config.networkName,
            mtu = config.mtu,
            routingMode = "full_tunnel",
            ipv4Address = config.addressV4.substringBefore('/'),
            ipv4Prefix = config.addressV4.substringAfter('/').toInt(),
            ipv6Address = config.addressV6?.substringBefore('/'),
            ipv6Prefix = config.addressV6?.substringAfter('/')?.toInt() ?: 128,
            routes = listOf("0.0.0.0/0"),
            dns = config.dnsServers,
            disallowSelfPackage = true,
        )
        return try {
            TunHandle(establishTunnel(settings))
        } catch (failure: TunnelSetupFailure) {
            reportTunnelSetupFailure(failure)
            null
        }
    }

    private fun configFrom(intent: Intent): TunnelConfig? {
        val networkName = intent.getStringExtra(EXTRA_NETWORK_NAME) ?: return null
        val addressV4 = intent.getStringExtra(EXTRA_ADDRESS_V4) ?: return null
        return TunnelConfig(
            networkName = networkName,
            addressV4 = addressV4,
            addressV6 = intent.getStringExtra(EXTRA_ADDRESS_V6),
            mtu = intent.getIntExtra(EXTRA_MTU, DEFAULT_MTU),
            dnsServers = intent.getStringArrayListExtra(EXTRA_DNS) ?: emptyList(),
        )
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_notification_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
    }

    private fun buildNotification(title: String, text: String): android.app.Notification {
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stopData = PendingIntent.getService(
            this,
            1,
            Intent(this, FuckIpv6VpnService::class.java).setAction(ACTION_STOP_DATA_PLANE),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stopAll = PendingIntent.getService(
            this,
            2,
            Intent(this, FuckIpv6VpnService::class.java).setAction(TunnelActions.ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return android.app.Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_brand_mark)
            .setContentIntent(openApp)
            .addAction(
                android.app.Notification.Action.Builder(
                    null,
                    getString(R.string.vpn_notification_action_pause),
                    stopData,
                ).build(),
            )
            .addAction(
                android.app.Notification.Action.Builder(
                    null,
                    getString(R.string.vpn_notification_action_stop),
                    stopAll,
                ).build(),
            )
            .setOngoing(true)
            .build()
    }

    private fun promoteToForeground(title: String, detail: String) {
        val notification = buildNotification(title, detail)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun refreshNotification(collectTelemetry: Boolean = true) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
            android.content.pm.PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val title = preparedNetwork ?: getString(R.string.app_name)
        val telemetry = if (collectTelemetry) {
            EmbeddedNodeHost.refreshTelemetry()
        } else {
            EmbeddedNodeHost.telemetry.value
        }
        val trafficSuffix = telemetry?.let {
            getString(
                R.string.vpn_notification_traffic_suffix,
                formatBytes(it.rxBytes),
                formatBytes(it.txBytes),
            )
        }.orEmpty()
        val text = when {
            lastAlert != null -> getString(R.string.vpn_notification_alert, lastAlert)
            activeNetworks.isNotEmpty() -> getString(
                R.string.vpn_notification_running,
                activeNetworks.size,
                trafficSuffix,
            )
            EmbeddedNodeHost.isRunning -> getString(R.string.vpn_notification_online, trafficSuffix)
            else -> getString(R.string.vpn_notification_stopped)
        }
        runCatching { manager.notify(NOTIFICATION_ID, buildNotification(title, text)) }
    }

    private fun formatBytes(bytes: Long): String = when {
        bytes >= 1024L * 1024L -> String.format(java.util.Locale.US, "%.1f MiB", bytes / (1024.0 * 1024.0))
        bytes >= 1024L -> String.format(java.util.Locale.US, "%.1f KiB", bytes / 1024.0)
        else -> "$bytes B"
    }

    /** Wraps the platform descriptor so the engine only sees a handle. */
    private class TunHandle(private val descriptor: ParcelFileDescriptor) : TunnelInterfaceHandle {
        fun fileDescriptor(): ParcelFileDescriptor = descriptor
        override fun close() {
            runCatching { descriptor.close() }
        }
    }

    /** Adapts the app-level transport to the engine's narrower contract. */
    private class TransportAdapter(
        private val transport: TunnelTransport,
    ) : TunnelTransportHandle {
        override fun start(config: TunnelConfig, handle: TunnelInterfaceHandle): Result<Unit> {
            val descriptor = (handle as? TunHandle)?.fileDescriptor()
                ?: return Result.failure(IllegalStateException("unexpected tunnel handle"))
            return transport.start(config, descriptor)
        }

        override fun stop() = transport.stop()
    }

    /** Marker transport proving native JNI packet I/O is bound for [TunnelControlPlan]. */
    private class EmbeddedTunnelTransport(
        private val service: FuckIpv6VpnService,
    ) : TunnelTransport {
        override fun start(config: TunnelConfig, tun: ParcelFileDescriptor): Result<Unit> =
            Result.success(Unit)

        override fun stop() {
            service.activeNetworks.clear()
        }
    }

    companion object {
        const val CHANNEL_ID = "fuckipv6-tunnel"
        const val NOTIFICATION_ID = 41
        const val DEFAULT_MTU = 1400
        const val ACTION_START_CONTROL = "cc.xlei.fuckipv6.android.CONTROL_START"
        const val ACTION_STOP_DATA_PLANE = "cc.xlei.fuckipv6.android.DATA_PLANE_STOP"
        const val ACTION_NETWORK_CHANGED = "cc.xlei.fuckipv6.android.NETWORK_CHANGED"
        const val EXTRA_AUTO_RESTORE = "auto_restore"
        const val EXTRA_NETWORK_NAME = "network_name"
        const val EXTRA_ADDRESS_V4 = "address_v4"
        const val EXTRA_ADDRESS_V6 = "address_v6"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_DNS = "dns"
        private const val KEY_WAS_RUNNING = "vpn_was_running"
        private const val TAG = "FuckIpv6Vpn"

        fun startControlIntent(context: Context, autoRestoreNetworks: Boolean = true): Intent =
            Intent(context, FuckIpv6VpnService::class.java)
                .setAction(ACTION_START_CONTROL)
                .putExtra(EXTRA_AUTO_RESTORE, autoRestoreNetworks)

        fun startIntent(context: Context, config: TunnelConfig): Intent =
            Intent(context, FuckIpv6VpnService::class.java)
                .setAction(TunnelActions.ACTION_START)
                .putExtra(EXTRA_NETWORK_NAME, config.networkName)
                .putExtra(EXTRA_ADDRESS_V4, config.addressV4)
                .putExtra(EXTRA_ADDRESS_V6, config.addressV6)
                .putExtra(EXTRA_MTU, config.mtu)
                .putStringArrayListExtra(EXTRA_DNS, ArrayList(config.dnsServers))

        fun stopDataPlaneIntent(context: Context): Intent =
            Intent(context, FuckIpv6VpnService::class.java)
                .setAction(ACTION_STOP_DATA_PLANE)

        fun stopIntent(context: Context): Intent =
            Intent(context, FuckIpv6VpnService::class.java)
                .setAction(TunnelActions.ACTION_STOP)

        fun networkChangedIntent(context: Context): Intent =
            Intent(context, FuckIpv6VpnService::class.java)
                .setAction(ACTION_NETWORK_CHANGED)
    }
}
