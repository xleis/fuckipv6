package cc.xlei.fuckipv6.android.platform

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.PowerManager
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Bounded Android network-switch, Doze, sleep/wake and airplane-mode recovery
 * coordinator (W16-07).
 *
 * Guarantees:
 * - Hard recovery timeout (`HARD_RECOVERY_DEADLINE_MS = 10_000L`) and bounded
 *   attempt count (`MAX_CONSECUTIVE_ATTEMPTS = 3`) so the app never loops
 *   indefinitely or retains stale notifications.
 * - On unrecoverable failure or airplane mode, transitions cleanly to a visible
 *   degraded/stopped state and triggers cleanup.
 */
enum class RecoveryPhase {
    IDLE,
    RECOVERING,
    DEGRADED,
    STOPPED_OFFLINE,
}

enum class RecoveryEventKind {
    WIFI_TO_CELLULAR,
    CELLULAR_TO_WIFI,
    LINK_ADDRESS_CHANGED,
    DOZE_ENTERED,
    DOZE_EXITED,
    SCREEN_WAKE,
    AIRPLANE_MODE_ON,
    AIRPLANE_MODE_OFF,
    NETWORK_LOST,
}

data class RecoveryStatus(
    val phase: RecoveryPhase = RecoveryPhase.IDLE,
    val attempts: Int = 0,
    val lastEvent: RecoveryEventKind? = null,
    val lastReason: String? = null,
    val deadlineUnixMs: Long? = null,
    val lastRecoveredAtUnixMs: Long? = null,
)

enum class RecoveryDirective {
    NONE,
    TRIGGER_PATH_RECONNECT,
    CLEANUP_AND_DEGRADE,
    CLEANUP_AND_STOP,
}

class BoundedRecoveryStateMachine(
    private val maxAttempts: Int = MAX_CONSECUTIVE_ATTEMPTS,
    private val hardDeadlineMs: Long = HARD_RECOVERY_DEADLINE_MS,
) {
    private var status = RecoveryStatus()

    fun current(): RecoveryStatus = status

    fun onEvent(event: RecoveryEventKind, nowUnixMs: Long): RecoveryDirective {
        return when (event) {
            RecoveryEventKind.AIRPLANE_MODE_ON -> {
                status = RecoveryStatus(
                    phase = RecoveryPhase.STOPPED_OFFLINE,
                    attempts = 0,
                    lastEvent = event,
                    lastReason = "airplane_mode",
                    deadlineUnixMs = null,
                )
                RecoveryDirective.CLEANUP_AND_STOP
            }
            RecoveryEventKind.DOZE_ENTERED -> {
                status = status.copy(
                    phase = RecoveryPhase.DEGRADED,
                    lastEvent = event,
                    lastReason = "device_doze_idle",
                )
                RecoveryDirective.NONE
            }
            RecoveryEventKind.NETWORK_LOST -> {
                val nextAttempts = status.attempts + 1
                if (nextAttempts > maxAttempts) {
                    status = RecoveryStatus(
                        phase = RecoveryPhase.DEGRADED,
                        attempts = nextAttempts,
                        lastEvent = event,
                        lastReason = "recovery_attempts_exhausted",
                        deadlineUnixMs = null,
                    )
                    RecoveryDirective.CLEANUP_AND_DEGRADE
                } else {
                    status = RecoveryStatus(
                        phase = RecoveryPhase.RECOVERING,
                        attempts = nextAttempts,
                        lastEvent = event,
                        lastReason = "network_lost_waiting_path",
                        deadlineUnixMs = nowUnixMs + hardDeadlineMs,
                    )
                    RecoveryDirective.NONE
                }
            }
            RecoveryEventKind.WIFI_TO_CELLULAR,
            RecoveryEventKind.CELLULAR_TO_WIFI,
            RecoveryEventKind.LINK_ADDRESS_CHANGED,
            RecoveryEventKind.DOZE_EXITED,
            RecoveryEventKind.SCREEN_WAKE,
            RecoveryEventKind.AIRPLANE_MODE_OFF,
            -> {
                val nextAttempts = if (status.phase == RecoveryPhase.RECOVERING) status.attempts + 1 else 1
                if (nextAttempts > maxAttempts) {
                    status = RecoveryStatus(
                        phase = RecoveryPhase.DEGRADED,
                        attempts = nextAttempts,
                        lastEvent = event,
                        lastReason = "recovery_attempts_exhausted",
                        deadlineUnixMs = null,
                    )
                    RecoveryDirective.CLEANUP_AND_DEGRADE
                } else {
                    status = RecoveryStatus(
                        phase = RecoveryPhase.RECOVERING,
                        attempts = nextAttempts,
                        lastEvent = event,
                        lastReason = event.name.lowercase(),
                        deadlineUnixMs = nowUnixMs + hardDeadlineMs,
                    )
                    RecoveryDirective.TRIGGER_PATH_RECONNECT
                }
            }
        }
    }

    fun onTick(nowUnixMs: Long): RecoveryDirective {
        val deadline = status.deadlineUnixMs ?: return RecoveryDirective.NONE
        if (status.phase == RecoveryPhase.RECOVERING && nowUnixMs >= deadline) {
            status = status.copy(
                phase = RecoveryPhase.DEGRADED,
                lastReason = "recovery_hard_timeout",
                deadlineUnixMs = null,
            )
            return RecoveryDirective.CLEANUP_AND_DEGRADE
        }
        return RecoveryDirective.NONE
    }

    fun onRecoverySucceeded(nowUnixMs: Long) {
        status = RecoveryStatus(
            phase = RecoveryPhase.IDLE,
            attempts = 0,
            lastEvent = status.lastEvent,
            lastReason = "recovered",
            deadlineUnixMs = null,
            lastRecoveredAtUnixMs = nowUnixMs,
        )
    }

    fun onRecoveryFailed(reason: String) {
        status = status.copy(
            phase = RecoveryPhase.DEGRADED,
            lastReason = reason,
            deadlineUnixMs = null,
        )
    }

    companion object {
        const val MAX_CONSECUTIVE_ATTEMPTS: Int = 3
        const val HARD_RECOVERY_DEADLINE_MS: Long = 10_000L
    }
}

internal enum class UplinkTransport {
    CELLULAR, OTHER, WIFI, ETHERNET,
}

internal class UplinkRecoveryTracker(private val tracksBestMatch: Boolean) {
    private data class Uplink(
        val transport: UplinkTransport,
        val validated: Boolean,
        val addresses: Set<String>? = null,
    )

    private val uplinks = mutableMapOf<Long, Uplink>()
    private var bestMatch: Long? = null
    private var selected: Pair<Long, Uplink>? = null
    private var lost = false

    fun onAvailable(id: Long) {
        if (tracksBestMatch) {
            bestMatch = id
            uplinks.clear()
        }
    }

    fun onCapabilitiesChanged(
        id: Long,
        transport: UplinkTransport,
        validated: Boolean,
    ): RecoveryEventKind? {
        if (tracksBestMatch && bestMatch != id) return null
        uplinks[id] = Uplink(transport, validated, uplinks[id]?.addresses)
        return reconcile()
    }

    fun onAddressesChanged(id: Long, addresses: Set<String>): RecoveryEventKind? {
        val uplink = uplinks[id] ?: return null
        uplinks[id] = uplink.copy(addresses = addresses)
        return reconcile()
    }

    fun onLost(id: Long): RecoveryEventKind? {
        if (uplinks.remove(id) == null) return null
        return reconcile()
    }

    private fun reconcile(): RecoveryEventKind? {
        // Wait for the initial LinkProperties so a handover emits only one event.
        // On API 28–30 there is no passive best-match callback. Prefer a validated
        // connection, then Ethernet/Wi-Fi, keeping the current link on ties.
        val next = uplinks.entries.filter { !it.value.addresses.isNullOrEmpty() }
            .maxWithOrNull(compareBy({ it.value.validated }, { it.value.transport }, { it.key == selected?.first }))
        val previous = selected ?: run {
            if (next != null) selected = next.toPair()
            return null
        }
        if (next == null) {
            // A newly available network may not have delivered its initial addresses yet.
            if (lost || uplinks.isNotEmpty()) return null
            lost = true
            return RecoveryEventKind.NETWORK_LOST
        }

        selected = next.toPair()
        val event = when {
            previous.second.transport == UplinkTransport.WIFI && next.value.transport == UplinkTransport.CELLULAR ->
                RecoveryEventKind.WIFI_TO_CELLULAR
            previous.second.transport == UplinkTransport.CELLULAR && next.value.transport == UplinkTransport.WIFI ->
                RecoveryEventKind.CELLULAR_TO_WIFI
            lost || previous.first != next.key || previous.second.addresses != next.value.addresses ->
                RecoveryEventKind.LINK_ADDRESS_CHANGED
            else -> null
        }
        lost = false
        return event
    }
}

class AndroidNetworkRecoveryObserver(
    private val context: Context,
    private val onPathReconnect: () -> Boolean,
    private val onCleanupRequired: (stopCompletely: Boolean, reason: String) -> Unit,
) {
    private val machine = BoundedRecoveryStateMachine()
    private val statusFlow = MutableStateFlow(machine.current())
    val status: StateFlow<RecoveryStatus> = statusFlow.asStateFlow()

    @Volatile private var callbackThread: HandlerThread? = null

    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    private fun uplinkCallback(thread: HandlerThread): ConnectivityManager.NetworkCallback {
        val tracker = UplinkRecoveryTracker(Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
        return object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                tracker.onAvailable(network.networkHandle)
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val transport = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> UplinkTransport.ETHERNET
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> UplinkTransport.WIFI
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> UplinkTransport.CELLULAR
                    else -> UplinkTransport.OTHER
                }
                emit(tracker.onCapabilitiesChanged(
                    network.networkHandle,
                    transport,
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                ))
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                emit(tracker.onAddressesChanged(network.networkHandle, linkProperties.linkAddresses.map { it.toString() }.toSet()))
            }

            override fun onLost(network: Network) {
                emit(tracker.onLost(network.networkHandle))
            }

            private fun emit(event: RecoveryEventKind?) {
                if (event != null && callbackThread == thread) dispatch(event)
            }
        }
    }

    private val powerReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent?) {
            when (intent?.action) {
                PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> {
                    val pm = ctx.getSystemService(PowerManager::class.java)
                    val idle = runCatching { pm?.isDeviceIdleMode == true }.getOrDefault(false)
                    dispatch(if (idle) RecoveryEventKind.DOZE_ENTERED else RecoveryEventKind.DOZE_EXITED)
                }
                Intent.ACTION_SCREEN_ON -> dispatch(RecoveryEventKind.SCREEN_WAKE)
                Intent.ACTION_AIRPLANE_MODE_CHANGED -> {
                    val on = intent.getBooleanExtra("state", false)
                    dispatch(if (on) RecoveryEventKind.AIRPLANE_MODE_ON else RecoveryEventKind.AIRPLANE_MODE_OFF)
                }
            }
        }
    }

    fun start() {
        if (callbackThread != null) return
        val thread = HandlerThread("fv6-network-recovery").apply { start() }
        callbackThread = thread
        val handler = Handler(thread.looper)
        val cm = context.getSystemService(ConnectivityManager::class.java)
        // The app's default network can become its own TUN. Observe the physical
        // uplink instead, even while the VPN remains the app's default network.
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val callback = uplinkCallback(thread)
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                cm?.registerBestMatchingNetworkCallback(request, callback, handler)
            } else {
                cm?.registerNetworkCallback(request, callback, handler)
            }
            networkCallback = callback
        }.onFailure { Log.w(TAG, "register uplink callback failed: ${it.javaClass.simpleName}") }
        val filter = IntentFilter().apply {
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_AIRPLANE_MODE_CHANGED)
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.registerReceiver(powerReceiver, filter, null, handler, Context.RECEIVER_NOT_EXPORTED)
            } else {
                context.registerReceiver(powerReceiver, filter, null, handler)
            }
        }.onFailure { Log.w(TAG, "registerReceiver failed: ${it.javaClass.simpleName}") }
    }

    fun stop() {
        val thread = callbackThread ?: return
        callbackThread = null
        val cm = context.getSystemService(ConnectivityManager::class.java)
        networkCallback?.let { runCatching { cm?.unregisterNetworkCallback(it) } }
        networkCallback = null
        runCatching { context.unregisterReceiver(powerReceiver) }
        thread.quit()
    }

    private fun dispatch(event: RecoveryEventKind) {
        val now = System.currentTimeMillis()
        val directive = machine.onEvent(event, now)
        statusFlow.value = machine.current()
        when (directive) {
            RecoveryDirective.NONE -> Unit
            RecoveryDirective.TRIGGER_PATH_RECONNECT -> {
                val ok = runCatching { onPathReconnect() }.getOrDefault(false)
                if (ok) {
                    machine.onRecoverySucceeded(System.currentTimeMillis())
                } else {
                    machine.onRecoveryFailed("path_reconnect_failed")
                    onCleanupRequired(false, "path_reconnect_failed")
                }
                statusFlow.value = machine.current()
            }
            RecoveryDirective.CLEANUP_AND_DEGRADE -> {
                onCleanupRequired(false, machine.current().lastReason ?: "degraded")
            }
            RecoveryDirective.CLEANUP_AND_STOP -> {
                onCleanupRequired(true, machine.current().lastReason ?: "stopped_offline")
            }
        }
    }

    companion object {
        private const val TAG = "FuckIpv6Recovery"
    }
}
