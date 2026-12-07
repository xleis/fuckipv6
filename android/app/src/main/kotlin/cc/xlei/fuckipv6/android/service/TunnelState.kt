package cc.xlei.fuckipv6.android.service

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Tunnel lifecycle the Android side may claim.
 *
 * `Running` is only reached after the VpnService actually established an
 * interface and a transport is bound; without a transport the tunnel fails
 * closed instead of showing a connected state that carries no packets.
 */
sealed interface TunnelState {
    data object Stopped : TunnelState
    data object Preparing : TunnelState
    data object Running : TunnelState
    data object Stopping : TunnelState
    data class Failed(val reasonKey: String) : TunnelState

    val isActive: Boolean
        get() = this is Preparing || this is Running || this is Stopping
}

/** One validated tunnel request, parsed from the service intent. */
data class TunnelConfig(
    val networkName: String,
    val addressV4: String,
    val addressV6: String?,
    val mtu: Int,
    val dnsServers: List<String>,
) {
    /** Returns null when the config is not something this app can hand to TUN. */
    fun validationError(): String? {
        if (networkName.isBlank()) return "state.error.detail"
        if (!addressV4.contains('/')) return "state.error.detail"
        val prefix = addressV4.substringAfter('/').toIntOrNull() ?: return "state.error.detail"
        if (prefix !in 0..32) return "state.error.detail"
        if (mtu !in 576..9000) return "state.error.detail"
        if (dnsServers.any { it.isBlank() }) return "state.error.detail"
        addressV6?.let {
            val ipv6Prefix = it.substringAfter('/', "").toIntOrNull() ?: return "state.error.detail"
            if (ipv6Prefix !in 0..128) return "state.error.detail"
        }
        return null
    }
}

object TunnelActions {
    const val ACTION_START = "cc.xlei.fuckipv6.android.TUNNEL_START"
    const val ACTION_STOP = "cc.xlei.fuckipv6.android.TUNNEL_STOP"

    fun isKnown(action: String?): Boolean = action == ACTION_START || action == ACTION_STOP
}

/**
 * Transition rules. Anything not listed is refused, so a late stop cannot
 * resurrect a stopped tunnel and a duplicate start cannot double-prepare.
 */
object TunnelTransitions {
    fun next(current: TunnelState, requested: TunnelState): TunnelState? = when {
        requested == current -> null
        requested is TunnelState.Preparing && (current is TunnelState.Stopped || current is TunnelState.Failed) -> requested
        requested is TunnelState.Running && current == TunnelState.Preparing -> requested
        requested is TunnelState.Stopping &&
            (current == TunnelState.Preparing || current == TunnelState.Running) -> requested
        requested is TunnelState.Stopped &&
            (current is TunnelState.Stopping || current is TunnelState.Preparing ||
                current is TunnelState.Running || current is TunnelState.Failed) -> requested
        requested is TunnelState.Failed -> requested
        else -> null
    }
}

/** Process-local state holder the UI observes; it never persists across restarts. */
object TunnelStateStore {
    /**
     * Observable projection of [state]. The service mutates the volatile field
     * from a platform callback and the UI observes this flow; without it the
     * screen could only ever show the value it read at composition time.
     */
    private val flow = MutableStateFlow<TunnelState>(TunnelState.Stopped)
    val updates: StateFlow<TunnelState> get() = flow.asStateFlow()

    @Volatile
    var state: TunnelState = TunnelState.Stopped
        private set

    @Synchronized
    fun apply(requested: TunnelState): TunnelState {
        val next = TunnelTransitions.next(state, requested) ?: state
        state = next
        flow.value = next
        return next
    }

    @Synchronized
    fun reset() {
        state = TunnelState.Stopped
        flow.value = TunnelState.Stopped
    }
}
