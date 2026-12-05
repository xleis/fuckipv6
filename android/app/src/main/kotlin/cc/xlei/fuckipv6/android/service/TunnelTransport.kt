package cc.xlei.fuckipv6.android.service

import android.os.ParcelFileDescriptor

/**
 * The embedded Rust node owns the real TUN data path through
 * NativeNodeBridge.HostVpnCallback and its Rust TunPump. This interface keeps
 * the injectable TunnelEngine path fail-closed unless a transport is bound.
 */
interface TunnelTransport {
    /** Wires the established TUN descriptor. Returning an error fails the tunnel. */
    fun start(config: TunnelConfig, tun: ParcelFileDescriptor): Result<Unit>

    /** Stops the transport. Must be safe to call twice. */
    fun stop()
}

object TunnelTransports {
    @Volatile
    private var active: TunnelTransport? = null

    val current: TunnelTransport?
        get() = active

    fun bind(transport: TunnelTransport) {
        active = transport
    }

    fun unbind() {
        active = null
    }
}
