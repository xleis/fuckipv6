package cc.xlei.fuckipv6.android.service

internal enum class TunnelSetupStep(val code: Int, val messageKey: String) {
    Settings(-1, "vpn.settings.invalid"),
    ExcludeApp(-2, "vpn.settings.exclude_app_failed"),
    Establish(-3, "vpn.settings.establish_failed"),
    Routes(-4, "vpn.settings.routes_failed"),
    Dns(-5, "vpn.settings.dns_failed"),
}

internal class TunnelSetupFailure(val step: TunnelSetupStep, cause: Exception? = null) :
    IllegalStateException(step.messageKey, cause)

internal fun <T> installTunnel(
    settings: NativeTunnelSettings,
    configureInterface: () -> Unit,
    excludeApp: () -> Unit,
    addRoute: (String, Int) -> Unit,
    addDns: (String) -> Unit,
    establish: () -> T?,
): T {
    setupStep(TunnelSetupStep.Settings, configureInterface)
    if (settings.disallowSelfPackage) setupStep(TunnelSetupStep.ExcludeApp, excludeApp)
    setupStep(TunnelSetupStep.Routes) {
        for (route in settings.routes) {
            val parts = route.split('/', limit = 2)
            require(parts.size == 2 && parts[0].isNotBlank()) { "Route must have an address and prefix" }
            val bits = if (':' in parts[0]) 128 else 32
            val prefix = parts[1].toIntOrNull()
            require(prefix != null && prefix in 0..bits) { "Invalid route prefix" }
            addRoute(parts[0], prefix)
        }
    }
    setupStep(TunnelSetupStep.Dns) {
        for (address in settings.dns) {
            require(address.isNotBlank()) { "Empty DNS address" }
            addDns(address)
        }
    }
    return setupStep(TunnelSetupStep.Establish) { establish() }
        ?: throw TunnelSetupFailure(TunnelSetupStep.Establish)
}

private inline fun <T> setupStep(step: TunnelSetupStep, action: () -> T): T = try {
    action()
} catch (error: Exception) {
    throw TunnelSetupFailure(step, error)
}
