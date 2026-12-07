package cc.xlei.fuckipv6.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class TunnelSetupTest {
    private val settings = NativeTunnelSettings(
        network = "office",
        mtu = 1400,
        routingMode = "mesh_only",
        ipv4Address = "10.0.0.2",
        ipv4Prefix = 32,
        ipv6Address = null,
        ipv6Prefix = 128,
        routes = listOf("10.0.0.0/8"),
        dns = listOf("192.0.2.1"),
        disallowSelfPackage = true,
    )

    @Test
    fun requiredRoutesAndDnsStopSetupBeforeEstablish() {
        for ((configuration, expected) in listOf(
            settings.copy(routes = listOf("10.0.0.0/something")) to TunnelSetupStep.Routes,
            settings.copy(dns = listOf("")) to TunnelSetupStep.Dns,
        )) {
            val failure = assertThrows(TunnelSetupFailure::class.java) {
                installTunnel(configuration, {}, {}, { _, _ -> }, {}, { throw AssertionError("unexpected establish") })
            }
            assertEquals(expected, failure.step)
        }
    }

    @Test
    fun androidRejectingARequiredSettingStopsSetup() {
        for (expected in listOf(TunnelSetupStep.ExcludeApp, TunnelSetupStep.Routes, TunnelSetupStep.Dns)) {
            val failure = assertThrows(TunnelSetupFailure::class.java) {
                installTunnel(
                    settings,
                    configureInterface = {},
                    excludeApp = { if (expected == TunnelSetupStep.ExcludeApp) throw SecurityException() },
                    addRoute = { _, _ -> if (expected == TunnelSetupStep.Routes) throw IllegalArgumentException() },
                    addDns = { if (expected == TunnelSetupStep.Dns) throw IllegalArgumentException() },
                    establish = { throw AssertionError("unexpected establish") },
                )
            }
            assertEquals(expected, failure.step)
        }
    }

    @Test
    fun successfulSetupAppliesExclusionRoutesAndDnsBeforeEstablishing() {
        val calls = mutableListOf<String>()
        val descriptor = installTunnel(
            settings,
            configureInterface = { calls.add("interface") },
            excludeApp = { calls.add("exclude") },
            addRoute = { route, prefix -> calls.add("$route/$prefix") },
            addDns = { calls.add(it) },
            establish = { calls.add("establish"); 1 },
        )
        assertEquals(1, descriptor)
        assertEquals(listOf("interface", "exclude", "10.0.0.0/8", "192.0.2.1", "establish"), calls)
    }
}
