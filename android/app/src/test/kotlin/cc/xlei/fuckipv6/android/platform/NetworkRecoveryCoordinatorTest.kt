package cc.xlei.fuckipv6.android.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class NetworkRecoveryCoordinatorTest {
    @Test
    fun bestUplinkHandoverWaitsForAddressesAndIgnoresStaleCallbacks() {
        val tracker = UplinkRecoveryTracker(tracksBestMatch = true)
        val wifiAddresses = setOf("192.0.2.2/24", "2001:db8::2/64")
        val cellularAddresses = setOf("198.51.100.2/24")
        tracker.onAvailable(1)
        assertNull(tracker.onCapabilitiesChanged(1, UplinkTransport.WIFI, validated = true))
        assertNull(tracker.onAddressesChanged(1, wifiAddresses))

        tracker.onAvailable(2)
        assertNull(tracker.onLost(1))
        assertNull(tracker.onCapabilitiesChanged(1, UplinkTransport.WIFI, validated = false))
        assertNull(tracker.onCapabilitiesChanged(2, UplinkTransport.CELLULAR, validated = true))
        assertEquals(RecoveryEventKind.WIFI_TO_CELLULAR, tracker.onAddressesChanged(2, cellularAddresses))
        assertNull(tracker.onAddressesChanged(2, cellularAddresses))

        tracker.onAvailable(3)
        assertNull(tracker.onCapabilitiesChanged(3, UplinkTransport.WIFI, validated = true))
        assertEquals(RecoveryEventKind.CELLULAR_TO_WIFI, tracker.onAddressesChanged(3, wifiAddresses))
    }

    @Test
    fun bestUplinkDetectsRealAddressChangesAndReconnectsAfterLoss() {
        val tracker = UplinkRecoveryTracker(tracksBestMatch = true)
        val addresses = setOf("192.0.2.2/24", "2001:db8::2/64")
        val changed = setOf("192.0.2.2/24", "2001:db8::3/64")
        tracker.onAvailable(1)
        assertNull(tracker.onCapabilitiesChanged(1, UplinkTransport.WIFI, validated = true))
        assertNull(tracker.onAddressesChanged(1, addresses))
        assertNull(tracker.onAddressesChanged(1, addresses.reversed().toSet()))
        assertEquals(RecoveryEventKind.LINK_ADDRESS_CHANGED, tracker.onAddressesChanged(1, changed))
        assertEquals(RecoveryEventKind.NETWORK_LOST, tracker.onLost(1))
        assertNull(tracker.onLost(1))
        tracker.onAvailable(2)
        assertNull(tracker.onCapabilitiesChanged(2, UplinkTransport.WIFI, validated = true))
        assertEquals(RecoveryEventKind.LINK_ADDRESS_CHANGED, tracker.onAddressesChanged(2, changed))
    }

    @Test
    fun legacyUplinkIgnoresStandbyAddressChangesAndUsesValidatedFallback() {
        val tracker = UplinkRecoveryTracker(tracksBestMatch = false)
        assertNull(tracker.onCapabilitiesChanged(1, UplinkTransport.WIFI, validated = true))
        assertNull(tracker.onAddressesChanged(1, setOf("192.0.2.2/24")))
        assertNull(tracker.onCapabilitiesChanged(2, UplinkTransport.CELLULAR, validated = true))
        assertNull(tracker.onAddressesChanged(2, setOf("198.51.100.2/24")))
        assertNull(tracker.onAddressesChanged(2, setOf("198.51.100.3/24")))
        assertEquals(
            RecoveryEventKind.WIFI_TO_CELLULAR,
            tracker.onCapabilitiesChanged(1, UplinkTransport.WIFI, validated = false),
        )
        assertEquals(
            RecoveryEventKind.CELLULAR_TO_WIFI,
            tracker.onCapabilitiesChanged(1, UplinkTransport.WIFI, validated = true),
        )
        assertNull(tracker.onLost(2))
        assertEquals(RecoveryEventKind.NETWORK_LOST, tracker.onLost(1))
    }

    @Test
    fun networkSwitchTriggersBoundedReconnectAndResetsOnSuccess() {
        val machine = BoundedRecoveryStateMachine(maxAttempts = 3, hardDeadlineMs = 10_000L)
        assertEquals(
            RecoveryDirective.TRIGGER_PATH_RECONNECT,
            machine.onEvent(RecoveryEventKind.WIFI_TO_CELLULAR, 1_000L),
        )
        assertEquals(RecoveryPhase.RECOVERING, machine.current().phase)
        assertEquals(1, machine.current().attempts)

        machine.onRecoverySucceeded(1_500L)
        assertEquals(RecoveryPhase.IDLE, machine.current().phase)
        assertEquals(0, machine.current().attempts)
    }

    @Test
    fun hardDeadlineEnforcesCleanupWithoutInfiniteLoop() {
        val machine = BoundedRecoveryStateMachine(maxAttempts = 3, hardDeadlineMs = 10_000L)
        machine.onEvent(RecoveryEventKind.LINK_ADDRESS_CHANGED, 1_000L)
        assertEquals(RecoveryDirective.NONE, machine.onTick(5_000L))
        assertEquals(RecoveryDirective.CLEANUP_AND_DEGRADE, machine.onTick(11_000L))
        assertEquals(RecoveryPhase.DEGRADED, machine.current().phase)
        assertEquals("recovery_hard_timeout", machine.current().lastReason)
    }

    @Test
    fun exhaustedAttemptsDegradeAndAirplaneModeStopsCleanly() {
        val machine = BoundedRecoveryStateMachine(maxAttempts = 2, hardDeadlineMs = 10_000L)
        assertEquals(RecoveryDirective.TRIGGER_PATH_RECONNECT, machine.onEvent(RecoveryEventKind.DOZE_EXITED, 100L))
        assertEquals(RecoveryDirective.TRIGGER_PATH_RECONNECT, machine.onEvent(RecoveryEventKind.SCREEN_WAKE, 200L))
        assertEquals(RecoveryDirective.CLEANUP_AND_DEGRADE, machine.onEvent(RecoveryEventKind.CELLULAR_TO_WIFI, 300L))
        assertEquals(RecoveryPhase.DEGRADED, machine.current().phase)

        assertEquals(RecoveryDirective.CLEANUP_AND_STOP, machine.onEvent(RecoveryEventKind.AIRPLANE_MODE_ON, 400L))
        assertEquals(RecoveryPhase.STOPPED_OFFLINE, machine.current().phase)
    }
}
