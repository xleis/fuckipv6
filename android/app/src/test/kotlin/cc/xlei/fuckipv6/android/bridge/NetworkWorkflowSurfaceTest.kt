package cc.xlei.fuckipv6.android.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class NetworkWorkflowSurfaceTest {
    @Test
    fun encodesCreateJoinDiscoveryAndLifecycleCommands() {
        val created = NetworkWorkflowSurface.createNetworkCommand("hk-mesh")!!
        assertEquals("create_network", created.getString("command"))
        assertEquals(28666, created.getJSONObject("payload").getInt("signaling_port"))
        assertEquals(28667, created.getJSONObject("payload").getInt("relay_port"))
        assertEquals(false, created.getJSONObject("payload").getBoolean("auto_connect"))
        assertNull(NetworkWorkflowSurface.createNetworkCommand(" "))
        assertNull(NetworkWorkflowSurface.createNetworkCommand("hk-mesh", signalingPort = 28666, relayPort = 28666))

        assertEquals("join_network", NetworkWorkflowSurface.joinNetworkCommand("fv6://ticket")!!.getString("command"))
        assertEquals("preview_join_network", NetworkWorkflowSurface.previewJoinNetworkCommand("net_1")!!.getString("command"))
        assertEquals("preview_invitation", NetworkWorkflowSurface.previewInvitationCommand("net_1", "inv_code")!!.getString("command"))
        assertEquals("redeem_invitation", NetworkWorkflowSurface.redeemInvitationCommand("net_1", "inv_code")!!.getString("command"))
        val discovery = NetworkWorkflowSurface.refreshDiscoveryIndexCommand(" https://example.test/index ")
        assertEquals("refresh_discovery_index", discovery.getString("command"))
        assertEquals("https://example.test/index", discovery.getJSONObject("payload").getString("index_url"))
        assertFalse(discovery.getJSONObject("payload").has("query"))
        assertEquals("retry_discovery_index", NetworkWorkflowSurface.retryDiscoveryIndexCommand().getString("command"))
        assertEquals("start_node", NetworkWorkflowSurface.startNodeCommand().getString("command"))
        assertEquals("stop_node", NetworkWorkflowSurface.stopNodeCommand().getString("command"))
        assertEquals("rebuild_tun", NetworkWorkflowSurface.rebuildTunCommand("hk")!!.getString("command"))
        assertEquals("update_coordinator_candidates", NetworkWorkflowSurface.updateCoordinatorCandidatesCommand("hk", true, 1L)!!.getString("command"))
    }

    @Test
    fun encodesNamedAndAllNetworkSelections() {
        val named = NetworkWorkflowSurface.startNetworksCommand(listOf("hk"))
        assertEquals("start_networks", named.getString("command"))
        assertEquals("hk", named.getJSONObject("payload").getJSONObject("selection").getJSONArray("named").getString(0))
        assertEquals("all", NetworkWorkflowSurface.startNetworksCommand(emptyList()).getJSONObject("payload").getString("selection"))

        val stop = NetworkWorkflowSurface.stopNetworksCommand(listOf("hk"))
        assertEquals("stop_networks", stop.getString("command"))
        assertEquals("hk", stop.getJSONObject("payload").getJSONArray("networks").getString(0))
        assertFalse(stop.getJSONObject("payload").getBoolean("all"))

        val restart = NetworkWorkflowSurface.restartNetworksCommand(emptyList(), all = true)
        assertEquals("restart_networks", restart.getString("command"))
        assertEquals(0, restart.getJSONObject("payload").getJSONArray("networks").length())
        assertEquals(true, restart.getJSONObject("payload").getBoolean("all"))
    }

}
