package cc.xlei.fuckipv6.android

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import cc.xlei.fuckipv6.android.bridge.BridgeFailure
import cc.xlei.fuckipv6.android.bridge.BrowseRequest
import cc.xlei.fuckipv6.android.bridge.BrowseResult
import cc.xlei.fuckipv6.android.bridge.CommandJson
import cc.xlei.fuckipv6.android.bridge.CommandOutcome
import cc.xlei.fuckipv6.android.bridge.FetchOutcome
import cc.xlei.fuckipv6.android.bridge.FileBrowseClient
import cc.xlei.fuckipv6.android.bridge.FileTarget
import cc.xlei.fuckipv6.android.bridge.FileTransferClient
import cc.xlei.fuckipv6.android.bridge.HttpDownloadFetcher
import cc.xlei.fuckipv6.android.bridge.HttpSnapshotSource
import cc.xlei.fuckipv6.android.bridge.NetworkWorkflowSurface
import cc.xlei.fuckipv6.android.bridge.NodeApiConfig
import cc.xlei.fuckipv6.android.bridge.NodeCommandClient
import cc.xlei.fuckipv6.android.bridge.SnapshotResult
import cc.xlei.fuckipv6.android.bridge.TransferOutcome
import cc.xlei.fuckipv6.android.bridge.TransferRequest
import cc.xlei.fuckipv6.android.service.EmbeddedNodeHost
import cc.xlei.fuckipv6.android.service.FuckIpv6VpnService
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Parameterized WAN Exit, File Share, and VpnService lifecycle E2E.
 *
 * Skips automatically during offline `:app:connectedDebugAndroidTest` runs when
 * `e2e_coordinator_url` is absent. Requires the disposable `-Pw16Isolated=true` build.
 * Unlock the device and grant notifications to that install before running the test.
 * `e2e_skip_exit=true` limits a local-fixture run to mesh, File Share and shutdown.
 * When invoked with live server arguments:
 *   - Starts production `FuckIpv6VpnService` + `EmbeddedNodeHost` (`libfuckipv6_android.so`)
 *   - Verifies local network creation, optional signed index refresh, invitation preview & redeem
 *   - Destroys MainActivity and verifies the foreground VPN remains active before file probes
 *   - Verifies cross-device File Share directory listing, download SHA-256 & upload
 *   - Switches to `global_proxy` -> remote Exit and waits for `traffic_session=protected`
 *   - Holds the live TUN for host `adb shell` probes (Google/YouTube 204, egress IP,
 *     DNS/IPv6 leak checks, Activity close, Doze, Wi-Fi switch, meminfo/batterystats)
 *   - Verifies `ACTION_STOP_DATA_PLANE` keeps control HTTP API online, then full `ACTION_STOP` cleanup
 */
@RunWith(AndroidJUnit4::class)
class RealNetworkExitAndFileE2eDeviceTest {
    private var nextReqId = 1000L
    private var testStorage: File? = null
    private var proceedFlag: File? = null
    private var controlStartRequested = false

    @After
    fun stopFixture() {
        val storage = testStorage ?: return
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        if (controlStartRequested) {
            // A failed or still-pending startup may not have published a native endpoint yet.
            context.startService(FuckIpv6VpnService.stopIntent(context))
            assertTrue("Test service did not stop in cleanup", waitUntil(15_000) {
                !EmbeddedNodeHost.isRunning && !hasServiceNotification(context)
            })
        }
        proceedFlag?.let { assertTrue("Host probe flag was not removed", !it.exists() || it.delete()) }
        assertTrue("Test node storage was not removed", storage.deleteRecursively())
    }

    @Test
    fun vpnExitFileAndLifecycleE2e() {
        val args = InstrumentationRegistry.getArguments()
        val coordinatorUrl = args.getString("e2e_coordinator_url")
        Assume.assumeTrue(
            "Skipping live WAN E2E without e2e_coordinator_url argument",
            !coordinatorUrl.isNullOrBlank(),
        )
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        assertEquals("Build with -Pw16Isolated=true for live VPN tests", ISOLATED_PACKAGE, context.packageName)
        assertEquals("Use the isolated test APK", "$ISOLATED_PACKAGE.test", instrumentation.context.packageName)

        val networkName = args.getString("e2e_network_name") ?: "w16-hk-e2e"
        val networkId = requireNotNull(args.getString("e2e_network_id")) { "missing e2e_network_id" }
        val discoveryIndexUrl = args.getString("e2e_discovery_index_url")
        val ownerId = requireNotNull(args.getString("e2e_owner_id")) { "missing e2e_owner_id" }
        val inviteCode = requireNotNull(args.getString("e2e_invite_code")) { "missing e2e_invite_code" }
        val inviteId = requireNotNull(args.getString("e2e_invite_id")) { "missing e2e_invite_id" }
        val skipExit = args.getString("e2e_skip_exit") == "true"
        val exitV6 = if (skipExit) null else requireNotNull(args.getString("e2e_exit_v6")) {
            "missing e2e_exit_v6"
        }
        val skipFile = args.getString("e2e_skip_file") == "true"
        val shareId = if (skipFile) "" else requireNotNull(args.getString("e2e_share_id")) {
            "missing e2e_share_id"
        }
        val expectedSampleSha = if (skipFile) "" else requireNotNull(args.getString("e2e_sample_sha")) {
            "missing e2e_sample_sha"
        }
        val uploadPath = args.getString("e2e_upload_path") ?: "w16-e2e-upload.bin"

        assertTrue(
            "Unlock the device and keep its screen on for the real VPN Activity lifecycle test",
            context.getSystemService(PowerManager::class.java).isInteractive &&
                !context.getSystemService(KeyguardManager::class.java).isKeyguardLocked,
        )
        val notifications = context.getSystemService(NotificationManager::class.java)
        assertTrue(
            "Enable notifications for the disposable test install before checking the VPN notification",
            notifications.areNotificationsEnabled(),
        )
        val storage = File(context.filesDir, "fuckipv6-node")
        assertFalse("Use a disposable test app install; existing node data was not touched", storage.exists())
        assertFalse("Refusing to stop an already running node", EmbeddedNodeHost.isRunning)
        testStorage = storage

        // 1. Check / request genuine Android VPN consent from foreground Activity (required on Android 16 BAL).
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            Log.i(TAG, "PHASE=WAITING_VPN_CONSENT")
            val activity = instrumentation.startActivitySync(
                Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
            @Suppress("DEPRECATION")
            activity.runOnUiThread {
                activity.startActivityForResult(prepareIntent, 4242)
            }
            val granted = waitUntil(120_000) { VpnService.prepare(context) == null }
            activity.finish()
            assertTrue("Android VPN user consent was not granted within 120s", granted)
        }
        Log.i(TAG, "PHASE=VPN_CONSENT_OK model=${Build.MODEL} sdk=${Build.VERSION.SDK_INT}")

        // 2. Start production Foreground VpnService hosting EmbeddedNodeRuntime.
        context.startForegroundService(
            FuckIpv6VpnService.startControlIntent(context, autoRestoreNetworks = false),
        )
        controlStartRequested = true
        val endpointReady = waitUntil(20_000) { EmbeddedNodeHost.endpoint.value != null }
        assertTrue("EmbeddedNodeHost did not expose loopback endpoint", endpointReady)
        val endpoint = EmbeddedNodeHost.endpoint.value!!
        Log.i(TAG, "PHASE=CONTROL_STARTED node_id=${endpoint.nodeId} api=${endpoint.apiUrl}")

        val config = NodeApiConfig(baseUrl = endpoint.apiUrl, token = endpoint.token)
        val snapshotSource = HttpSnapshotSource(config, timeoutMillis = 10_000)
        val cmdClient = NodeCommandClient(config, timeoutMillis = 20_000)

        // Verify unauthenticated request fails closed and authenticated succeeds.
        assertTrue(
            HttpSnapshotSource(NodeApiConfig(endpoint.apiUrl, null)).fetchSnapshot() is SnapshotResult.Failed,
        )
        val initialSnap = snapshotSource.fetchSnapshot()
        assertTrue("Initial snapshot failed: $initialSnap", initialSnap is SnapshotResult.Ok)

        // 3. Verify local network creation & discovery refresh (W16-08 #2).
        val createLocal = submitAndWait(
            cmdClient,
            NetworkWorkflowSurface.createNetworkCommand("w16-local-e2e")!!,
            "w16-create-local",
        )
        assertTrue("create_network failed: $createLocal", createLocal is CommandOutcome.Succeeded)
        Log.i(TAG, "PHASE=LOCAL_NETWORK_CREATED")
        if (!discoveryIndexUrl.isNullOrBlank()) {
            val refresh = submitAndWait(
                cmdClient,
                NetworkWorkflowSurface.refreshDiscoveryIndexCommand(discoveryIndexUrl),
                "w16-refresh-disc",
            )
            assertTrue("Discovery refresh failed: $refresh", refresh is CommandOutcome.Succeeded)
            val discovery = (snapshotSource.fetchSnapshot() as? SnapshotResult.Ok)
                ?.view?.peers?.optJSONObject("discovery_index")
            assertEquals("Discovery index must be ready", "ready", discovery?.optString("state"))
            val records = requireNotNull(discovery?.optJSONArray("records"))
            assertTrue("Expected network missing from the verified index", (0 until records.length()).any {
                val row = records.optJSONObject(it) ?: return@any false
                row.optBoolean("discoverable") &&
                    row.optJSONObject("record")?.optJSONObject("document")?.optString("network_id") == networkId
            })
            Log.i(TAG, "PHASE=DISCOVERY_VERIFIED")
        }

        // 4. Preview & redeem invitation from the fixture coordinator (W16-08 #2).
        val previewCmd = JSONObject()
            .put("command", "preview_invitation")
            .put(
                "payload",
                JSONObject()
                    .put("network_id", networkId)
                    .put("coordinator_url", coordinatorUrl)
                    .put("code", inviteCode),
            )
        val previewOut = submitAndWait(cmdClient, previewCmd, null)
        assertTrue("preview_invitation failed: $previewOut", previewOut is CommandOutcome.Succeeded)
        val previewData = (previewOut as CommandOutcome.Succeeded).data
        assertNotNull("preview_invitation returned null data", previewData)
        val invRev = previewData!!.getLong("invitation_revision")
        val digest = previewData.getString("preview_digest")
        val termsHash = previewData.getString("terms_hash")

        val redeemCmd = JSONObject()
            .put("command", "redeem_invitation")
            .put(
                "payload",
                JSONObject()
                    .put("coordinator_url", coordinatorUrl)
                    .put(
                        "request",
                        JSONObject()
                            .put("network_id", networkId)
                            .put("code", inviteCode)
                            .put("invitation_id", inviteId)
                            .put("expected_invitation_revision", invRev)
                            .put("preview_digest", digest)
                            .put("terms_hash", termsHash)
                            .put("acknowledged_at_unix_ms", System.currentTimeMillis())
                            .put("exit_contribution_acknowledged", true),
                    ),
            )
        val redeemOut = submitAndWait(cmdClient, redeemCmd, "w16-redeem-${UUID.randomUUID()}")
        assertTrue("redeem_invitation failed: $redeemOut", redeemOut is CommandOutcome.Succeeded)
        Log.i(TAG, "PHASE=INVITE_REDEEMED network=$networkName")

        // Wait for the fixture network to come online with an assigned IPv6/IPv4 address.
        var assignedV6 = ""
        var assignedV4 = ""
        val online = waitUntil(45_000) {
            val snap = snapshotSource.fetchSnapshot() as? SnapshotResult.Ok ?: return@waitUntil false
            val networks = snap.view.peers?.optJSONArray("networks") ?: return@waitUntil false
            for (i in 0 until networks.length()) {
                val net = networks.optJSONObject(i) ?: continue
                if (net.optString("name") == networkName && net.optString("status") == "online") {
                    assignedV6 = net.optString("assigned_ipv6", "")
                    assignedV4 = net.optString("assigned_ipv4", "")
                    if (assignedV6.isNotBlank()) return@waitUntil true
                }
            }
            false
        }
        assertTrue("Android node did not come online on $networkName", online)
        Log.i(TAG, "PHASE=MESH_ONLINE v4=$assignedV4 v6=$assignedV6")

        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            assertEquals(Lifecycle.State.RESUMED, scenario.state)
            assertTrue("Expected a live VPN in the Activity", waitUntil(10_000) {
                (EmbeddedNodeHost.refreshTelemetry()?.activeTunnelSessions ?: 0) > 0 &&
                    hasServiceNotification(context)
            })
            scenario.moveToState(Lifecycle.State.DESTROYED)
            assertEquals(Lifecycle.State.DESTROYED, scenario.state)
        }
        assertTrue("MainActivity destruction must not stop the VPN", waitUntil(10_000) {
            (EmbeddedNodeHost.refreshTelemetry()?.activeTunnelSessions ?: 0) > 0 &&
                hasServiceNotification(context) && snapshotSource.fetchSnapshot() is SnapshotResult.Ok
        })
        Log.i(TAG, "PHASE=ACTIVITY_DESTROYED_VPN_ACTIVE")

        // 5. Grant local policy permission for relay, exit_grant, and file_share.
        val getPolicyOut = submitAndWait(cmdClient, JSONObject().put("command", "get_policy"), null)
        assertTrue("get_policy failed: $getPolicyOut", getPolicyOut is CommandOutcome.Succeeded)
        val policyData = (getPolicyOut as CommandOutcome.Succeeded).data ?: JSONObject()
        val policyRev = policyData.optLong("revision", 0L)
        val localRev = (policyData.optJSONObject("snapshot")
            ?.optJSONObject("local_policy")
            ?.optLong("revision", 0L) ?: 0L) + 1L
        val nowMs = System.currentTimeMillis()
        val expMs = nowMs + 604_800_000L
        val candidatePolicy = JSONObject()
            .put(
                "local_policy",
                JSONObject()
                    .put("node_id", endpoint.nodeId)
                    .put("revision", localRev)
                    .put("issued_at_unix_ms", nowMs)
                    .put("expires_at_unix_ms", expMs)
                    .put("network_scope", JSONObject().put("kind", "all"))
                    .put("contribution_vetoes", JSONArray())
                    .put("exit_contribution", JSONObject())
                    .put("relay_limits", JSONObject())
                    .put(
                        "rules",
                        JSONArray().put(
                            JSONObject()
                                .put("rule_id", "srule_QRozWLZ_1hIYDQllIvh5DlSXPZLEOuV33g2QTsAtY_c")
                                .put("effect", "allow")
                                .put(
                                    "subjects",
                                    JSONArray().put(
                                        JSONObject().put("kind", "node").put("value", endpoint.nodeId),
                                    ),
                                )
                                .put(
                                    "resources",
                                    JSONArray().put("relay").put("exit_grant").put("file_share"),
                                )
                                .put("actions", JSONArray().put("use"))
                                .put("conditions", JSONArray()),
                        ),
                    ),
            )
            .put("network_acls", JSONArray())
        val applyPolicyOut = submitAndWait(
            cmdClient,
            JSONObject()
                .put("command", "apply_policy")
                .put(
                    "payload",
                    JSONObject()
                        .put("expected_revision", policyRev)
                        .put("candidate", candidatePolicy)
                        .put("network_ids", JSONArray())
                        .put("includes_local_policy", true)
                        .put("confirm_privilege_expansion", true),
                ),
            "w16-apply-policy-${UUID.randomUUID()}",
        )
        assertTrue("apply_policy failed: $applyPolicyOut", applyPolicyOut is CommandOutcome.Succeeded)
        Log.i(TAG, "PHASE=POLICY_APPLIED")

        // 6. Cross-device File Share browse + download SHA-256 + upload (W16-04 / W16-08 #4 / W16-09 #8).
        if (!skipFile) {
            val browseClient = FileBrowseClient(config, timeoutMillis = 25_000)
            val transferClient = FileTransferClient(config, timeoutMillis = 65_000)
            val downloadFetcher = HttpDownloadFetcher(config, timeoutMillis = 45_000)

            var discoveredTarget: FileTarget? = null
            assertTrue("Expected share missing from live File targets", waitUntil(45_000, sleepMs = 1_000) {
                val targets = browseClient.targets() as? BrowseResult.Ok ?: return@waitUntil false
                discoveredTarget = targets.value.firstOrNull {
                    it.peer == ownerId && it.networkId == networkId && it.shareId == shareId
                }
                discoveredTarget != null
            })
            val target = requireNotNull(discoveredTarget)
            val livePeers = (snapshotSource.fetchSnapshot() as? SnapshotResult.Ok)
                ?.view?.peers?.optJSONArray("peers")
            assertTrue("HTTP snapshot must include a live mesh peer", (0 until (livePeers?.length() ?: 0)).any {
                livePeers?.optJSONObject(it)?.let { peer ->
                    peer.optString("network_name") == target.networkName && peer.optBoolean("online")
                } == true
            })
            Log.i(TAG, "PHASE=FILE_TARGET_DISCOVERED")

            var listingEntries: List<String> = emptyList()
            var lastBrowseError = ""
            val dirOk = waitUntil(45_000, sleepMs = 1500) {
                val res = browseClient.directory(
                    BrowseRequest(
                        peer = target.peer,
                        shareId = target.shareId,
                        networkId = target.networkId,
                        path = "",
                        limit = 50,
                    ),
                )
                when (res) {
                    is BrowseResult.Ok -> {
                        listingEntries = res.value.entries.map { it.path }
                        if (listingEntries.isEmpty()) {
                            lastBrowseError = "empty_entries"
                            false
                        } else {
                            true
                        }
                    }
                    is BrowseResult.Failed -> {
                        lastBrowseError = res.toString()
                        Log.w(TAG, "FILE_LIST_RETRY err=$res")
                        false
                    }
                }
            }
            Log.i(TAG, "PHASE=FILE_LIST ok=$dirOk entries=$listingEntries lastErr=$lastBrowseError")
            assertTrue("File directory listing failed or empty (lastErr=$lastBrowseError)", dirOk)
            assertTrue("w16-e2e-sample.bin missing from $listingEntries", listingEntries.contains("w16-e2e-sample.bin"))

            val dlReq = TransferRequest(
                peer = target.peer,
                shareId = target.shareId,
                path = "w16-e2e-sample.bin",
                networkId = target.networkId,
                chunkSize = 65_536L,
            )
            val pendingDl = transferClient.startDownload(dlReq)
            assertTrue("startDownload failed: $pendingDl", pendingDl is TransferOutcome.Ok)
            val dlToken = (pendingDl as TransferOutcome.Ok).value.token
            val dlBuffer = ByteArrayOutputStream()
            val fetched = downloadFetcher.fetch(dlToken, dlBuffer, 8L * 1024L * 1024L)
            assertTrue("download fetch failed: $fetched", fetched is FetchOutcome.Ok)
            val dlBytes = dlBuffer.toByteArray()
            val dlSha = sha256Hex(dlBytes)
            Log.i(TAG, "PHASE=FILE_DOWNLOADED bytes=${dlBytes.size} sha256=$dlSha expected=$expectedSampleSha")
            assertEquals("Downloaded SHA-256 mismatch", expectedSampleSha, dlSha)

            // Upload 64 KiB to the desktop fixture. The host checks the saved digest.
            val uploadBytes = ByteArray(64 * 1024)
            SecureRandom().nextBytes(uploadBytes)
            val uploadSha = sha256Hex(uploadBytes)
            val upReq = TransferRequest(
                peer = target.peer,
                shareId = target.shareId,
                path = uploadPath,
                networkId = target.networkId,
                chunkSize = 65_536L,
            )
            val upStarted = transferClient.startUpload(
                request = upReq,
                source = { ByteArrayInputStream(uploadBytes) },
                contentLength = uploadBytes.size.toLong(),
            )
            assertTrue("startUpload failed: $upStarted", upStarted is TransferOutcome.Ok)
            val upId = (upStarted as TransferOutcome.Ok).value.transferId
            var uploadState = "unknown"
            var uploadError: String? = null
            val upDone = waitUntil(30_000, sleepMs = 500) {
                val list = transferClient.listTransfers() as? TransferOutcome.Ok ?: return@waitUntil false
                val item = list.value.firstOrNull { it.transferId == upId } ?: return@waitUntil false
                uploadState = item.state ?: "unknown"
                uploadError = item.errorCode
                uploadState in setOf("completed", "failed", "cancelled", "expired")
            }
            Log.i(TAG, "PHASE=FILE_UPLOADED ok=$upDone state=$uploadState sha256=$uploadSha bytes=${uploadBytes.size}")
            assertTrue("Upload did not complete: $uploadState ($uploadError)", upDone && uploadState == "completed")
        }

        if (exitV6 != null) {
            // 7. Switch to global_proxy -> the selected Exit and restart_networks to rebuild Android TUN with 0.0.0.0/0 + ::/0 + DNS.
            val updateRouting = submitAndWait(
                cmdClient,
                JSONObject()
                    .put("command", "update_routing")
                    .put(
                        "payload",
                        JSONObject()
                            .put("network_name", networkName)
                            .put("mode", "global_proxy")
                            .put("exit_node", exitV6)
                            .put("is_exit_node", false),
                    ),
                "w16-routing-${UUID.randomUUID()}",
            )
            assertTrue("update_routing failed: $updateRouting", updateRouting is CommandOutcome.Succeeded)

            val restartNets = submitAndWait(
                cmdClient,
                NetworkWorkflowSurface.restartNetworksCommand(listOf(networkName)),
                "w16-restart-net-${UUID.randomUUID()}",
            )
            assertTrue("restart_networks failed: $restartNets", restartNets is CommandOutcome.Succeeded)
            Log.i(TAG, "PHASE=ROUTING_GLOBAL_PROXY_REBUILT exit=$exitV6")

            // Wait for authoritative traffic_session.state == "protected".
            var lastSessionState = "unknown"
            var lastReason = ""
            val protected = waitUntil(90_000, sleepMs = 1000) {
                val snap = snapshotSource.fetchSnapshot() as? SnapshotResult.Ok ?: return@waitUntil false
                val ts = snap.view.peers?.optJSONObject("traffic_session") ?: return@waitUntil false
                lastSessionState = ts.optString("state", "unknown")
                lastReason = ts.optString("reason_code", "")
                lastSessionState == "protected"
            }
            Log.i(TAG, "PHASE=TRAFFIC_SESSION state=$lastSessionState reason=$lastReason")
            assertTrue(
                "Android traffic_session never reached protected (last=$lastSessionState reason=$lastReason)",
                protected,
            )

            // 8. Signal host to execute real WAN probes (Google/YouTube 204, egress IP, DNS/IPv6, Activity close, Doze, Wi-Fi switch).
            val flag = File(requireNotNull(context.getExternalFilesDir(null)), "w16_e2e_proceed.flag")
            proceedFlag = flag
            flag.delete()
            Log.i(TAG, "PHASE=PROTECTED_READY flag=${flag.absolutePath}")
            val hostDone = waitUntil(240_000, sleepMs = 1000) { flag.exists() }
            val telemBeforeStop = EmbeddedNodeHost.refreshTelemetry()
            Log.i(
                TAG,
                "PHASE=HOST_PROBES_DONE hostDone=$hostDone rx_pkts=${telemBeforeStop?.rxPackets} " +
                    "rx_bytes=${telemBeforeStop?.rxBytes} tx_pkts=${telemBeforeStop?.txPackets} " +
                    "tx_bytes=${telemBeforeStop?.txBytes} dropped=${telemBeforeStop?.droppedPackets} " +
                    "uptime_s=${telemBeforeStop?.uptimeSecs}",
            )
            assertTrue("Host probes did not signal completion within 240s", hostDone)
            flag.delete()
        }

        // 9. W16-02 #4: ACTION_STOP_DATA_PLANE stops TUN/networks while keeping loopback control HTTP API online.
        assertTrue("Expected a live TUN before stopping it", (EmbeddedNodeHost.refreshTelemetry()?.activeTunnelSessions ?: 0) > 0)
        context.startService(FuckIpv6VpnService.stopDataPlaneIntent(context))
        assertTrue("VPN data plane did not stop", waitUntil(15_000) {
            EmbeddedNodeHost.refreshTelemetry()?.activeTunnelSessions == 0
        })
        assertTrue(
            "Control HTTP API must remain reachable after ACTION_STOP_DATA_PLANE",
            snapshotSource.fetchSnapshot() is SnapshotResult.Ok,
        )
        val stoppedBrowseClient = FileBrowseClient(config)
        assertTrue("File targets must disappear after stopping the data plane", waitUntil(5_000) {
            (stoppedBrowseClient.targets() as? BrowseResult.Ok)?.value?.isEmpty() == true
        })
        Log.i(TAG, "PHASE=DATA_PLANE_STOPPED control_api_ok=true")

        // 10. The data plane is already stopped; verify full control/notification shutdown.
        context.startService(FuckIpv6VpnService.stopIntent(context))
        assertTrue("The control runtime and foreground notification must stop", waitUntil(15_000) {
            !EmbeddedNodeHost.isRunning && !hasServiceNotification(context)
        })
        assertTrue("Loopback control API must stop after ACTION_STOP", waitUntil(10_000) {
            (snapshotSource.fetchSnapshot() as? SnapshotResult.Failed)?.failure == BridgeFailure.Unreachable
        })
        controlStartRequested = false
        Log.i(TAG, "PHASE=ALL_STOPPED_CLEAN")
    }

    private fun hasServiceNotification(context: Context): Boolean =
        context.getSystemService(NotificationManager::class.java).activeNotifications.any {
            it.id == FuckIpv6VpnService.NOTIFICATION_ID
        }

    private fun submitAndWait(
        client: NodeCommandClient,
        command: JSONObject,
        idempotencyKey: String?,
        timeoutMs: Long = 30_000,
    ): CommandOutcome {
        val reqId = ++nextReqId
        val first = client.submit(CommandJson.envelope(command, reqId, idempotencyKey))
        if (first !is CommandOutcome.InProgress) return first
        val opId = first.operationId ?: return first
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        var latest: CommandOutcome = first
        while (SystemClock.elapsedRealtime() < deadline) {
            Thread.sleep(300)
            latest = client.operation(opId)
            if (latest !is CommandOutcome.InProgress) return latest
        }
        return latest
    }

    private fun waitUntil(timeoutMs: Long, sleepMs: Long = 500, predicate: () -> Boolean): Boolean {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (SystemClock.elapsedRealtime() < deadline) {
            if (predicate()) return true
            Thread.sleep(sleepMs)
        }
        return predicate()
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }

    companion object {
        private const val TAG = "W16_REAL_E2E"
        private const val ISOLATED_PACKAGE = "cc.xlei.fuckipv6.android.handoff"
    }
}
