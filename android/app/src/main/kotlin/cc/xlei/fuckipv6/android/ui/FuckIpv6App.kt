package cc.xlei.fuckipv6.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.List
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.Card
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLocale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import cc.xlei.fuckipv6.android.R
import cc.xlei.fuckipv6.android.contract.SharedContracts
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FuckIpv6App(
    contracts: SharedContracts,
    relay: RelayPageData? = null,
    coordinator: CoordinatorPageData? = null,
    adminRecovery: AdminRecoveryPageData? = null,
    files: FilePageData? = null,
    filesFailureKey: String? = null,
    settings: SettingsPageData? = null,
    fileBrowse: FileWorkspaceState? = null,
    fileBrowseActions: FileBrowseActions? = null,
    transfers: FileTransferState? = null,
    availableNetworks: List<cc.xlei.fuckipv6.android.bridge.NetworkLabel> = emptyList(),
    selectedNetworkName: String? = null,
    onSelectNetwork: ((String) -> Unit)? = null,
    peers: cc.xlei.fuckipv6.android.bridge.PeersSnapshot? = null,
    activity: cc.xlei.fuckipv6.android.bridge.ActivityFeed? = null,
    traffic: cc.xlei.fuckipv6.android.bridge.TrafficView? = null,
    logs: cc.xlei.fuckipv6.android.bridge.LogsFeed? = null,
    identity: cc.xlei.fuckipv6.android.bridge.IdentityView? = null,
    networks: List<cc.xlei.fuckipv6.android.bridge.NetworkView>? = null,
    routing: List<cc.xlei.fuckipv6.android.bridge.RoutingSummaryView>? = null,
    localExit: cc.xlei.fuckipv6.android.bridge.LocalExitView? = null,
    exitSelections: List<cc.xlei.fuckipv6.android.bridge.ExitSelectionView>? = null,
    topology: cc.xlei.fuckipv6.android.bridge.TopologyView? = null,
    tunnelControl: cc.xlei.fuckipv6.android.service.TunnelControl? = null,
    tunnelState: cc.xlei.fuckipv6.android.service.TunnelState? = null,
    onTunnelControl: ((cc.xlei.fuckipv6.android.service.TunnelControl) -> Unit)? = null,
    blacklist: cc.xlei.fuckipv6.android.bridge.BlacklistView? = null,
    onUpdateRouting: ((mode: String, exitNode: String?, isExitNode: Boolean) -> Unit)? = null,
    onSetLocalExit: ((Boolean) -> Unit)? = null,
    onRefreshBlacklist: (() -> Unit)? = null,
    onBanClient: ((String) -> Unit)? = null,
    onUnbanClient: ((String) -> Unit)? = null,
    members: cc.xlei.fuckipv6.android.bridge.MemberDirectoryView? = null,
    onRefreshMembers: (() -> Unit)? = null,
    onMemberLifecycleAction: ((String, cc.xlei.fuckipv6.android.bridge.MemberView) -> Unit)? = null,
    joinRequests: List<cc.xlei.fuckipv6.android.bridge.JoinRequestView>? = null,
    onJoinReview: ((String, cc.xlei.fuckipv6.android.bridge.JoinRequestView) -> Unit)? = null,
    onBatchApprove: ((List<cc.xlei.fuckipv6.android.bridge.JoinRequestView>) -> Unit)? = null,
    invitations: List<cc.xlei.fuckipv6.android.bridge.InvitationView>? = null,
    issuedInvitationCode: String? = null,
    onCreateInvitation: (() -> Unit)? = null,
    onRevokeInvitation: ((cc.xlei.fuckipv6.android.bridge.InvitationView) -> Unit)? = null,
    // W16 full Android platform & capability props (defaulted for backwards compatibility)
    onStopDataPlaneOnly: (() -> Unit)? = null,
    embeddedEndpoint: cc.xlei.fuckipv6.android.service.EmbeddedNodeEndpoint? = null,
    nativeTelemetry: cc.xlei.fuckipv6.android.service.NativeNodeBridge.NativeTelemetry? = null,
    onStartEmbeddedNode: (() -> Unit)? = null,
    deviceEnv: cc.xlei.fuckipv6.android.platform.DeviceEnvironmentSnapshot? = null,
    devicePolicy: cc.xlei.fuckipv6.android.platform.DevicePolicyDecision? = null,
    onOpenBatterySettings: (() -> Unit)? = null,
    trafficPolicy: cc.xlei.fuckipv6.android.bridge.TrafficPolicyDocument? = null,
    trafficPolicyPreview: cc.xlei.fuckipv6.android.bridge.TrafficPolicyPreviewView? = null,
    trafficPolicyTest: cc.xlei.fuckipv6.android.bridge.TrafficPolicyTestView? = null,
    trafficPolicyHistory: List<cc.xlei.fuckipv6.android.bridge.TrafficPolicyRevisionView> = emptyList(),
    onLoadTrafficPolicy: (() -> Unit)? = null,
    onPreviewTrafficPolicy: ((String, String?, List<cc.xlei.fuckipv6.android.bridge.TrafficRuleItem>) -> Unit)? = null,
    onApplyTrafficPolicy: ((String, String?, List<cc.xlei.fuckipv6.android.bridge.TrafficRuleItem>, Boolean) -> Unit)? = null,
    onTestTrafficPolicy: ((String, String, String?, List<cc.xlei.fuckipv6.android.bridge.TrafficRuleItem>) -> Unit)? = null,
    onRollbackTrafficPolicy: ((Long) -> Unit)? = null,
    onCreateNetwork: ((String) -> Unit)? = null,
    onJoinNetwork: ((String, String?) -> Unit)? = null,
    onRefreshDiscovery: (() -> Unit)? = null,
    safShares: List<cc.xlei.fuckipv6.android.platform.PersistedSafShare> = emptyList(),
    safRevokedNotice: Boolean = false,
    onPickSafFolder: (() -> Unit)? = null,
    onVerifySafGrants: (() -> Unit)? = null,
    onReleaseSafShare: ((String) -> Unit)? = null,
    passkeyReauthValid: Boolean = false,
    passkeyError: cc.xlei.fuckipv6.android.platform.PasskeyErrorKind? = null,
    onVerifyPasskey: (() -> Unit)? = null,
    onRegisterPasskey: (() -> Unit)? = null,
    onClearAuthCache: (() -> Unit)? = null,
) {
    val systemLocale = LocalLocale.current.platformLocale
    val initialModule = contracts.navigation.modules.first()
    var requestedPageId by rememberSaveable { mutableStateOf(initialModule.defaultPageId) }
    val pageModule = contracts.navigation.modules.find { module ->
        requestedPageId in module.pageIds || requestedPageId in module.secondaryPageIds
    }
    val selectedModule = pageModule ?: initialModule
    val selectedPageId = if (pageModule != null) requestedPageId else initialModule.defaultPageId
    BackHandler(enabled = selectedPageId in selectedModule.secondaryPageIds) {
        requestedPageId = selectedModule.defaultPageId
    }
    val notOnThisDevice = SurfaceState(SurfaceStatus.NOT_AVAILABLE_ON_DEVICE)

    Scaffold(
        topBar = {
            CenterAlignedTopAppBar(
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        BrandMark()
                        Column(horizontalAlignment = Alignment.Start) {
                            Text("FuckIPv6", style = MaterialTheme.typography.titleMedium)
                            Text(
                                text = contracts.i18n.translate(
                                    systemLocale,
                                    selectedModule.labelKey,
                                ),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar {
                contracts.navigation.modules.forEach { module ->
                    val label = contracts.i18n.translate(systemLocale, module.labelKey)
                    NavigationBarItem(
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("module-${module.id}"),
                        selected = module.id == selectedModule.id,
                        onClick = { requestedPageId = module.defaultPageId },
                        icon = { ModuleIcon(module.id) },
                        label = { Text(label) },
                    )
                }
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            val selectedTabIndex = selectedModule.pageIds.indexOf(selectedPageId)
            if (selectedModule.pageIds.size > 1 && selectedTabIndex >= 0) {
                PrimaryScrollableTabRow(selectedTabIndex = selectedTabIndex) {
                    selectedModule.pageIds.forEach { pageId ->
                        Tab(
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("page-tab-$pageId"),
                            selected = pageId == selectedPageId,
                            onClick = { requestedPageId = pageId },
                            text = {
                                Text(
                                    contracts.i18n.translate(
                                        systemLocale,
                                        "page.$pageId",
                                    ),
                                )
                            },
                        )
                    }
                }
            }
            PageContent(
                contracts = contracts,
                locale = systemLocale,
                pageId = selectedPageId,
                state = notOnThisDevice,
                modifier = Modifier.weight(1f),
                relay = relay,
                coordinator = coordinator,
                adminRecovery = adminRecovery,
                files = files,
                filesFailureKey = filesFailureKey,
                settings = settings,
                fileBrowse = fileBrowse,
                fileBrowseActions = fileBrowseActions,
                transfers = transfers,
                availableNetworks = availableNetworks,
                selectedNetworkName = selectedNetworkName,
                onSelectNetwork = onSelectNetwork,
                peers = peers,
                activity = activity,
                onViewActivity = if ("activity" in selectedModule.secondaryPageIds) {
                    { requestedPageId = "activity" }
                } else {
                    null
                },
                traffic = traffic,
                logs = logs,
                identity = identity,
                networks = networks,
                routing = routing,
                localExit = localExit,
                exitSelections = exitSelections,
                topology = topology,
                tunnelControl = tunnelControl,
                tunnelState = tunnelState,
                onTunnelControl = onTunnelControl,
                blacklist = blacklist,
                onUpdateRouting = onUpdateRouting,
                onSetLocalExit = onSetLocalExit,
                onRefreshBlacklist = onRefreshBlacklist,
                onBanClient = onBanClient,
                onUnbanClient = onUnbanClient,
                members = members,
                onRefreshMembers = onRefreshMembers,
                onMemberLifecycleAction = onMemberLifecycleAction,
                joinRequests = joinRequests,
                onJoinReview = onJoinReview,
                onBatchApprove = onBatchApprove,
                invitations = invitations,
                issuedInvitationCode = issuedInvitationCode,
                onCreateInvitation = onCreateInvitation,
                onRevokeInvitation = onRevokeInvitation,
                onStopDataPlaneOnly = onStopDataPlaneOnly,
                embeddedEndpoint = embeddedEndpoint,
                nativeTelemetry = nativeTelemetry,
                onStartEmbeddedNode = onStartEmbeddedNode,
                deviceEnv = deviceEnv,
                devicePolicy = devicePolicy,
                onOpenBatterySettings = onOpenBatterySettings,
                trafficPolicy = trafficPolicy,
                trafficPolicyPreview = trafficPolicyPreview,
                trafficPolicyTest = trafficPolicyTest,
                trafficPolicyHistory = trafficPolicyHistory,
                onLoadTrafficPolicy = onLoadTrafficPolicy,
                onPreviewTrafficPolicy = onPreviewTrafficPolicy,
                onApplyTrafficPolicy = onApplyTrafficPolicy,
                onTestTrafficPolicy = onTestTrafficPolicy,
                onRollbackTrafficPolicy = onRollbackTrafficPolicy,
                onCreateNetwork = onCreateNetwork,
                onJoinNetwork = onJoinNetwork,
                onRefreshDiscovery = onRefreshDiscovery,
                safShares = safShares,
                safRevokedNotice = safRevokedNotice,
                onPickSafFolder = onPickSafFolder,
                onVerifySafGrants = onVerifySafGrants,
                onReleaseSafShare = onReleaseSafShare,
                passkeyReauthValid = passkeyReauthValid,
                passkeyError = passkeyError,
                onVerifyPasskey = onVerifyPasskey,
                onRegisterPasskey = onRegisterPasskey,
                onClearAuthCache = onClearAuthCache,
            )
        }
    }
}

/** Brand glyph: the same open-ring mark the launcher icon uses, tinted by theme. */
@Composable
private fun BrandMark() {
    Icon(
        painter = painterResource(R.drawable.ic_brand_mark),
        contentDescription = null,
        modifier = Modifier.size(22.dp),
        tint = MaterialTheme.colorScheme.primary,
    )
}

@Composable
private fun ModuleIcon(moduleId: String) {
    // One glyph per module; the navigation bar tints the active destination, so
    // the icon set stays quiet and only the brand mark carries colour.
    val image = when (moduleId) {
        "overview" -> Icons.Outlined.Home
        "nodes" -> Icons.Outlined.Share
        "networks" -> Icons.AutoMirrored.Outlined.List
        "activity" -> Icons.Outlined.Info
        else -> Icons.Outlined.Settings
    }
    Icon(imageVector = image, contentDescription = null)
}

@Composable
fun PageContent(
    contracts: SharedContracts,
    locale: Locale,
    pageId: String,
    state: SurfaceState,
    modifier: Modifier = Modifier,
    relay: RelayPageData? = null,
    coordinator: CoordinatorPageData? = null,
    adminRecovery: AdminRecoveryPageData? = null,
    files: FilePageData? = null,
    filesFailureKey: String? = null,
    settings: SettingsPageData? = null,
    fileBrowse: FileWorkspaceState? = null,
    fileBrowseActions: FileBrowseActions? = null,
    transfers: FileTransferState? = null,
    availableNetworks: List<cc.xlei.fuckipv6.android.bridge.NetworkLabel> = emptyList(),
    selectedNetworkName: String? = null,
    onSelectNetwork: ((String) -> Unit)? = null,
    peers: cc.xlei.fuckipv6.android.bridge.PeersSnapshot? = null,
    activity: cc.xlei.fuckipv6.android.bridge.ActivityFeed? = null,
    onViewActivity: (() -> Unit)? = null,
    traffic: cc.xlei.fuckipv6.android.bridge.TrafficView? = null,
    logs: cc.xlei.fuckipv6.android.bridge.LogsFeed? = null,
    identity: cc.xlei.fuckipv6.android.bridge.IdentityView? = null,
    networks: List<cc.xlei.fuckipv6.android.bridge.NetworkView>? = null,
    routing: List<cc.xlei.fuckipv6.android.bridge.RoutingSummaryView>? = null,
    localExit: cc.xlei.fuckipv6.android.bridge.LocalExitView? = null,
    exitSelections: List<cc.xlei.fuckipv6.android.bridge.ExitSelectionView>? = null,
    topology: cc.xlei.fuckipv6.android.bridge.TopologyView? = null,
    tunnelControl: cc.xlei.fuckipv6.android.service.TunnelControl? = null,
    tunnelState: cc.xlei.fuckipv6.android.service.TunnelState? = null,
    onTunnelControl: ((cc.xlei.fuckipv6.android.service.TunnelControl) -> Unit)? = null,
    blacklist: cc.xlei.fuckipv6.android.bridge.BlacklistView? = null,
    onUpdateRouting: ((mode: String, exitNode: String?, isExitNode: Boolean) -> Unit)? = null,
    onSetLocalExit: ((Boolean) -> Unit)? = null,
    onRefreshBlacklist: (() -> Unit)? = null,
    onBanClient: ((String) -> Unit)? = null,
    onUnbanClient: ((String) -> Unit)? = null,
    members: cc.xlei.fuckipv6.android.bridge.MemberDirectoryView? = null,
    onRefreshMembers: (() -> Unit)? = null,
    onMemberLifecycleAction: ((String, cc.xlei.fuckipv6.android.bridge.MemberView) -> Unit)? = null,
    joinRequests: List<cc.xlei.fuckipv6.android.bridge.JoinRequestView>? = null,
    onJoinReview: ((String, cc.xlei.fuckipv6.android.bridge.JoinRequestView) -> Unit)? = null,
    onBatchApprove: ((List<cc.xlei.fuckipv6.android.bridge.JoinRequestView>) -> Unit)? = null,
    invitations: List<cc.xlei.fuckipv6.android.bridge.InvitationView>? = null,
    issuedInvitationCode: String? = null,
    onCreateInvitation: (() -> Unit)? = null,
    onRevokeInvitation: ((cc.xlei.fuckipv6.android.bridge.InvitationView) -> Unit)? = null,
    // W16 full Android platform & capability props (defaulted for backwards compatibility)
    onStopDataPlaneOnly: (() -> Unit)? = null,
    embeddedEndpoint: cc.xlei.fuckipv6.android.service.EmbeddedNodeEndpoint? = null,
    nativeTelemetry: cc.xlei.fuckipv6.android.service.NativeNodeBridge.NativeTelemetry? = null,
    onStartEmbeddedNode: (() -> Unit)? = null,
    deviceEnv: cc.xlei.fuckipv6.android.platform.DeviceEnvironmentSnapshot? = null,
    devicePolicy: cc.xlei.fuckipv6.android.platform.DevicePolicyDecision? = null,
    onOpenBatterySettings: (() -> Unit)? = null,
    trafficPolicy: cc.xlei.fuckipv6.android.bridge.TrafficPolicyDocument? = null,
    trafficPolicyPreview: cc.xlei.fuckipv6.android.bridge.TrafficPolicyPreviewView? = null,
    trafficPolicyTest: cc.xlei.fuckipv6.android.bridge.TrafficPolicyTestView? = null,
    trafficPolicyHistory: List<cc.xlei.fuckipv6.android.bridge.TrafficPolicyRevisionView> = emptyList(),
    onLoadTrafficPolicy: (() -> Unit)? = null,
    onPreviewTrafficPolicy: ((String, String?, List<cc.xlei.fuckipv6.android.bridge.TrafficRuleItem>) -> Unit)? = null,
    onApplyTrafficPolicy: ((String, String?, List<cc.xlei.fuckipv6.android.bridge.TrafficRuleItem>, Boolean) -> Unit)? = null,
    onTestTrafficPolicy: ((String, String, String?, List<cc.xlei.fuckipv6.android.bridge.TrafficRuleItem>) -> Unit)? = null,
    onRollbackTrafficPolicy: ((Long) -> Unit)? = null,
    onCreateNetwork: ((String) -> Unit)? = null,
    onJoinNetwork: ((String, String?) -> Unit)? = null,
    onRefreshDiscovery: (() -> Unit)? = null,
    safShares: List<cc.xlei.fuckipv6.android.platform.PersistedSafShare> = emptyList(),
    safRevokedNotice: Boolean = false,
    onPickSafFolder: (() -> Unit)? = null,
    onVerifySafGrants: (() -> Unit)? = null,
    onReleaseSafShare: ((String) -> Unit)? = null,
    passkeyReauthValid: Boolean = false,
    passkeyError: cc.xlei.fuckipv6.android.platform.PasskeyErrorKind? = null,
    onVerifyPasskey: (() -> Unit)? = null,
    onRegisterPasskey: (() -> Unit)? = null,
    onClearAuthCache: (() -> Unit)? = null,
) {
    val scrollState = key(pageId) { rememberScrollState() }
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(PaddingValues(horizontal = 20.dp, vertical = 18.dp)),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            modifier = Modifier.semantics { heading() },
            text = contracts.i18n.translate(locale, "page.$pageId"),
            style = MaterialTheme.typography.headlineSmall,
        )
        if (onSelectNetwork != null) {
            NetworkSelector(
                contracts = contracts,
                locale = locale,
                available = availableNetworks,
                selectedName = selectedNetworkName,
                onSelect = onSelectNetwork,
            )
        }
        when {
            pageId == "node_runtime" && (adminRecovery != null || coordinator != null) ->
                Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    adminRecovery?.let {
                        AdminRecoveryPageContent(
                            contracts = contracts,
                            locale = locale,
                            data = it,
                        )
                    }
                    coordinator?.let {
                        CoordinatorPageContent(
                            contracts = contracts,
                            locale = locale,
                            data = it,
                        )
                    }
                    if (onRefreshMembers != null) {
                        MemberListContent(
                            contracts = contracts,
                            locale = locale,
                            directory = members,
                            onRefresh = onRefreshMembers,
                            onLifecycleAction = onMemberLifecycleAction,
                        )
                        JoinRequestListContent(
                            contracts = contracts,
                            locale = locale,
                            requests = joinRequests,
                            onReview = onJoinReview,
                            onBatchApprove = onBatchApprove,
                        )
                        InvitationListContent(
                            contracts = contracts,
                            locale = locale,
                            invitations = invitations,
                            issuedCode = issuedInvitationCode,
                            onCreate = onCreateInvitation,
                            onRevoke = onRevokeInvitation,
                        )
                    }
                }
            pageId == "settings" && settings != null ->
                SettingsPageContent(
                    contracts = contracts,
                    locale = locale,
                    data = settings,
                    passkeyReauthValid = passkeyReauthValid,
                    passkeyError = passkeyError,
                    onVerifyPasskey = onVerifyPasskey,
                    onRegisterPasskey = onRegisterPasskey,
                    onClearAuthCache = onClearAuthCache,
                )
            pageId == "files" && fileBrowse != null && fileBrowseActions != null ->
                Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    files?.let {
                        FilePageContent(
                            contracts = contracts,
                            locale = locale,
                            data = it,
                            safShares = safShares,
                            safRevokedNotice = safRevokedNotice,
                            onPickSafFolder = onPickSafFolder,
                            onVerifySafGrants = onVerifySafGrants,
                            onReleaseSafShare = onReleaseSafShare,
                        )
                    }
                    FileBrowseContent(
                        contracts = contracts,
                        locale = locale,
                        state = fileBrowse,
                        onSelectTarget = fileBrowseActions.selectTarget,
                        onOpenEntry = fileBrowseActions.openEntry,
                        onUp = fileBrowseActions.up,
                        onLoadMore = fileBrowseActions.loadMore,
                        onRefresh = fileBrowseActions.refresh,
                        actions = fileBrowseActions,
                    )
                    transfers?.let {
                        FileTransferSummary(
                            contracts = contracts,
                            locale = locale,
                            state = it,
                        )
                    }
                }
            pageId == "files" && files != null ->
                FilePageContent(
                    contracts = contracts,
                    locale = locale,
                    data = files,
                    safShares = safShares,
                    safRevokedNotice = safRevokedNotice,
                    onPickSafFolder = onPickSafFolder,
                    onVerifySafGrants = onVerifySafGrants,
                    onReleaseSafShare = onReleaseSafShare,
                )
            pageId == "files" && filesFailureKey != null ->
                SurfaceNotice(
                    state = SurfaceState(
                        failureStatus(filesFailureKey),
                        detailKeyOverride = filesFailureKey,
                    ),
                    locale = locale,
                    contracts = contracts,
                )
            pageId == "networks" && onRefreshBlacklist != null ->
                Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    networks?.let {
                        NetworksContent(
                            contracts = contracts,
                            locale = locale,
                            networks = it,
                            onCreateNetwork = onCreateNetwork,
                            onJoinNetwork = onJoinNetwork,
                            onRefreshDiscovery = onRefreshDiscovery,
                        )
                    }
                    BlacklistContent(
                        contracts = contracts,
                        locale = locale,
                        blacklist = blacklist,
                        onRefresh = onRefreshBlacklist,
                        onBan = onBanClient,
                        onUnban = onUnbanClient,
                    )
                }
            pageId == "topology" && topology != null ->
                TopologyContent(contracts = contracts, locale = locale, topology = topology)
            pageId == "exit_node" && (localExit != null || exitSelections != null) ->
                ExitContent(
                    contracts = contracts,
                    locale = locale,
                    local = localExit,
                    selections = exitSelections,
                    onSetLocalExit = onSetLocalExit,
                )
            pageId == "routing" && routing != null ->
                RoutingContent(
                    contracts = contracts,
                    locale = locale,
                    summaries = routing,
                    networkName = selectedNetworkName,
                    onUpdateRouting = onUpdateRouting,
                    trafficPolicy = trafficPolicy,
                    trafficPolicyPreview = trafficPolicyPreview,
                    trafficPolicyTest = trafficPolicyTest,
                    trafficPolicyHistory = trafficPolicyHistory,
                    onLoadTrafficPolicy = onLoadTrafficPolicy,
                    onPreviewTrafficPolicy = onPreviewTrafficPolicy,
                    onApplyTrafficPolicy = onApplyTrafficPolicy,
                    onTestTrafficPolicy = onTestTrafficPolicy,
                    onRollbackTrafficPolicy = onRollbackTrafficPolicy,
                )
            pageId == "networks" && networks != null ->
                NetworksContent(
                    contracts = contracts,
                    locale = locale,
                    networks = networks,
                    onCreateNetwork = onCreateNetwork,
                    onJoinNetwork = onJoinNetwork,
                    onRefreshDiscovery = onRefreshDiscovery,
                )
            pageId == "logs" && logs != null ->
                LogsContent(contracts = contracts, locale = locale, feed = logs)
            pageId == "identity" && identity != null ->
                IdentityContent(contracts = contracts, locale = locale, identity = identity)
            pageId == "overview" -> {
                OverviewContent(
                    contracts = contracts,
                    locale = locale,
                    state = state,
                    file = files,
                    networks = networks,
                    peers = peers,
                    selectedNetworkName = selectedNetworkName,
                    tunnelControl = tunnelControl,
                    tunnelState = tunnelState,
                    onTunnelControl = onTunnelControl,
                    onStopDataPlaneOnly = onStopDataPlaneOnly,
                    embeddedEndpoint = embeddedEndpoint,
                    nativeTelemetry = nativeTelemetry,
                    onStartEmbeddedNode = onStartEmbeddedNode,
                    deviceEnv = deviceEnv,
                    devicePolicy = devicePolicy,
                    onOpenBatterySettings = onOpenBatterySettings,
                )
                onViewActivity?.let { viewAll ->
                    ActivityContent(contracts = contracts, locale = locale, feed = activity, onViewAll = viewAll)
                }
            }
            pageId == "activity" && activity != null ->
                ActivityContent(contracts = contracts, locale = locale, feed = activity)
            pageId == "traffic" && traffic != null ->
                TrafficContent(contracts = contracts, locale = locale, traffic = traffic)
            pageId == "peers" && peers != null ->
                PeersContent(contracts = contracts, locale = locale, peers = peers)
            pageId == "relay" && relay != null && relay.backendAvailable ->
                RelayPageContent(contracts = contracts, locale = locale, data = relay)
            else -> SurfaceNotice(state = state, locale = locale, contracts = contracts)
        }
    }
}

@Composable
private fun SurfaceNotice(
    state: SurfaceState,
    locale: Locale,
    contracts: SharedContracts,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                modifier = Modifier.semantics { heading() },
                text = contracts.i18n.translate(locale, state.titleKey),
                style = MaterialTheme.typography.titleMedium,
            )
            Text(
                text = contracts.i18n.translate(locale, state.detailKey),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
fun ContractFailureScreen(message: String?) {
    var showRawMessage by remember { mutableStateOf(false) }
    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        contentAlignment = Alignment.Center,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                text = "界面无法加载 / Interface unavailable",
                style = MaterialTheme.typography.titleLarge,
            )
            Text(
                text = "共享界面配置未能加载，导航与文案因此不可用。请重新启动应用；若问题持续，" +
                    "可在技术详情中查看原因。",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                modifier = Modifier
                    .testTag("contract-failure-toggle")
                    .clickable { showRawMessage = !showRawMessage },
                text = if (showRawMessage) "隐藏技术详情" else "技术详情",
                color = MaterialTheme.colorScheme.primary,
                style = MaterialTheme.typography.labelLarge,
            )
            if (showRawMessage) {
                Text(
                    modifier = Modifier.testTag("contract-failure-detail"),
                    text = message ?: "contract_violation",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall
                        .copy(fontFamily = FontFamily.Monospace),
                )
            }
        }
    }
}
