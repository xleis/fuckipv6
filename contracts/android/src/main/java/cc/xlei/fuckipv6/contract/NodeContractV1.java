// Generated from contracts/schema/*.schema.json. Do not edit by hand.
// Regenerate with scripts/generate-contracts.sh.
package cc.xlei.fuckipv6.contract;

import java.util.List;
import java.util.Map;

/** Versioned Android-safe DTO and enum bindings for the node wire contract. */
public final class NodeContractV1 {
    public static final int SCHEMA_VERSION = 1;
    public static final String[] DTO_CLASS_NAMES = {
        "AccessDecisionView", "ActivityEntry", "AdminRecoveryApproval", "AdminRecoveryImpact", "AdminRecoveryProposal", "AdminRecoveryRequest", "AdminRecoveryRevocationPlan", "AdminRecoverySnapshot", "AdminRecoveryStatusView", "AdminRecoveryTarget", "ConfigurationApplyResult", "ConfigurationDiffEntry", "ConfigurationDocument", "ConfigurationHistoryEntry", "ConfigurationPreview", "ConfigurationValidationIssue", "ConfirmedTrafficDirectFallback", "CoordinatorCandidate", "CoordinatorCandidateConfig", "CoordinatorCandidateDeclaration", "CoordinatorCandidateResources", "CoordinatorCandidateStatus", "CoordinatorCandidateStatusEntry", "CoordinatorControlPlaneStatus", "CoordinatorElectionProposal", "CoordinatorElectionSession", "CoordinatorElectionVote", "CoordinatorEmergencyLeaderStatus", "CoordinatorLeaseStatus", "CoordinatorPublicReachability", "CoordinatorQuorumStatus", "CoordinatorTerm", "CoordinatorWriteCredential", "DomainActorRef", "DomainObjectRef", "DynamicGroupSelector", "EffectiveAccess", "ExitContributionAvailability", "ExitContributionRestrictions", "ExitContributionTimeWindow", "ExitContributionTrafficQuota", "ExitHealthAssessment", "ExitHealthEvidence", "ExitHealthRetest", "ExitHealthSnapshot", "ExitNodeCapabilities", "ExitSelectionCandidate", "ExitSelectionGroupRule", "ExitSelectionMemberRule", "ExitSelectionPolicy", "ExitSelectionResolution", "FieldPrivacyPolicy", "FieldVisibilityRule", "GroupCatalog", "GroupChangePreview", "GroupDelete", "GroupEvaluation", "GroupMemberChange", "GroupReference", "GroupRosterEntry", "InvitationPreview", "InvitationRecord", "InvitationRedeemRequest", "InvitationRedemption", "InvitationStatusView", "IssuedInvitation", "JoinApplicantProfile", "JoinRequest", "JoinRequestGrantPreview", "LeakDetectionAssessment", "LeakDetectionEnvironment", "LeakDetectionEvidence", "LeakDetectionSnapshot", "LocalExitCapabilitySnapshot", "MemberAccessChange", "MemberLifecycleChange", "MemberRemovalPreview", "MembershipTerms", "NetworkAcl", "NetworkAclGrant", "NetworkAdminProfileProjection", "NetworkDiscoveryDocument", "NetworkDiscoveryRecord", "NetworkEndpoint", "NetworkGroup", "NetworkGroupAclImpact", "NetworkGroupChange", "NetworkGroupPreview", "NetworkGroupState", "NetworkJoinPreview", "NetworkJoinTerms", "NetworkLocalSecretProjection", "NetworkMember", "NetworkMemberDirectory", "NetworkMemberPresence", "NetworkMemberProfileProjection", "NetworkProfileApplyResult", "NetworkProfileDiffEntry", "NetworkProfilePreview", "NetworkProfileProjections", "NetworkProfileUpdate", "NetworkProfileWarning", "NetworkPublicProfileDocument", "NetworkPublicProfileProjection", "NetworkPublicProfileRecord", "NodeAccessControlSnapshot", "NodeAcknowledgeMembershipPolicyCommand", "NodeAdminRecoveryListCommand", "NodeAdminRecoveryStatusCommand", "NodeApiCommandResponse", "NodeApiErrorResponse", "NodeApiManifestResponse", "NodeApiObjectResponse", "NodeApiOperationResponse", "NodeApiSnapshotResponse", "NodeApplyConfigurationCommand", "NodeApplyPolicyCommand", "NodeApplyTrafficPolicyCommand", "NodeBatchReviewJoinRequestsCommand", "NodeBlacklistSnapshot", "NodeCapabilityRegistrySnapshot", "NodeCapabilitySnapshot", "NodeChangeMemberLifecycleBatchCommand", "NodeChangeMemberLifecycleCommand", "NodeCleanupFailureSnapshot", "NodeCleanupStepSnapshot", "NodeClientBlacklistCommand", "NodeCommandHttpRequest", "NodeCommandHttpResponse", "NodeCommandRequest", "NodeCommandResult", "NodeConfigurationSnapshot", "NodeContributionVeto", "NodeCoordinatorCandidateStatusCommand", "NodeCreateInvitationCommand", "NodeCreateNetworkCommand", "NodeCreatedNetwork", "NodeDiagnosticCheck", "NodeDiagnosticRecoveryAction", "NodeDiagnosticsSnapshot", "NodeDiscoveryIndexError", "NodeDiscoveryIndexMetrics", "NodeDiscoveryIndexRecordSnapshot", "NodeDiscoveryIndexSnapshot", "NodeEmbeddedServiceSnapshot", "NodeEvent", "NodeEventCursor", "NodeExecuteAdminRecoveryCommand", "NodeExitRegionSnapshot", "NodeExitSelectionSnapshot", "NodeFileCapabilitySnapshot", "NodeGetInvitationStatusCommand", "NodeHttpContract", "NodeHttpErrorResponse", "NodeIdentityRotationSnapshot", "NodeIdentitySnapshot", "NodeInterfaceAddress", "NodeInterfaceSnapshot", "NodeJoinNetworkCommand", "NodeJoinRequestListResult", "NodeJoinRequestReviewAck", "NodeJoinRequestReviewItem", "NodeJoinRequestReviewOutcome", "NodeLeaveNetworkCommand", "NodeLifecycleSnapshot", "NodeListInvitationsCommand", "NodeListJoinRequestsCommand", "NodeLocalAccessPolicy", "NodeLogEntry", "NodeManifestResponse", "NodeMemberLifecycleBatchItem", "NodeMemberLifecycleBatchResult", "NodeMemberLifecycleBatchTarget", "NodeMemberRemovalPreviewCommand", "NodeNatFamilySnapshot", "NodeNatSnapshot", "NodeNetworkAllocation", "NodeNetworkAllocationSnapshot", "NodeNetworkConfigSnapshot", "NodeNetworkDeviceCounts", "NodeNetworkDiscoveryCommand", "NodeNetworkJoinPreview", "NodeNetworkJoinResult", "NodeNetworkLeaveResult", "NodeNetworkMembersCommand", "NodeNetworkMembershipSnapshot", "NodeNetworkProfileCommand", "NodeNetworkProfileSnapshot", "NodeNetworkSnapshot", "NodeOperationSnapshot", "NodePeerProbeSnapshot", "NodePeerSnapshot", "NodePermissionSnapshot", "NodePreviewConfigurationCommand", "NodePreviewInvitationCommand", "NodePreviewJoinNetworkCommand", "NodePreviewPolicyCommand", "NodePreviewPolicyRollbackCommand", "NodePreviewTrafficPolicyCommand", "NodePreviewTrafficPolicyRollbackCommand", "NodeProbePeerCommand", "NodeProblem", "NodeProblemDetails", "NodePublishCoordinatorCandidateDeclarationCommand", "NodeRedeemInvitationCommand", "NodeRelayTrafficConnection", "NodeResidualCleanupResult", "NodeResubmitJoinRequestCommand", "NodeReviewJoinRequestCommand", "NodeRevokeAdminRecoveryCommand", "NodeRevokeInvitationCommand", "NodeRollbackConfigurationCommand", "NodeRollbackPolicyCommand", "NodeRollbackTrafficPolicyCommand", "NodeRotateNodeIdentityCommand", "NodeRoutingSummarySnapshot", "NodeRuntimeResidueSnapshot", "NodeSetLocalExitCapabilityCommand", "NodeSetNetworkRoleCommand", "NodeSetNodeDisplayNameCommand", "NodeSignedNetworkProfileSnapshot", "NodeSnapshot", "NodeSnapshotResponse", "NodeSourceReadFailure", "NodeSubmitAdminRecoveryCommand", "NodeSubmitJoinRequestCommand", "NodeTestTrafficPolicyCommand", "NodeTrafficConnection", "NodeTrafficSnapshot", "NodeUiAction", "NodeUiAudit", "NodeUiConfirmation", "NodeUiField", "NodeUiManifest", "NodeUiPage", "NodeUpdateCoordinatorCandidatesCommand", "NodeUpdateNetworkAllocationCommand", "NodeUpdateRoutingCommand", "NodeValidationIssue", "NodeWithdrawJoinRequestCommand", "OperationError", "OperationRecovery", "PermissionRule", "PolicyAffectedObject", "PolicyApplyResult", "PolicyCurrent", "PolicyDiffEntry", "PolicyHistoryEntry", "PolicyHistorySnapshot", "PolicyPrecedenceExplanation", "PolicyPreview", "PolicyRiskSummary", "PolicyRollbackResult", "PolicyRuleExplanation", "PolicySnapshot", "PolicyTestInput", "PolicyTestRequest", "PolicyTestResult", "PolicyValidationIssue", "PortRange", "ProjectedActivityEntry", "ProjectedNodeCommandResult", "ProjectedNodeEmbeddedServiceSnapshot", "ProjectedNodeEvent", "ProjectedNodeIdentitySnapshot", "ProjectedNodeInterfaceSnapshot", "ProjectedNodeNetworkJoinResult", "ProjectedNodeNetworkLeaveResult", "ProjectedNodeNetworkSnapshot", "ProjectedNodePeerSnapshot", "ProjectedNodeSnapshot", "RelayAuthorizationAuditSnapshot", "RelayAuthorizationDiagnostic", "RelayAuthorizationSourceDiagnostic", "RelayGovernanceAuditSnapshot", "RelayGovernanceEvent", "RelayHealthSnapshot", "RelayLimitPolicy", "RelayUsageSnapshot", "TopologyBoundary", "TopologyCluster", "TopologyConnection", "TopologyNode", "TopologyNodeNetwork", "TopologySnapshot", "TrafficDefaultPolicy", "TrafficFailureDecision", "TrafficFailurePolicy", "TrafficFlow", "TrafficMatch", "TrafficPolicy", "TrafficPolicyAffectedObject", "TrafficPolicyApplyResult", "TrafficPolicyCurrent", "TrafficPolicyDiffEntry", "TrafficPolicyDraft", "TrafficPolicyHistoryEntry", "TrafficPolicyHistorySnapshot", "TrafficPolicyPreview", "TrafficPolicyRollbackResult", "TrafficPolicyTestComparison", "TrafficPolicyTestDelta", "TrafficPolicyTestInput", "TrafficRoutingDefaultPolicyView", "TrafficRoutingHardConstraints", "TrafficRoutingHitSample", "TrafficRoutingMoveAction", "TrafficRoutingNavigation", "TrafficRoutingObservedHit", "TrafficRoutingPageModel", "TrafficRoutingRuleImpact", "TrafficRoutingRuleView", "TrafficRoutingTarget", "TrafficRoutingTargetRef", "TrafficRule", "TrafficRuleRisk", "TrafficSessionEvent", "TrafficSessionSnapshot", "TrafficSessionValidation", "TunCapabilities", "UiModeResolution", "ApplicationIdentity", "ExitContributionMemberScope", "ExitHealthTarget", "ExitSelectionMode", "ExitSelectionSource", "GroupDefinition", "GroupReferenceSource", "NetworkGroupEdit", "NodeApiEvent", "NodeApiObject", "NodeCommand", "NodeCommandOutcome", "NodeEventKind", "NodeMemberLifecycleBatchOutcome", "NodeNetworkScope", "NodeNetworkSelection", "NodeRoutingDefaultAction", "NodeRoutingTargetSnapshot", "NodeWsMessage", "PermissionCondition", "ProjectedNodeCommandOutcome", "ProjectedNodeEventKind", "SubjectSelector", "TrafficAction", "TrafficMatchRisk", "TrafficPolicyTestContextSource", "TrafficPolicyTestDecision", "TrafficRoutingObservation", "TrafficRoutingRuleActivityEffect", "TrafficRoutingRuleImpactView", "TrafficRoutingWorkflowState"
    };

    public enum AclAction {
        ALLOW("allow"),
        DENY("deny");

        private final String wireName;

        AclAction(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static AclAction fromWireName(String value) {
            for (AclAction candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown AclAction wire value: " + value);
        }
    }

    public enum ActivityCategory {
        USER_ACTIVITY("user_activity"),
        SYSTEM_EVENT("system_event"),
        SECURITY_EVENT("security_event"),
        OPERATION_FAILURE("operation_failure");

        private final String wireName;

        ActivityCategory(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ActivityCategory fromWireName(String value) {
            for (ActivityCategory candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ActivityCategory wire value: " + value);
        }
    }

    public enum ActivitySeverity {
        INFO("info"),
        NOTICE("notice"),
        WARNING("warning"),
        CRITICAL("critical");

        private final String wireName;

        ActivitySeverity(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ActivitySeverity fromWireName(String value) {
            for (ActivitySeverity candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ActivitySeverity wire value: " + value);
        }
    }

    public enum AdminRecoveryReason {
        LOST_CREDENTIALS("lost_credentials"),
        COMPROMISED_AUTHORITY("compromised_authority"),
        DISASTER_RECOVERY("disaster_recovery"),
        OTHER("other");

        private final String wireName;

        AdminRecoveryReason(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static AdminRecoveryReason fromWireName(String value) {
            for (AdminRecoveryReason candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown AdminRecoveryReason wire value: " + value);
        }
    }

    public enum AdminRecoveryState {
        PENDING("pending"),
        EXECUTED("executed"),
        REVOKED("revoked"),
        EXPIRED("expired");

        private final String wireName;

        AdminRecoveryState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static AdminRecoveryState fromWireName(String value) {
            for (AdminRecoveryState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown AdminRecoveryState wire value: " + value);
        }
    }

    public enum AuditOutcome {
        SUCCEEDED("succeeded"),
        FAILED("failed"),
        DENIED("denied");

        private final String wireName;

        AuditOutcome(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static AuditOutcome fromWireName(String value) {
            for (AuditOutcome candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown AuditOutcome wire value: " + value);
        }
    }

    public enum CapabilityKind {
        COORDINATOR("coordinator"),
        RELAY("relay"),
        EXIT("exit"),
        FILE("file");

        private final String wireName;

        CapabilityKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static CapabilityKind fromWireName(String value) {
            for (CapabilityKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown CapabilityKind wire value: " + value);
        }
    }

    public enum CapabilityState {
        DISABLED("disabled"),
        STARTING("starting"),
        ENABLED("enabled"),
        DEGRADED("degraded"),
        UNAVAILABLE("unavailable"),
        UNSUPPORTED("unsupported"),
        UNKNOWN("unknown");

        private final String wireName;

        CapabilityState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static CapabilityState fromWireName(String value) {
            for (CapabilityState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown CapabilityState wire value: " + value);
        }
    }

    public enum ConfigurationChangeAction {
        APPLY("apply"),
        ROLLBACK("rollback");

        private final String wireName;

        ConfigurationChangeAction(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ConfigurationChangeAction fromWireName(String value) {
            for (ConfigurationChangeAction candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ConfigurationChangeAction wire value: " + value);
        }
    }

    public enum ConfigurationImpact {
        IMMEDIATE("immediate"),
        RESTART_REQUIRED("restart_required");

        private final String wireName;

        ConfigurationImpact(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ConfigurationImpact fromWireName(String value) {
            for (ConfigurationImpact candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ConfigurationImpact wire value: " + value);
        }
    }

    public enum ConfigurationValidationCode {
        INVALID_TYPE("invalid_type"),
        MISSING_REQUIRED("missing_required"),
        UNKNOWN_NETWORK("unknown_network"),
        MISSING_NETWORK("missing_network"),
        INVALID_VALUE("invalid_value"),
        UNSUPPORTED("unsupported");

        private final String wireName;

        ConfigurationValidationCode(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ConfigurationValidationCode fromWireName(String value) {
            for (ConfigurationValidationCode candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ConfigurationValidationCode wire value: " + value);
        }
    }

    public enum ContributionKind {
        RELAY("relay"),
        EXIT("exit"),
        FILE("file");

        private final String wireName;

        ContributionKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ContributionKind fromWireName(String value) {
            for (ContributionKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ContributionKind wire value: " + value);
        }
    }

    public enum CoordinatorAuthority {
        FULL("full"),
        EMERGENCY("emergency");

        private final String wireName;

        CoordinatorAuthority(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static CoordinatorAuthority fromWireName(String value) {
            for (CoordinatorAuthority candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown CoordinatorAuthority wire value: " + value);
        }
    }

    public enum CoordinatorCandidateConfigState {
        MISSING("missing"),
        PENDING("pending"),
        CURRENT("current"),
        EXPIRED("expired");

        private final String wireName;

        CoordinatorCandidateConfigState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static CoordinatorCandidateConfigState fromWireName(String value) {
            for (CoordinatorCandidateConfigState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown CoordinatorCandidateConfigState wire value: " + value);
        }
    }

    public enum CoordinatorCandidateHealth {
        HEALTHY("healthy"),
        DEGRADED("degraded"),
        UNWILLING("unwilling"),
        STALE("stale"),
        MISSING("missing"),
        INELIGIBLE("ineligible");

        private final String wireName;

        CoordinatorCandidateHealth(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static CoordinatorCandidateHealth fromWireName(String value) {
            for (CoordinatorCandidateHealth candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown CoordinatorCandidateHealth wire value: " + value);
        }
    }

    public enum CoordinatorCandidateWillingness {
        WILLING("willing"),
        UNWILLING("unwilling");

        private final String wireName;

        CoordinatorCandidateWillingness(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static CoordinatorCandidateWillingness fromWireName(String value) {
            for (CoordinatorCandidateWillingness candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown CoordinatorCandidateWillingness wire value: " + value);
        }
    }

    public enum CoordinatorControlPlaneState {
        AVAILABLE("available"),
        ELECTION_IN_PROGRESS("election_in_progress"),
        QUORUM_UNAVAILABLE("quorum_unavailable"),
        NO_LEADER("no_leader"),
        CONFIGURATION_UNAVAILABLE("configuration_unavailable"),
        READ_ONLY("read_only");

        private final String wireName;

        CoordinatorControlPlaneState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static CoordinatorControlPlaneState fromWireName(String value) {
            for (CoordinatorControlPlaneState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown CoordinatorControlPlaneState wire value: " + value);
        }
    }

    public enum CoordinatorElectionStage {
        STARTED("started"),
        VOTING("voting"),
        COMMITTED("committed"),
        TIMED_OUT("timed_out"),
        REJECTED("rejected");

        private final String wireName;

        CoordinatorElectionStage(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static CoordinatorElectionStage fromWireName(String value) {
            for (CoordinatorElectionStage candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown CoordinatorElectionStage wire value: " + value);
        }
    }

    public enum CoordinatorEmergencyLeaderState {
        ACTIVE("active"),
        EXPIRED("expired");

        private final String wireName;

        CoordinatorEmergencyLeaderState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static CoordinatorEmergencyLeaderState fromWireName(String value) {
            for (CoordinatorEmergencyLeaderState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown CoordinatorEmergencyLeaderState wire value: " + value);
        }
    }

    public enum CoordinatorEmergencyState {
        NONE("none"),
        NO_CANDIDATES_CONFIGURED("no_candidates_configured"),
        CONFIGURATION_PENDING("configuration_pending"),
        CONFIGURATION_EXPIRED("configuration_expired"),
        ALL_CANDIDATES_UNAVAILABLE("all_candidates_unavailable");

        private final String wireName;

        CoordinatorEmergencyState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static CoordinatorEmergencyState fromWireName(String value) {
            for (CoordinatorEmergencyState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown CoordinatorEmergencyState wire value: " + value);
        }
    }

    public enum CoordinatorLeaseState {
        ACTIVE("active"),
        NO_TERM("no_term"),
        RENEWAL_DUE("renewal_due"),
        READ_ONLY("read_only");

        private final String wireName;

        CoordinatorLeaseState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static CoordinatorLeaseState fromWireName(String value) {
            for (CoordinatorLeaseState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown CoordinatorLeaseState wire value: " + value);
        }
    }

    public enum CoordinatorPhase {
        STABLE("stable"),
        ELECTION("election"),
        LEADER_ACK("leader_ack"),
        PARTITION("partition"),
        EMERGENCY_PROPOSAL("emergency_proposal"),
        EMERGENCY_LEADER("emergency_leader"),
        HANDOFF("handoff"),
        RECOVERY_REQUIRED("recovery_required");

        private final String wireName;

        CoordinatorPhase(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static CoordinatorPhase fromWireName(String value) {
            for (CoordinatorPhase candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown CoordinatorPhase wire value: " + value);
        }
    }

    public enum CoordinatorWriteKind {
        PUBLISH_OWN_TERM("publish_own_term"),
        SYNC_LAST_POLICY("sync_last_policy"),
        CONNECTION_COORDINATION("connection_coordination"),
        HEALTH_CHECK("health_check"),
        REJECT_STALE_STATE("reject_stale_state"),
        MEMBERSHIP("membership"),
        OWNERSHIP("ownership"),
        SECURITY_POLICY("security_policy"),
        TRAFFIC_POLICY("traffic_policy"),
        KEYS("keys"),
        CANDIDATE_SET("candidate_set"),
        AUDIT_DELETION("audit_deletion"),
        SELF_PROMOTION("self_promotion");

        private final String wireName;

        CoordinatorWriteKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static CoordinatorWriteKind fromWireName(String value) {
            for (CoordinatorWriteKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown CoordinatorWriteKind wire value: " + value);
        }
    }

    public enum DiscoveryTransport {
        QUIC("quic"),
        TCP("tcp"),
        WEBSOCKET("websocket"),
        LOCAL("local");

        private final String wireName;

        DiscoveryTransport(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static DiscoveryTransport fromWireName(String value) {
            for (DiscoveryTransport candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown DiscoveryTransport wire value: " + value);
        }
    }

    public enum DisplayEnvironment {
        LINUX_X11("linux_x11"),
        LINUX_WAYLAND("linux_wayland"),
        WINDOWS_DESKTOP("windows_desktop"),
        MACOS_DESKTOP("macos_desktop"),
        HEADLESS("headless");

        private final String wireName;

        DisplayEnvironment(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static DisplayEnvironment fromWireName(String value) {
            for (DisplayEnvironment candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown DisplayEnvironment wire value: " + value);
        }
    }

    public enum EffectiveAccessReason {
        ALLOWED("allowed"),
        CROSS_NETWORK_DENIED("cross_network_denied"),
        NETWORK_SCOPE_RESTRICTED("network_scope_restricted"),
        LOCAL_CONTRIBUTION_VETO("local_contribution_veto"),
        AUTHORIZATION_EXPIRED("authorization_expired"),
        AUTHORIZATION_REVOKED("authorization_revoked"),
        RECENT_REAUTHENTICATION_REQUIRED("recent_reauthentication_required"),
        EXPLICIT_DENY("explicit_deny"),
        ROLE_CEILING_EXCEEDED("role_ceiling_exceeded"),
        TEMPORARY_COORDINATOR_READ_ONLY("temporary_coordinator_read_only"),
        TEMPORARY_COORDINATOR_GOVERNANCE_FROZEN("temporary_coordinator_governance_frozen"),
        DEFAULT_DENIED("default_denied"),
        INVALID_POLICY("invalid_policy");

        private final String wireName;

        EffectiveAccessReason(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static EffectiveAccessReason fromWireName(String value) {
            for (EffectiveAccessReason candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown EffectiveAccessReason wire value: " + value);
        }
    }

    public enum EffectivePolicyLayer {
        LOCAL("local"),
        NETWORK("network"),
        REQUEST("request");

        private final String wireName;

        EffectivePolicyLayer(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static EffectivePolicyLayer fromWireName(String value) {
            for (EffectivePolicyLayer candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown EffectivePolicyLayer wire value: " + value);
        }
    }

    public enum ExitAvailabilitySource {
        NOT_OBSERVED("not_observed"),
        LOCAL_RUNTIME("local_runtime"),
        COORDINATOR_HEALTH("coordinator_health"),
        REMOTE_PEER_REPORT("remote_peer_report");

        private final String wireName;

        ExitAvailabilitySource(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitAvailabilitySource fromWireName(String value) {
            for (ExitAvailabilitySource candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitAvailabilitySource wire value: " + value);
        }
    }

    public enum ExitAvailabilityState {
        UNKNOWN("unknown"),
        AVAILABLE("available"),
        DEGRADED("degraded"),
        UNAVAILABLE("unavailable");

        private final String wireName;

        ExitAvailabilityState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitAvailabilityState fromWireName(String value) {
            for (ExitAvailabilityState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitAvailabilityState wire value: " + value);
        }
    }

    public enum ExitContributionMode {
        AUTONOMOUS("autonomous"),
        REQUIRED_ON_JOIN("required_on_join"),
        DISABLED("disabled"),
        APPROVAL_REQUIRED("approval_required");

        private final String wireName;

        ExitContributionMode(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitContributionMode fromWireName(String value) {
            for (ExitContributionMode candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitContributionMode wire value: " + value);
        }
    }

    public enum ExitContributionObligation {
        REQUIRED("required"),
        NOT_REQUIRED("not_required");

        private final String wireName;

        ExitContributionObligation(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitContributionObligation fromWireName(String value) {
            for (ExitContributionObligation candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitContributionObligation wire value: " + value);
        }
    }

    public enum ExitContributionQuotaPeriod {
        DAILY("daily"),
        WEEKLY("weekly");

        private final String wireName;

        ExitContributionQuotaPeriod(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitContributionQuotaPeriod fromWireName(String value) {
            for (ExitContributionQuotaPeriod candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitContributionQuotaPeriod wire value: " + value);
        }
    }

    public enum ExitContributionScope {
        NOT_APPLICABLE("not_applicable"),
        JOINING_MEMBERS("joining_members"),
        ALL_MEMBERS("all_members");

        private final String wireName;

        ExitContributionScope(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitContributionScope fromWireName(String value) {
            for (ExitContributionScope candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitContributionScope wire value: " + value);
        }
    }

    public enum ExitHealthEvidenceState {
        PASSED("passed"),
        DEGRADED("degraded"),
        FAILED("failed"),
        UNSUPPORTED("unsupported"),
        NOT_TESTED("not_tested"),
        UNKNOWN("unknown");

        private final String wireName;

        ExitHealthEvidenceState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitHealthEvidenceState fromWireName(String value) {
            for (ExitHealthEvidenceState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitHealthEvidenceState wire value: " + value);
        }
    }

    public enum ExitHealthLayer {
        PROCESS("process"),
        LISTENING("listening"),
        NETWORK("network"),
        DNS("dns"),
        INTERNET_REACHABILITY("internet_reachability");

        private final String wireName;

        ExitHealthLayer(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitHealthLayer fromWireName(String value) {
            for (ExitHealthLayer candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitHealthLayer wire value: " + value);
        }
    }

    public enum ExitHealthProtocol {
        DNS("dns"),
        TCP("tcp"),
        UDP("udp"),
        QUIC("quic"),
        IPV4("ipv4"),
        IPV6("ipv6");

        private final String wireName;

        ExitHealthProtocol(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitHealthProtocol fromWireName(String value) {
            for (ExitHealthProtocol candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitHealthProtocol wire value: " + value);
        }
    }

    public enum ExitHealthRetestPhase {
        IDLE("idle"),
        REQUESTED("requested"),
        RUNNING("running"),
        CANCELLED("cancelled"),
        COMPLETED("completed"),
        FAILED("failed");

        private final String wireName;

        ExitHealthRetestPhase(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitHealthRetestPhase fromWireName(String value) {
            for (ExitHealthRetestPhase candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitHealthRetestPhase wire value: " + value);
        }
    }

    public enum ExitHealthSource {
        LOCAL_PROCESS("local_process"),
        LOCAL_SOCKET("local_socket"),
        LOCAL_NETWORK("local_network"),
        LOCAL_DNS("local_dns"),
        CONTROLLED_PROBE("controlled_probe"),
        COORDINATOR_HEALTH("coordinator_health"),
        REMOTE_PEER_REPORT("remote_peer_report");

        private final String wireName;

        ExitHealthSource(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitHealthSource fromWireName(String value) {
            for (ExitHealthSource candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitHealthSource wire value: " + value);
        }
    }

    public enum ExitHealthState {
        UNKNOWN("unknown"),
        AVAILABLE("available"),
        DEGRADED("degraded"),
        UNAVAILABLE("unavailable");

        private final String wireName;

        ExitHealthState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitHealthState fromWireName(String value) {
            for (ExitHealthState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitHealthState wire value: " + value);
        }
    }

    public enum ExitNodePlatform {
        LINUX("linux"),
        WINDOWS("windows"),
        MACOS("macos"),
        OTHER("other");

        private final String wireName;

        ExitNodePlatform(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitNodePlatform fromWireName(String value) {
            for (ExitNodePlatform candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitNodePlatform wire value: " + value);
        }
    }

    public enum ExitNodeUnsupportedReason {
        PLATFORM_NOT_LINUX("platform_not_linux"),
        PRIVILEGES_REQUIRED("privileges_required"),
        ROUTING_TOOL_UNAVAILABLE("routing_tool_unavailable"),
        IPTABLES_UNAVAILABLE("iptables_unavailable"),
        IPV4_FORWARDING_UNAVAILABLE("ipv4_forwarding_unavailable");

        private final String wireName;

        ExitNodeUnsupportedReason(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitNodeUnsupportedReason fromWireName(String value) {
            for (ExitNodeUnsupportedReason candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitNodeUnsupportedReason wire value: " + value);
        }
    }

    public enum ExitSessionTransitionPolicy {
        MIGRATE("migrate"),
        TERMINATE("terminate"),
        FAIL_CLOSED("fail_closed");

        private final String wireName;

        ExitSessionTransitionPolicy(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ExitSessionTransitionPolicy fromWireName(String value) {
            for (ExitSessionTransitionPolicy candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ExitSessionTransitionPolicy wire value: " + value);
        }
    }

    public enum FieldVisibility {
        PUBLIC("public"),
        NETWORK("network"),
        ADMINISTRATORS("administrators"),
        OWNER_ONLY("owner_only");

        private final String wireName;

        FieldVisibility(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static FieldVisibility fromWireName(String value) {
            for (FieldVisibility candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown FieldVisibility wire value: " + value);
        }
    }

    public enum GroupKind {
        MANUAL("manual"),
        DYNAMIC("dynamic"),
        NESTED("nested");

        private final String wireName;

        GroupKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static GroupKind fromWireName(String value) {
            for (GroupKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown GroupKind wire value: " + value);
        }
    }

    public enum InvitationState {
        ACTIVE("active"),
        EXHAUSTED("exhausted"),
        EXPIRED("expired"),
        REVOKED("revoked");

        private final String wireName;

        InvitationState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static InvitationState fromWireName(String value) {
            for (InvitationState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown InvitationState wire value: " + value);
        }
    }

    public enum JoinRequestReasonVisibility {
        OWNERS_AND_ADMINISTRATORS("owners_and_administrators");

        private final String wireName;

        JoinRequestReasonVisibility(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static JoinRequestReasonVisibility fromWireName(String value) {
            for (JoinRequestReasonVisibility candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown JoinRequestReasonVisibility wire value: " + value);
        }
    }

    public enum JoinRequestReviewAction {
        APPROVE("approve"),
        REJECT("reject"),
        REQUEST_INFORMATION("request_information");

        private final String wireName;

        JoinRequestReviewAction(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static JoinRequestReviewAction fromWireName(String value) {
            for (JoinRequestReviewAction candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown JoinRequestReviewAction wire value: " + value);
        }
    }

    public enum JoinRequestState {
        PENDING("pending"),
        NEEDS_INFORMATION("needs_information"),
        APPROVED("approved"),
        REJECTED("rejected"),
        WITHDRAWN("withdrawn"),
        EXPIRED("expired");

        private final String wireName;

        JoinRequestState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static JoinRequestState fromWireName(String value) {
            for (JoinRequestState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown JoinRequestState wire value: " + value);
        }
    }

    public enum LeakDetectionDnsMode {
        SYSTEM_RESOLVER("system_resolver"),
        DOH("doh"),
        DOT("dot"),
        NETWORK_SPECIFIED("network_specified"),
        UNMANAGED("unmanaged");

        private final String wireName;

        LeakDetectionDnsMode(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static LeakDetectionDnsMode fromWireName(String value) {
            for (LeakDetectionDnsMode candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown LeakDetectionDnsMode wire value: " + value);
        }
    }

    public enum LeakDetectionEvidenceState {
        PASSED("passed"),
        FAILED("failed"),
        UNSUPPORTED("unsupported"),
        NOT_TESTED("not_tested");

        private final String wireName;

        LeakDetectionEvidenceState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static LeakDetectionEvidenceState fromWireName(String value) {
            for (LeakDetectionEvidenceState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown LeakDetectionEvidenceState wire value: " + value);
        }
    }

    public enum LeakDetectionIsolationAction {
        BLOCKED_UNAVAILABLE_IPV4("blocked_unavailable_ipv4"),
        BLOCKED_UNAVAILABLE_IPV6("blocked_unavailable_ipv6"),
        FAIL_CLOSED_AFFECTED_TRAFFIC("fail_closed_affected_traffic"),
        RETAINED_PROTECTED_ROUTE("retained_protected_route");

        private final String wireName;

        LeakDetectionIsolationAction(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static LeakDetectionIsolationAction fromWireName(String value) {
            for (LeakDetectionIsolationAction candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown LeakDetectionIsolationAction wire value: " + value);
        }
    }

    public enum LeakDetectionPlatform {
        LINUX("linux"),
        WINDOWS("windows"),
        MACOS("macos"),
        OTHER("other");

        private final String wireName;

        LeakDetectionPlatform(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static LeakDetectionPlatform fromWireName(String value) {
            for (LeakDetectionPlatform candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown LeakDetectionPlatform wire value: " + value);
        }
    }

    public enum LeakDetectionProtocol {
        DNS("dns"),
        IPV4("ipv4"),
        IPV6("ipv6");

        private final String wireName;

        LeakDetectionProtocol(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static LeakDetectionProtocol fromWireName(String value) {
            for (LeakDetectionProtocol candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown LeakDetectionProtocol wire value: " + value);
        }
    }

    public enum LeakDetectionSource {
        SYSTEM_RESOLVER("system_resolver"),
        MANAGED_DOH("managed_doh"),
        LOCAL_ROUTING_TABLE("local_routing_table"),
        LINK_CAPABILITY("link_capability"),
        CONTROLLED_PROBE("controlled_probe"),
        EXTERNAL_REACHABILITY_PROBE("external_reachability_probe"),
        APPLICATION_BEHAVIOR_PROBE("application_behavior_probe");

        private final String wireName;

        LeakDetectionSource(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static LeakDetectionSource fromWireName(String value) {
            for (LeakDetectionSource candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown LeakDetectionSource wire value: " + value);
        }
    }

    public enum LeakDetectionState {
        LEAK_FREE("leak_free"),
        ISOLATED("isolated"),
        LEAK_DETECTED("leak_detected"),
        INSUFFICIENT_EVIDENCE("insufficient_evidence");

        private final String wireName;

        LeakDetectionState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static LeakDetectionState fromWireName(String value) {
            for (LeakDetectionState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown LeakDetectionState wire value: " + value);
        }
    }

    public enum LeakDetectionTarget {
        DNS_RESOLVER("dns_resolver"),
        BROWSER_APPLICATION_DNS("browser_application_dns"),
        IPV4_CARRIER("ipv4_carrier"),
        IPV4_SOURCE_ADDRESS("ipv4_source_address"),
        IPV4_DEFAULT_ROUTE("ipv4_default_route"),
        IPV4_CONTROLLED_LEAK_SERVICE("ipv4_controlled_leak_service"),
        IPV4_EXTERNAL_TARGET("ipv4_external_target"),
        IPV6_CARRIER("ipv6_carrier"),
        IPV6_SOURCE_ADDRESS("ipv6_source_address"),
        IPV6_DEFAULT_ROUTE("ipv6_default_route"),
        IPV6_CONTROLLED_LEAK_SERVICE("ipv6_controlled_leak_service"),
        IPV6_EXTERNAL_TARGET("ipv6_external_target");

        private final String wireName;

        LeakDetectionTarget(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static LeakDetectionTarget fromWireName(String value) {
            for (LeakDetectionTarget candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown LeakDetectionTarget wire value: " + value);
        }
    }

    public enum LocalExitCapabilityStage {
        DISABLED("disabled"),
        WAITING_FOR_NETWORK_AUTHORIZATION("waiting_for_network_authorization"),
        LISTENING("listening"),
        HEALTH_CHECKING("health_checking"),
        ENABLED("enabled"),
        DRAINING("draining"),
        CLEANING("cleaning"),
        FAILED("failed");

        private final String wireName;

        LocalExitCapabilityStage(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static LocalExitCapabilityStage fromWireName(String value) {
            for (LocalExitCapabilityStage candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown LocalExitCapabilityStage wire value: " + value);
        }
    }

    public enum MemberLifecycleAction {
        INVITE("invite"),
        APPROVE("approve"),
        REJECT("reject"),
        SUSPEND("suspend"),
        RESUME("resume"),
        EXIT("exit"),
        REMOVE("remove"),
        UNDO_REMOVE("undo_remove");

        private final String wireName;

        MemberLifecycleAction(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static MemberLifecycleAction fromWireName(String value) {
            for (MemberLifecycleAction candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown MemberLifecycleAction wire value: " + value);
        }
    }

    public enum MemberLifecycleStatus {
        INVITED("invited"),
        PENDING_APPROVAL("pending_approval"),
        APPROVED("approved"),
        ACTIVE("active"),
        DEGRADED("degraded"),
        SUSPENDED("suspended"),
        EXITED("exited"),
        REMOVED("removed"),
        EXPIRED("expired"),
        REJECTED("rejected");

        private final String wireName;

        MemberLifecycleStatus(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static MemberLifecycleStatus fromWireName(String value) {
            for (MemberLifecycleStatus candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown MemberLifecycleStatus wire value: " + value);
        }
    }

    public enum MembershipRole {
        OWNER("owner"),
        ADMINISTRATOR("administrator"),
        MEMBER("member");

        private final String wireName;

        MembershipRole(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static MembershipRole fromWireName(String value) {
            for (MembershipRole candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown MembershipRole wire value: " + value);
        }
    }

    public enum MembershipState {
        DISCOVERED("discovered"),
        APPLYING("applying"),
        PENDING_APPROVAL("pending_approval"),
        ACCEPTED("accepted"),
        KEY_READY("key_ready"),
        CONNECTING("connecting"),
        ACTIVE("active"),
        DEGRADED("degraded"),
        LEAVING("leaving"),
        LEFT("left"),
        REJECTED("rejected"),
        SUSPENDED("suspended"),
        CANCELLED("cancelled");

        private final String wireName;

        MembershipState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static MembershipState fromWireName(String value) {
            for (MembershipState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown MembershipState wire value: " + value);
        }
    }

    public enum NetworkJoinMode {
        OPEN("open"),
        APPROVAL_REQUIRED("approval_required"),
        INVITE_ONLY("invite_only");

        private final String wireName;

        NetworkJoinMode(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NetworkJoinMode fromWireName(String value) {
            for (NetworkJoinMode candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NetworkJoinMode wire value: " + value);
        }
    }

    public enum NetworkMemberGroup {
        OWNER("owner"),
        ADMINISTRATOR("administrator"),
        MEMBER("member");

        private final String wireName;

        NetworkMemberGroup(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NetworkMemberGroup fromWireName(String value) {
            for (NetworkMemberGroup candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NetworkMemberGroup wire value: " + value);
        }
    }

    public enum NetworkMemberObservationSource {
        LIVE_SESSION("live_session"),
        DISCONNECT_OBSERVED("disconnect_observed"),
        NOT_OBSERVED("not_observed");

        private final String wireName;

        NetworkMemberObservationSource(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NetworkMemberObservationSource fromWireName(String value) {
            for (NetworkMemberObservationSource candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NetworkMemberObservationSource wire value: " + value);
        }
    }

    public enum NetworkMemberOnlineState {
        ONLINE("online"),
        OFFLINE("offline"),
        UNKNOWN("unknown");

        private final String wireName;

        NetworkMemberOnlineState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NetworkMemberOnlineState fromWireName(String value) {
            for (NetworkMemberOnlineState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NetworkMemberOnlineState wire value: " + value);
        }
    }

    public enum NetworkMemberStatus {
        PENDING("pending"),
        APPROVED("approved"),
        ACTIVE("active"),
        DEGRADED("degraded"),
        SUSPENDED("suspended"),
        EXITED("exited"),
        REMOVED("removed"),
        EXPIRED("expired");

        private final String wireName;

        NetworkMemberStatus(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NetworkMemberStatus fromWireName(String value) {
            for (NetworkMemberStatus candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NetworkMemberStatus wire value: " + value);
        }
    }

    public enum NetworkMode {
        IPV4_ONLY("ipv4_only"),
        IPV6_ONLY("ipv6_only"),
        DUAL_STACK("dual_stack");

        private final String wireName;

        NetworkMode(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NetworkMode fromWireName(String value) {
            for (NetworkMode candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NetworkMode wire value: " + value);
        }
    }

    public enum NetworkProfileWarningCode {
        UNSIGNED_LEGACY("unsigned_legacy"),
        PROFILE_EXPIRED("profile_expired"),
        REVISION_CONFLICT("revision_conflict"),
        CAPABILITY_NOT_OBSERVED("capability_not_observed"),
        CAPABILITY_UNDECLARED("capability_undeclared");

        private final String wireName;

        NetworkProfileWarningCode(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NetworkProfileWarningCode fromWireName(String value) {
            for (NetworkProfileWarningCode candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NetworkProfileWarningCode wire value: " + value);
        }
    }

    public enum NetworkRole {
        OWNER("owner"),
        ADMINISTRATOR("administrator"),
        MEMBER("member"),
        TEMPORARY_COORDINATOR("temporary_coordinator");

        private final String wireName;

        NetworkRole(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NetworkRole fromWireName(String value) {
            for (NetworkRole candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NetworkRole wire value: " + value);
        }
    }

    public enum NetworkVisibility {
        PUBLIC("public"),
        UNLISTED("unlisted"),
        PRIVATE("private");

        private final String wireName;

        NetworkVisibility(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NetworkVisibility fromWireName(String value) {
            for (NetworkVisibility candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NetworkVisibility wire value: " + value);
        }
    }

    public enum NodeAccessModel {
        TRUSTED_CONTROL_PLANE("trusted_control_plane");

        private final String wireName;

        NodeAccessModel(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeAccessModel fromWireName(String value) {
            for (NodeAccessModel candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeAccessModel wire value: " + value);
        }
    }

    public enum NodeCleanupFailureReason {
        STILL_RUNNING("still_running"),
        OWNER_UNAVAILABLE("owner_unavailable"),
        TIMED_OUT("timed_out"),
        INCOMPLETE("incomplete"),
        UNKNOWN("unknown");

        private final String wireName;

        NodeCleanupFailureReason(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeCleanupFailureReason fromWireName(String value) {
            for (NodeCleanupFailureReason candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeCleanupFailureReason wire value: " + value);
        }
    }

    public enum NodeCleanupStepStatus {
        REMOVED("removed"),
        NOT_OWNED("not_owned"),
        DEFERRED("deferred"),
        FAILED("failed"),
        UNKNOWN("unknown");

        private final String wireName;

        NodeCleanupStepStatus(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeCleanupStepStatus fromWireName(String value) {
            for (NodeCleanupStepStatus candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeCleanupStepStatus wire value: " + value);
        }
    }

    public enum NodeCommandKind {
        ACKNOWLEDGE_MEMBERSHIP_POLICY("acknowledge_membership_policy"),
        APPLY_CONFIGURATION("apply_configuration"),
        APPLY_NETWORK_GROUPS("apply_network_groups"),
        APPLY_POLICY("apply_policy"),
        APPLY_TRAFFIC_POLICY("apply_traffic_policy"),
        BAN_CLIENT("ban_client"),
        BATCH_REVIEW_JOIN_REQUESTS("batch_review_join_requests"),
        CHANGE_MEMBER_LIFECYCLE("change_member_lifecycle"),
        CHANGE_MEMBER_LIFECYCLE_BATCH("change_member_lifecycle_batch"),
        CLEANUP_NODE_RESIDUALS("cleanup_node_residuals"),
        CREATE_INVITATION("create_invitation"),
        CREATE_NETWORK("create_network"),
        EXECUTE_ADMIN_RECOVERY("execute_admin_recovery"),
        GET_ADMIN_RECOVERY_STATUS("get_admin_recovery_status"),
        GET_BLACKLIST("get_blacklist"),
        GET_CONFIGURATION("get_configuration"),
        GET_CONFIGURATION_HISTORY("get_configuration_history"),
        GET_COORDINATOR_CANDIDATES("get_coordinator_candidates"),
        GET_INVITATION_STATUS("get_invitation_status"),
        GET_NETWORK_ALLOCATION("get_network_allocation"),
        GET_NODE_DIAGNOSTICS("get_node_diagnostics"),
        GET_POLICY("get_policy"),
        GET_POLICY_HISTORY("get_policy_history"),
        GET_SNAPSHOT("get_snapshot"),
        GET_TRAFFIC_POLICY("get_traffic_policy"),
        GET_TRAFFIC_POLICY_HISTORY("get_traffic_policy_history"),
        GET_UI_MANIFEST("get_ui_manifest"),
        JOIN_NETWORK("join_network"),
        LEAVE_NETWORK("leave_network"),
        LIST_ADMIN_RECOVERIES("list_admin_recoveries"),
        LIST_INVITATIONS("list_invitations"),
        LIST_JOIN_REQUESTS("list_join_requests"),
        LIST_NETWORK_GROUPS("list_network_groups"),
        LIST_NETWORK_MEMBERS("list_network_members"),
        PREVIEW_CONFIGURATION("preview_configuration"),
        PREVIEW_INVITATION("preview_invitation"),
        PREVIEW_JOIN_NETWORK("preview_join_network"),
        PREVIEW_MEMBER_REMOVAL("preview_member_removal"),
        PREVIEW_NETWORK_GROUPS("preview_network_groups"),
        PREVIEW_NETWORK_PROFILE("preview_network_profile"),
        PREVIEW_POLICY("preview_policy"),
        PREVIEW_POLICY_ROLLBACK("preview_policy_rollback"),
        PREVIEW_TRAFFIC_POLICY("preview_traffic_policy"),
        PREVIEW_TRAFFIC_POLICY_ROLLBACK("preview_traffic_policy_rollback"),
        PROBE_PEER("probe_peer"),
        PUBLISH_COORDINATOR_CANDIDATE_DECLARATION("publish_coordinator_candidate_declaration"),
        PUBLISH_NETWORK_DISCOVERY("publish_network_discovery"),
        REBUILD_TUN("rebuild_tun"),
        REDEEM_INVITATION("redeem_invitation"),
        REFRESH_DISCOVERY_INDEX("refresh_discovery_index"),
        RESTART_NETWORKS("restart_networks"),
        RESTART_NODE("restart_node"),
        RESUBMIT_JOIN_REQUEST("resubmit_join_request"),
        RETRY_DISCOVERY_INDEX("retry_discovery_index"),
        REVIEW_JOIN_REQUEST("review_join_request"),
        REVOKE_ADMIN_RECOVERY("revoke_admin_recovery"),
        REVOKE_INVITATION("revoke_invitation"),
        ROLLBACK_CONFIGURATION("rollback_configuration"),
        ROLLBACK_POLICY("rollback_policy"),
        ROLLBACK_TRAFFIC_POLICY("rollback_traffic_policy"),
        ROTATE_NODE_IDENTITY("rotate_node_identity"),
        SET_LOCAL_EXIT_CAPABILITY("set_local_exit_capability"),
        SET_NETWORK_ROLE("set_network_role"),
        SET_NODE_DISPLAY_NAME("set_node_display_name"),
        SHUTDOWN("shutdown"),
        START_NETWORKS("start_networks"),
        START_NODE("start_node"),
        STOP_NETWORKS("stop_networks"),
        STOP_NODE("stop_node"),
        SUBMIT_ADMIN_RECOVERY("submit_admin_recovery"),
        SUBMIT_JOIN_REQUEST("submit_join_request"),
        TEST_POLICY("test_policy"),
        TEST_TRAFFIC_POLICY("test_traffic_policy"),
        UNBAN_CLIENT("unban_client"),
        UNPUBLISH_NETWORK_DISCOVERY("unpublish_network_discovery"),
        UPDATE_COORDINATOR_CANDIDATES("update_coordinator_candidates"),
        UPDATE_NETWORK_ALLOCATION("update_network_allocation"),
        UPDATE_NETWORK_DISCOVERY("update_network_discovery"),
        UPDATE_NETWORK_PROFILE("update_network_profile"),
        UPDATE_ROUTING("update_routing"),
        WITHDRAW_JOIN_REQUEST("withdraw_join_request");

        private final String wireName;

        NodeCommandKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeCommandKind fromWireName(String value) {
            for (NodeCommandKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeCommandKind wire value: " + value);
        }
    }

    public enum NodeCommandWarning {
        ACTIVITY_NOT_SAVED("activity_not_saved");

        private final String wireName;

        NodeCommandWarning(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeCommandWarning fromWireName(String value) {
            for (NodeCommandWarning candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeCommandWarning wire value: " + value);
        }
    }

    public enum NodeControlHealth {
        UNKNOWN("unknown"),
        AVAILABLE("available"),
        UNAVAILABLE("unavailable");

        private final String wireName;

        NodeControlHealth(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeControlHealth fromWireName(String value) {
            for (NodeControlHealth candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeControlHealth wire value: " + value);
        }
    }

    public enum NodeDiagnosticLayer {
        NETWORK("network"),
        DNS("dns"),
        TUN("tun"),
        COORDINATOR("coordinator"),
        RELAY("relay"),
        EXIT("exit");

        private final String wireName;

        NodeDiagnosticLayer(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeDiagnosticLayer fromWireName(String value) {
            for (NodeDiagnosticLayer candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeDiagnosticLayer wire value: " + value);
        }
    }

    public enum NodeDiagnosticState {
        NOT_TESTED("not_tested"),
        PASSED("passed"),
        FAILED("failed"),
        UNSUPPORTED("unsupported"),
        NO_PERMISSION("no_permission");

        private final String wireName;

        NodeDiagnosticState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeDiagnosticState fromWireName(String value) {
            for (NodeDiagnosticState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeDiagnosticState wire value: " + value);
        }
    }

    public enum NodeDiscoveryIndexErrorCategory {
        OFFLINE("offline"),
        TIMEOUT("timeout"),
        TLS("tls"),
        SIGNATURE("signature"),
        PARTIAL_CORRUPTION("partial_corruption"),
        INCOMPATIBLE_VERSION("incompatible_version"),
        UNSUPPORTED("unsupported"),
        REJECTED("rejected"),
        INVALID_RESPONSE("invalid_response"),
        STORAGE("storage"),
        SERVER("server"),
        CANCELLED("cancelled");

        private final String wireName;

        NodeDiscoveryIndexErrorCategory(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeDiscoveryIndexErrorCategory fromWireName(String value) {
            for (NodeDiscoveryIndexErrorCategory candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeDiscoveryIndexErrorCategory wire value: " + value);
        }
    }

    public enum NodeDiscoveryIndexSource {
        NONE("none"),
        CACHE("cache"),
        NETWORK("network"),
        JOIN("join");

        private final String wireName;

        NodeDiscoveryIndexSource(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeDiscoveryIndexSource fromWireName(String value) {
            for (NodeDiscoveryIndexSource candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeDiscoveryIndexSource wire value: " + value);
        }
    }

    public enum NodeDiscoveryIndexState {
        IDLE("idle"),
        PENDING("pending"),
        READY("ready"),
        DEGRADED("degraded"),
        FAILED("failed"),
        UNSUPPORTED("unsupported");

        private final String wireName;

        NodeDiscoveryIndexState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeDiscoveryIndexState fromWireName(String value) {
            for (NodeDiscoveryIndexState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeDiscoveryIndexState wire value: " + value);
        }
    }

    public enum NodeEmbeddedServiceStatus {
        STARTING("starting"),
        RUNNING("running"),
        STOPPING("stopping"),
        STOPPED("stopped"),
        FAILED("failed");

        private final String wireName;

        NodeEmbeddedServiceStatus(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeEmbeddedServiceStatus fromWireName(String value) {
            for (NodeEmbeddedServiceStatus candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeEmbeddedServiceStatus wire value: " + value);
        }
    }

    public enum NodeErrorCategory {
        AUTHENTICATION("authentication"),
        AUTHORIZATION("authorization"),
        VALIDATION("validation"),
        STATE("state"),
        CAPABILITY("capability"),
        DEPENDENCY("dependency"),
        INTERNAL("internal");

        private final String wireName;

        NodeErrorCategory(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeErrorCategory fromWireName(String value) {
            for (NodeErrorCategory candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeErrorCategory wire value: " + value);
        }
    }

    public enum NodeEventReplayReason {
        CURSOR_AHEAD("cursor_ahead"),
        HISTORY_GAP("history_gap"),
        SNAPSHOT_ROLLED_BACK("snapshot_rolled_back"),
        LAGGED("lagged"),
        REVISION_GAP("revision_gap");

        private final String wireName;

        NodeEventReplayReason(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeEventReplayReason fromWireName(String value) {
            for (NodeEventReplayReason candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeEventReplayReason wire value: " + value);
        }
    }

    public enum NodeHttpErrorCode {
        SCHEMA_VERSION_MISMATCH("schema_version_mismatch"),
        INVALID_REQUEST("invalid_request"),
        PAYLOAD_TOO_LARGE("payload_too_large"),
        RATE_LIMITED("rate_limited"),
        NOT_FOUND("not_found"),
        AUTHENTICATION_REQUIRED("authentication_required"),
        PERMISSION_DENIED("permission_denied"),
        OPERATION_CONFLICT("operation_conflict"),
        OPERATION_CANCELLED("operation_cancelled"),
        OPERATION_TIMED_OUT("operation_timed_out"),
        RESYNC_REQUIRED("resync_required"),
        CAPABILITY_UNAVAILABLE("capability_unavailable"),
        DEPENDENCY_UNAVAILABLE("dependency_unavailable"),
        BACKEND_REJECTED("backend_rejected"),
        BACKEND_UNAVAILABLE("backend_unavailable"),
        CONTRACT_VIOLATION("contract_violation"),
        INTERNAL("internal");

        private final String wireName;

        NodeHttpErrorCode(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeHttpErrorCode fromWireName(String value) {
            for (NodeHttpErrorCode candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeHttpErrorCode wire value: " + value);
        }
    }

    public enum NodeInterfaceKind {
        LOOPBACK("loopback"),
        PHYSICAL("physical"),
        VIRTUAL("virtual"),
        TUN("tun"),
        UNKNOWN("unknown");

        private final String wireName;

        NodeInterfaceKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeInterfaceKind fromWireName(String value) {
            for (NodeInterfaceKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeInterfaceKind wire value: " + value);
        }
    }

    public enum NodeInterfaceOwnership {
        SYSTEM("system"),
        PRODUCT("product"),
        UNKNOWN("unknown");

        private final String wireName;

        NodeInterfaceOwnership(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeInterfaceOwnership fromWireName(String value) {
            for (NodeInterfaceOwnership candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeInterfaceOwnership wire value: " + value);
        }
    }

    public enum NodeInterfaceStatus {
        UP("up"),
        DOWN("down"),
        UNKNOWN("unknown");

        private final String wireName;

        NodeInterfaceStatus(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeInterfaceStatus fromWireName(String value) {
            for (NodeInterfaceStatus candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeInterfaceStatus wire value: " + value);
        }
    }

    public enum NodeLogLevel {
        TRACE("trace"),
        DEBUG("debug"),
        INFO("info"),
        WARN("warn"),
        ERROR("error");

        private final String wireName;

        NodeLogLevel(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeLogLevel fromWireName(String value) {
            for (NodeLogLevel candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeLogLevel wire value: " + value);
        }
    }

    public enum NodeNatType {
        OPEN("open"),
        FULL_CONE("full_cone"),
        RESTRICTED("restricted"),
        PORT_RESTRICTED("port_restricted"),
        SYMMETRIC("symmetric"),
        UNKNOWN("unknown");

        private final String wireName;

        NodeNatType(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeNatType fromWireName(String value) {
            for (NodeNatType candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeNatType wire value: " + value);
        }
    }

    public enum NodeNetworkCreationNextStep {
        INVITE_MEMBERS("invite_members"),
        CONFIGURE_POLICY("configure_policy"),
        CONTRIBUTE_CAPABILITIES("contribute_capabilities");

        private final String wireName;

        NodeNetworkCreationNextStep(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeNetworkCreationNextStep fromWireName(String value) {
            for (NodeNetworkCreationNextStep candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeNetworkCreationNextStep wire value: " + value);
        }
    }

    public enum NodeNetworkRole {
        MEMBER("member"),
        DISCOVERY("discovery"),
        RELAY("relay"),
        EXIT_NODE("exit_node");

        private final String wireName;

        NodeNetworkRole(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeNetworkRole fromWireName(String value) {
            for (NodeNetworkRole candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeNetworkRole wire value: " + value);
        }
    }

    public enum NodeNetworkStatus {
        OFFLINE("offline"),
        CONNECTING("connecting"),
        ONLINE("online"),
        DEGRADED("degraded"),
        STOPPING("stopping"),
        FAILED("failed");

        private final String wireName;

        NodeNetworkStatus(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeNetworkStatus fromWireName(String value) {
            for (NodeNetworkStatus candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeNetworkStatus wire value: " + value);
        }
    }

    public enum NodePermission {
        VIEW_STATE("view_state"),
        MANAGE_NETWORKS("manage_networks"),
        CHANGE_ROUTING("change_routing"),
        MANAGE_ROLES("manage_roles"),
        PROBE_PEERS("probe_peers"),
        STOP_NODE("stop_node"),
        VIEW_LOGS("view_logs");

        private final String wireName;

        NodePermission(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodePermission fromWireName(String value) {
            for (NodePermission candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodePermission wire value: " + value);
        }
    }

    public enum NodePhase {
        STOPPED("stopped"),
        STARTING("starting"),
        RUNNING("running"),
        STOPPING("stopping"),
        FAILED("failed");

        private final String wireName;

        NodePhase(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodePhase fromWireName(String value) {
            for (NodePhase candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodePhase wire value: " + value);
        }
    }

    public enum NodeProblemCode {
        AUTHENTICATION_REQUIRED("authentication_required"),
        INVALID_REQUEST("invalid_request"),
        NOT_FOUND("not_found"),
        CONFLICT("conflict"),
        UNAVAILABLE("unavailable"),
        PERMISSION_DENIED("permission_denied"),
        CANCELLED("cancelled"),
        TIMED_OUT("timed_out"),
        INTERNAL("internal"),
        RESOURCE_EXHAUSTED("resource_exhausted"),
        UNSUPPORTED("unsupported");

        private final String wireName;

        NodeProblemCode(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeProblemCode fromWireName(String value) {
            for (NodeProblemCode candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeProblemCode wire value: " + value);
        }
    }

    public enum NodeReadSource {
        PROFILES("profiles"),
        MEMBERSHIPS("memberships"),
        SERVICES("services"),
        RUNTIME("runtime");

        private final String wireName;

        NodeReadSource(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeReadSource fromWireName(String value) {
            for (NodeReadSource candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeReadSource wire value: " + value);
        }
    }

    public enum NodeRoutingMode {
        MESH_ONLY("mesh_only"),
        BYPASS_MAINLAND("bypass_mainland"),
        GLOBAL_PROXY("global_proxy");

        private final String wireName;

        NodeRoutingMode(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeRoutingMode fromWireName(String value) {
            for (NodeRoutingMode candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeRoutingMode wire value: " + value);
        }
    }

    public enum NodeRoutingSummaryStatus {
        CURRENT("current"),
        STALE("stale"),
        INVALID("invalid"),
        APPLY_FAILED("apply_failed");

        private final String wireName;

        NodeRoutingSummaryStatus(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeRoutingSummaryStatus fromWireName(String value) {
            for (NodeRoutingSummaryStatus candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeRoutingSummaryStatus wire value: " + value);
        }
    }

    public enum NodeUiActionBlockReason {
        NODE_NOT_RUNNING("node_not_running"),
        NODE_NOT_STOPPED("node_not_stopped"),
        NO_ONLINE_NETWORK("no_online_network"),
        NO_NETWORK_SELECTED("no_network_selected"),
        PERMISSION_DENIED("permission_denied"),
        PLATFORM_UNSUPPORTED("platform_unsupported"),
        EXIT_NODE_UNSUPPORTED("exit_node_unsupported"),
        RELAY_NOT_HOSTED("relay_not_hosted"),
        TUN_PLATFORM_UNSUPPORTED("tun_platform_unsupported"),
        TUN_PERMISSION_DENIED("tun_permission_denied"),
        TUN_DEVICE_UNAVAILABLE("tun_device_unavailable"),
        TUN_TOOL_UNAVAILABLE("tun_tool_unavailable"),
        TUN_UNAVAILABLE("tun_unavailable"),
        BACKEND_UNAVAILABLE("backend_unavailable");

        private final String wireName;

        NodeUiActionBlockReason(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeUiActionBlockReason fromWireName(String value) {
            for (NodeUiActionBlockReason candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeUiActionBlockReason wire value: " + value);
        }
    }

    public enum NodeUiActionGroup {
        CREATE_AND_JOIN("create_and_join"),
        MEMBERS_AND_INVITATIONS("members_and_invitations"),
        DISCOVERY("discovery"),
        RUNTIME("runtime"),
        ROUTING("routing"),
        SECURITY("security"),
        CONFIGURATION("configuration"),
        INSPECT("inspect");

        private final String wireName;

        NodeUiActionGroup(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeUiActionGroup fromWireName(String value) {
            for (NodeUiActionGroup candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeUiActionGroup wire value: " + value);
        }
    }

    public enum NodeUiAuditPolicy {
        NONE("none"),
        RECORD_OUTCOME("record_outcome");

        private final String wireName;

        NodeUiAuditPolicy(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeUiAuditPolicy fromWireName(String value) {
            for (NodeUiAuditPolicy candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeUiAuditPolicy wire value: " + value);
        }
    }

    public enum NodeUiAvailability {
        ALWAYS("always"),
        NODE_RUNNING("node_running"),
        NODE_STOPPED("node_stopped"),
        NETWORK_ONLINE("network_online"),
        NETWORK_SELECTED("network_selected");

        private final String wireName;

        NodeUiAvailability(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeUiAvailability fromWireName(String value) {
            for (NodeUiAvailability candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeUiAvailability wire value: " + value);
        }
    }

    public enum NodeUiBackendStatus {
        IMPLEMENTED("implemented"),
        UNAVAILABLE("unavailable");

        private final String wireName;

        NodeUiBackendStatus(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeUiBackendStatus fromWireName(String value) {
            for (NodeUiBackendStatus candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeUiBackendStatus wire value: " + value);
        }
    }

    public enum NodeUiInputKind {
        AVATAR("avatar"),
        BOOLEAN("boolean"),
        CLIENT_ID("client_id"),
        CONFIGURATION_JSON("configuration_json"),
        POLICY_JSON("policy_json"),
        POLICY_SNAPSHOT_JSON("policy_snapshot_json"),
        TRAFFIC_POLICY_JSON("traffic_policy_json"),
        TRAFFIC_POLICY_TEST_JSON("traffic_policy_test_json"),
        POLICY_NETWORK_IDS("policy_network_ids"),
        DISPLAY_NAME("display_name"),
        EXTERNAL_HOST("external_host"),
        FINGERPRINT("fingerprint"),
        NETWORK_MODE("network_mode"),
        NETWORK_NAME("network_name"),
        NETWORK_SELECTION("network_selection"),
        PEER_TARGET("peer_target"),
        PURPOSE("purpose"),
        ICON("icon"),
        LANGUAGE("language"),
        REGION("region"),
        TAGS("tags"),
        CAPABILITY_DECLARATIONS("capability_declarations"),
        VISIBILITY("visibility"),
        JOIN_MODE("join_mode"),
        EXIT_CONTRIBUTION_MODE("exit_contribution_mode"),
        EXIT_CONTRIBUTION("exit_contribution"),
        EXIT_CONTRIBUTION_SCOPE("exit_contribution_scope"),
        EXIT_SELECTION_POLICY_JSON("exit_selection_policy_json"),
        JOIN_REQUEST_ID("join_request_id"),
        JOIN_REQUEST_NOTE("join_request_note"),
        JOIN_REQUEST_REASON("join_request_reason"),
        JOIN_REQUEST_REVIEW_ACTION("join_request_review_action"),
        JOIN_REQUEST_REVIEWS("join_request_reviews"),
        NODE_ID("node_id"),
        MEMBER_LIFECYCLE_ACTION("member_lifecycle_action"),
        MEMBER_LIFECYCLE_REASON("member_lifecycle_reason"),
        INVITATION_CODE("invitation_code"),
        COORDINATOR_URL("coordinator_url"),
        COORDINATOR_CANDIDATES_JSON("coordinator_candidates_json"),
        COORDINATOR_WILLINGNESS("coordinator_willingness"),
        PORT("port"),
        REVISION("revision"),
        ROLE("role"),
        ROUTING_MODE("routing_mode"),
        URL_OR_TICKET("url_or_ticket"),
        DISCOVERY_INDEX_URL("discovery_index_url"),
        TIMEOUT_MS("timeout_ms"),
        ADMIN_RECOVERY_REQUEST_JSON("admin_recovery_request_json"),
        ADMIN_RECOVERY_REQUEST_ID("admin_recovery_request_id"),
        ADMIN_RECOVERY_REASON("admin_recovery_reason");

        private final String wireName;

        NodeUiInputKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeUiInputKind fromWireName(String value) {
            for (NodeUiInputKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeUiInputKind wire value: " + value);
        }
    }

    public enum NodeUiPageState {
        INITIAL_LOADING("initial_loading"),
        ERROR("error"),
        MAINTENANCE("maintenance"),
        PERMISSION_DENIED("permission_denied"),
        UNSUPPORTED("unsupported"),
        OFFLINE("offline"),
        CONTROL_UNAVAILABLE("control_unavailable"),
        NODE_FAILED("node_failed"),
        DEGRADED("degraded"),
        STALE("stale"),
        REFRESHING("refreshing"),
        EMPTY("empty"),
        READY("ready");

        private final String wireName;

        NodeUiPageState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeUiPageState fromWireName(String value) {
            for (NodeUiPageState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeUiPageState wire value: " + value);
        }
    }

    public enum NodeUiValidation {
        NONE("none"),
        NON_EMPTY("non_empty"),
        NODE_AVATAR("node_avatar"),
        NETWORK_NAME("network_name"),
        PORT("port"),
        DISTINCT_PORTS("distinct_ports"),
        NETWORK_MODE("network_mode"),
        NETWORK_SELECTION("network_selection"),
        ROLE("role"),
        ROUTING_MODE("routing_mode"),
        POSITIVE_TIMEOUT("positive_timeout"),
        REVISION("revision"),
        CONFIGURATION_JSON("configuration_json"),
        POLICY_JSON("policy_json"),
        POLICY_SNAPSHOT_JSON("policy_snapshot_json"),
        TRAFFIC_POLICY_JSON("traffic_policy_json"),
        TRAFFIC_POLICY_TEST_JSON("traffic_policy_test_json"),
        POLICY_NETWORK_IDS("policy_network_ids"),
        DISPLAY_NAME("display_name"),
        FINGERPRINT("fingerprint"),
        NETWORK_PURPOSE("network_purpose"),
        NETWORK_ICON("network_icon"),
        NETWORK_LANGUAGE("network_language"),
        REGION("region"),
        TAGS("tags"),
        CAPABILITY_DECLARATIONS("capability_declarations"),
        VISIBILITY("visibility"),
        JOIN_MODE("join_mode"),
        EXIT_CONTRIBUTION_MODE("exit_contribution_mode"),
        EXIT_CONTRIBUTION("exit_contribution"),
        EXIT_CONTRIBUTION_SCOPE("exit_contribution_scope"),
        EXIT_SELECTION_POLICY_JSON("exit_selection_policy_json"),
        JOIN_REQUEST_ID("join_request_id"),
        JOIN_REQUEST_NOTE("join_request_note"),
        JOIN_REQUEST_REASON("join_request_reason"),
        JOIN_REQUEST_REVIEW_ACTION("join_request_review_action"),
        JOIN_REQUEST_REVIEWS("join_request_reviews"),
        NODE_ID("node_id"),
        MEMBER_LIFECYCLE_ACTION("member_lifecycle_action"),
        MEMBER_LIFECYCLE_REASON("member_lifecycle_reason"),
        INVITATION_CODE("invitation_code"),
        COORDINATOR_URL("coordinator_url"),
        COORDINATOR_CANDIDATES_JSON("coordinator_candidates_json"),
        COORDINATOR_WILLINGNESS("coordinator_willingness"),
        ADMIN_RECOVERY_REQUEST_JSON("admin_recovery_request_json"),
        ADMIN_RECOVERY_REQUEST_ID("admin_recovery_request_id"),
        ADMIN_RECOVERY_REASON("admin_recovery_reason");

        private final String wireName;

        NodeUiValidation(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeUiValidation fromWireName(String value) {
            for (NodeUiValidation candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeUiValidation wire value: " + value);
        }
    }

    public enum NodeWsResyncReason {
        LAGGED("lagged"),
        REVISION_GAP("revision_gap");

        private final String wireName;

        NodeWsResyncReason(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static NodeWsResyncReason fromWireName(String value) {
            for (NodeWsResyncReason candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown NodeWsResyncReason wire value: " + value);
        }
    }

    public enum ObjectKind {
        NODE("node"),
        NETWORK("network"),
        MEMBERSHIP("membership"),
        GROUP("group"),
        SECURITY_POLICY("security_policy"),
        TRAFFIC_POLICY("traffic_policy"),
        CAPABILITY("capability"),
        EXIT_GRANT("exit_grant"),
        COORDINATOR_TERM("coordinator_term"),
        FILE_SHARE("file_share"),
        OPERATION("operation"),
        AUDIT("audit");

        private final String wireName;

        ObjectKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ObjectKind fromWireName(String value) {
            for (ObjectKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ObjectKind wire value: " + value);
        }
    }

    public enum OperationKind {
        NODE_START("node_start"),
        NODE_STOP("node_stop"),
        NODE_RESTART("node_restart"),
        NODE_CLEANUP("node_cleanup"),
        DIAGNOSTICS("diagnostics"),
        NETWORK_CREATE("network_create"),
        NETWORK_PROFILE_UPDATE("network_profile_update"),
        DISCOVERY_INDEX_UPDATE("discovery_index_update"),
        NETWORK_APPLY("network_apply"),
        TUN_REBUILD("tun_rebuild"),
        NETWORK_LEAVE("network_leave"),
        MEMBERSHIP_APPROVE("membership_approve"),
        MEMBERSHIP_REJECT("membership_reject"),
        MEMBERSHIP_REMOVE("membership_remove"),
        MEMBERSHIP_INVITE("membership_invite"),
        MEMBERSHIP_SUSPEND("membership_suspend"),
        MEMBERSHIP_RESUME("membership_resume"),
        MEMBERSHIP_EXIT("membership_exit"),
        MEMBERSHIP_UNDO_REMOVE("membership_undo_remove"),
        CONFIGURATION_HISTORY("configuration_history"),
        POLICY_TEST("policy_test"),
        POLICY_APPLY("policy_apply"),
        POLICY_ROLLBACK("policy_rollback"),
        TRAFFIC_RULES_APPLY("traffic_rules_apply"),
        NETWORK_ROLE_UPDATE("network_role_update"),
        IDENTITY_UPDATE("identity_update"),
        CLIENT_BLACKLIST_UPDATE("client_blacklist_update"),
        NETWORK_ALLOCATION_UPDATE("network_allocation_update"),
        CAPABILITY_ENABLE("capability_enable"),
        CAPABILITY_DISABLE("capability_disable"),
        EXIT_SELECT("exit_select"),
        EXIT_REVOKE("exit_revoke"),
        COORDINATOR_CANDIDATES_UPDATE("coordinator_candidates_update"),
        COORDINATOR_RECOVER("coordinator_recover"),
        FILE_SHARE_UPDATE("file_share_update"),
        FILE_UPLOAD_START("file_upload_start"),
        FILE_DOWNLOAD_START("file_download_start"),
        OWNER_PASSKEY_REGISTER("owner_passkey_register"),
        OWNER_PASSKEY_REVOKE("owner_passkey_revoke"),
        CERTIFICATE_RELOAD("certificate_reload");

        private final String wireName;

        OperationKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static OperationKind fromWireName(String value) {
            for (OperationKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown OperationKind wire value: " + value);
        }
    }

    public enum OperationState {
        QUEUED("queued"),
        RUNNING("running"),
        WAITING_FOR_REAUTH("waiting_for_reauth"),
        SUCCEEDED("succeeded"),
        FAILED("failed"),
        CANCELLED("cancelled"),
        TIMED_OUT("timed_out");

        private final String wireName;

        OperationState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static OperationState fromWireName(String value) {
            for (OperationState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown OperationState wire value: " + value);
        }
    }

    public enum PeerTrafficPath {
        DIRECT("direct"),
        RELAY("relay");

        private final String wireName;

        PeerTrafficPath(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static PeerTrafficPath fromWireName(String value) {
            for (PeerTrafficPath candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown PeerTrafficPath wire value: " + value);
        }
    }

    public enum PermissionEffect {
        ALLOW("allow"),
        DENY("deny");

        private final String wireName;

        PermissionEffect(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static PermissionEffect fromWireName(String value) {
            for (PermissionEffect candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown PermissionEffect wire value: " + value);
        }
    }

    public enum PermissionIntent {
        READ_ONLY("read_only"),
        MUTATING("mutating"),
        GOVERNANCE_WRITE("governance_write");

        private final String wireName;

        PermissionIntent(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static PermissionIntent fromWireName(String value) {
            for (PermissionIntent candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown PermissionIntent wire value: " + value);
        }
    }

    public enum PolicyAction {
        READ("read"),
        CREATE("create"),
        UPDATE("update"),
        DELETE("delete"),
        APPROVE("approve"),
        REJECT("reject"),
        REMOVE("remove"),
        ENABLE("enable"),
        DISABLE("disable"),
        USE("use"),
        RECOVER("recover"),
        EXPORT("export"),
        TEST("test");

        private final String wireName;

        PolicyAction(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static PolicyAction fromWireName(String value) {
            for (PolicyAction candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown PolicyAction wire value: " + value);
        }
    }

    public enum PolicyChangeAction {
        APPLY("apply"),
        ROLLBACK("rollback");

        private final String wireName;

        PolicyChangeAction(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static PolicyChangeAction fromWireName(String value) {
            for (PolicyChangeAction candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown PolicyChangeAction wire value: " + value);
        }
    }

    public enum PolicyChangeKind {
        LOCAL_POLICY_ADDED("local_policy_added"),
        LOCAL_POLICY_UPDATED("local_policy_updated"),
        LOCAL_POLICY_REMOVED("local_policy_removed"),
        NETWORK_ACL_ADDED("network_acl_added"),
        NETWORK_ACL_UPDATED("network_acl_updated"),
        NETWORK_ACL_REMOVED("network_acl_removed"),
        PERMISSION_RULE_ADDED("permission_rule_added"),
        PERMISSION_RULE_UPDATED("permission_rule_updated"),
        PERMISSION_RULE_REMOVED("permission_rule_removed"),
        GRANT_ADDED("grant_added"),
        GRANT_UPDATED("grant_updated"),
        GRANT_REMOVED("grant_removed"),
        VETO_ADDED("veto_added"),
        VETO_UPDATED("veto_updated"),
        VETO_REMOVED("veto_removed"),
        NETWORK_SCOPE_CHANGED("network_scope_changed"),
        VALIDITY_CHANGED("validity_changed");

        private final String wireName;

        PolicyChangeKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static PolicyChangeKind fromWireName(String value) {
            for (PolicyChangeKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown PolicyChangeKind wire value: " + value);
        }
    }

    public enum PolicyObjectKind {
        LOCAL_POLICY("local_policy"),
        NETWORK_ACL("network_acl"),
        PERMISSION_RULE("permission_rule"),
        NETWORK_ACL_GRANT("network_acl_grant"),
        CONTRIBUTION_VETO("contribution_veto"),
        NETWORK_SCOPE("network_scope");

        private final String wireName;

        PolicyObjectKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static PolicyObjectKind fromWireName(String value) {
            for (PolicyObjectKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown PolicyObjectKind wire value: " + value);
        }
    }

    public enum PolicyPrecedence {
        CROSS_NETWORK_DENIED("cross_network_denied"),
        INVALID_OR_EXPIRED_POLICY("invalid_or_expired_policy"),
        NETWORK_SCOPE_RESTRICTED("network_scope_restricted"),
        LOCAL_CONTRIBUTION_VETO("local_contribution_veto"),
        EXPLICIT_DENY("explicit_deny"),
        TEMPORARY_COORDINATOR_READ_ONLY("temporary_coordinator_read_only"),
        TEMPORARY_COORDINATOR_GOVERNANCE_FROZEN("temporary_coordinator_governance_frozen"),
        ROLE_CEILING_EXCEEDED("role_ceiling_exceeded"),
        AUTHORIZATION_REVOKED("authorization_revoked"),
        AUTHORIZATION_EXPIRED("authorization_expired"),
        RECENT_REAUTHENTICATION_REQUIRED("recent_reauthentication_required"),
        DEFAULT_DENIED("default_denied"),
        ALLOW("allow");

        private final String wireName;

        PolicyPrecedence(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static PolicyPrecedence fromWireName(String value) {
            for (PolicyPrecedence candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown PolicyPrecedence wire value: " + value);
        }
    }

    public enum PolicyRiskLevel {
        NONE("none"),
        ELEVATED("elevated"),
        HIGH("high");

        private final String wireName;

        PolicyRiskLevel(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static PolicyRiskLevel fromWireName(String value) {
            for (PolicyRiskLevel candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown PolicyRiskLevel wire value: " + value);
        }
    }

    public enum PolicyRiskReason {
        ALLOW_RULE_ADDED("allow_rule_added"),
        DENY_RULE_REMOVED("deny_rule_removed"),
        PERMISSION_RULE_EXPANDED("permission_rule_expanded"),
        NETWORK_ACL_GRANT_ADDED("network_acl_grant_added"),
        NETWORK_ACL_GRANT_EXPANDED("network_acl_grant_expanded"),
        GRANT_REAUTHENTICATION_REMOVED("grant_reauthentication_removed"),
        GRANT_VALIDITY_EXTENDED("grant_validity_extended"),
        LOCAL_POLICY_REMOVED("local_policy_removed"),
        NETWORK_ACL_REMOVED("network_acl_removed"),
        NETWORK_SCOPE_EXPANDED("network_scope_expanded"),
        CONTRIBUTION_VETO_REMOVED("contribution_veto_removed"),
        POLICY_VALIDITY_EXTENDED("policy_validity_extended");

        private final String wireName;

        PolicyRiskReason(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static PolicyRiskReason fromWireName(String value) {
            for (PolicyRiskReason candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown PolicyRiskReason wire value: " + value);
        }
    }

    public enum PolicyRuleSource {
        ROLE_BASELINE("role_baseline"),
        LOCAL_POLICY_RULE("local_policy_rule"),
        LOCAL_CONTRIBUTION_VETO("local_contribution_veto"),
        LOCAL_NETWORK_SCOPE("local_network_scope"),
        NETWORK_ACL_RULE("network_acl_rule"),
        NETWORK_ACL_GRANT("network_acl_grant"),
        REQUEST("request"),
        ACCESS_CONTEXT("access_context");

        private final String wireName;

        PolicyRuleSource(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static PolicyRuleSource fromWireName(String value) {
            for (PolicyRuleSource candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown PolicyRuleSource wire value: " + value);
        }
    }

    public enum PolicyValidationSource {
        LOCAL_POLICY("local_policy"),
        NETWORK_ACL("network_acl"),
        TEST_INPUT("test_input");

        private final String wireName;

        PolicyValidationSource(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static PolicyValidationSource fromWireName(String value) {
            for (PolicyValidationSource candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown PolicyValidationSource wire value: " + value);
        }
    }

    public enum PrivacyField {
        MEMBER_NODE_ID("member_node_id"),
        MEMBER_DISPLAY_NAME("member_display_name"),
        MEMBER_IDENTITY_FINGERPRINT("member_identity_fingerprint"),
        MEMBER_ROLE("member_role"),
        MEMBER_GROUPS("member_groups"),
        MEMBER_CAPABILITIES("member_capabilities"),
        MEMBER_STATUS("member_status"),
        MEMBER_LIFECYCLE_STATE("member_lifecycle_state"),
        MEMBER_REVISION("member_revision"),
        MEMBER_ACCESS_EPOCH("member_access_epoch"),
        MEMBER_AVAILABLE_ACTIONS("member_available_actions"),
        MEMBER_PRESENCE("member_presence"),
        MEMBER_JOINED_AT("member_joined_at"),
        NODE_DISPLAY_NAME("node_display_name"),
        NODE_PUBLIC_KEY("node_public_key"),
        NODE_PLATFORM_AND_VERSION("node_platform_and_version"),
        NODE_ONLINE_STATE("node_online_state"),
        NODE_ENDPOINTS("node_endpoints"),
        NODE_REAL_NETWORK_ADDRESSES("node_real_network_addresses"),
        NODE_TRAFFIC_STATISTICS("node_traffic_statistics"),
        NODE_LOCAL_PROCESSES("node_local_processes"),
        NODE_LOCAL_PATHS("node_local_paths"),
        NODE_DETAILED_LOGS("node_detailed_logs"),
        TOPOLOGY_NODE_ID("topology_node_id"),
        TOPOLOGY_DISPLAY_NAME("topology_display_name"),
        TOPOLOGY_ROLE("topology_role"),
        TOPOLOGY_STATUS("topology_status"),
        TOPOLOGY_PRESENCE("topology_presence"),
        TOPOLOGY_HEALTH("topology_health"),
        TOPOLOGY_CAPABILITIES("topology_capabilities"),
        TOPOLOGY_NETWORK_MEMBERSHIP("topology_network_membership"),
        TOPOLOGY_CONNECTIONS("topology_connections"),
        ACTIVITY_ACTOR("activity_actor"),
        ACTIVITY_ACTION("activity_action"),
        ACTIVITY_RESOURCE("activity_resource"),
        ACTIVITY_OUTCOME("activity_outcome"),
        ACTIVITY_OCCURRED_AT("activity_occurred_at"),
        ACTIVITY_SUMMARY("activity_summary"),
        ACTIVITY_DETAILS("activity_details"),
        FILE_ID("file_id"),
        FILE_NETWORK_ID("file_network_id"),
        FILE_DISPLAY_NAME("file_display_name"),
        FILE_OWNER("file_owner"),
        FILE_MODE("file_mode"),
        FILE_REVISION("file_revision"),
        FILE_NETWORK_ACL("file_network_acl"),
        FILE_LOCAL_ACL("file_local_acl"),
        FILE_QUOTA("file_quota"),
        FILE_PATH_POLICY("file_path_policy"),
        FILE_TIMESTAMPS("file_timestamps"),
        FILE_AUDIT_SETTINGS("file_audit_settings");

        private final String wireName;

        PrivacyField(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static PrivacyField fromWireName(String value) {
            for (PrivacyField candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown PrivacyField wire value: " + value);
        }
    }

    public enum RelayExistingSessionPolicy {
        REAUTHORIZE("reauthorize"),
        CONTINUE("continue"),
        MIGRATE("migrate"),
        TERMINATE("terminate");

        private final String wireName;

        RelayExistingSessionPolicy(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static RelayExistingSessionPolicy fromWireName(String value) {
            for (RelayExistingSessionPolicy candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown RelayExistingSessionPolicy wire value: " + value);
        }
    }

    public enum RelayGovernanceAction {
        ENABLE("enable"),
        DISABLE("disable"),
        AUTHORIZATION_CHANGED("authorization_changed"),
        QUOTA_CHANGED("quota_changed"),
        SESSION_REJECTED("session_rejected"),
        PACKET_REJECTED("packet_rejected"),
        FAILOVER("failover"),
        RECOVERED("recovered");

        private final String wireName;

        RelayGovernanceAction(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static RelayGovernanceAction fromWireName(String value) {
            for (RelayGovernanceAction candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown RelayGovernanceAction wire value: " + value);
        }
    }

    public enum RelayHealthIssue {
        LISTENER_UNAVAILABLE("listener_unavailable"),
        NETWORK_REACHABILITY_UNKNOWN("network_reachability_unknown"),
        NETWORK_UNREACHABLE("network_unreachable"),
        PROTOCOL_ERROR("protocol_error"),
        QUOTA_EXHAUSTED("quota_exhausted"),
        RESOURCE_PRESSURE("resource_pressure"),
        FORWARDING_STALLED("forwarding_stalled"),
        FORWARDING_NOT_OBSERVED("forwarding_not_observed"),
        AUTHORIZATION_EXPIRED("authorization_expired"),
        CPU_MEASUREMENT_UNSUPPORTED("cpu_measurement_unsupported"),
        MEMORY_MEASUREMENT_UNSUPPORTED("memory_measurement_unsupported");

        private final String wireName;

        RelayHealthIssue(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static RelayHealthIssue fromWireName(String value) {
            for (RelayHealthIssue candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown RelayHealthIssue wire value: " + value);
        }
    }

    public enum RelayHealthStatus {
        UNKNOWN("unknown"),
        HEALTHY("healthy"),
        DEGRADED("degraded"),
        UNAVAILABLE("unavailable"),
        QUOTA_EXHAUSTED("quota_exhausted");

        private final String wireName;

        RelayHealthStatus(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static RelayHealthStatus fromWireName(String value) {
            for (RelayHealthStatus candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown RelayHealthStatus wire value: " + value);
        }
    }

    public enum RelayLifecycleState {
        STOPPED("stopped"),
        STARTING("starting"),
        RUNNING("running"),
        STOPPING("stopping"),
        FAILED("failed"),
        UNSUPPORTED("unsupported");

        private final String wireName;

        RelayLifecycleState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static RelayLifecycleState fromWireName(String value) {
            for (RelayLifecycleState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown RelayLifecycleState wire value: " + value);
        }
    }

    public enum RelayLimitSource {
        NETWORK_ACL("network_acl"),
        NODE_LOCAL("node_local"),
        PROVIDER_DEFAULT("provider_default");

        private final String wireName;

        RelayLimitSource(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static RelayLimitSource fromWireName(String value) {
            for (RelayLimitSource candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown RelayLimitSource wire value: " + value);
        }
    }

    public enum RelayMeasurementState {
        UNSUPPORTED("unsupported"),
        NOT_MEASURED("not_measured"),
        MEASURED("measured");

        private final String wireName;

        RelayMeasurementState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static RelayMeasurementState fromWireName(String value) {
            for (RelayMeasurementState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown RelayMeasurementState wire value: " + value);
        }
    }

    public enum RelayReachabilityState {
        UNKNOWN("unknown"),
        REACHABLE("reachable"),
        UNREACHABLE("unreachable");

        private final String wireName;

        RelayReachabilityState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static RelayReachabilityState fromWireName(String value) {
            for (RelayReachabilityState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown RelayReachabilityState wire value: " + value);
        }
    }

    public enum ResourceKind {
        NETWORK("network"),
        OWNERSHIP("ownership"),
        MEMBERSHIP("membership"),
        GROUP("group"),
        SECURITY_POLICY("security_policy"),
        TRAFFIC_POLICY("traffic_policy"),
        CAPABILITY("capability"),
        RELAY("relay"),
        EXIT_GRANT("exit_grant"),
        FILE_SHARE("file_share"),
        AUDIT("audit"),
        COORDINATOR_TERM("coordinator_term"),
        KEYS("keys");

        private final String wireName;

        ResourceKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static ResourceKind fromWireName(String value) {
            for (ResourceKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown ResourceKind wire value: " + value);
        }
    }

    public enum TopologyConnectionState {
        ACTIVE("active"),
        IDLE("idle"),
        STALE("stale");

        private final String wireName;

        TopologyConnectionState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TopologyConnectionState fromWireName(String value) {
            for (TopologyConnectionState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TopologyConnectionState wire value: " + value);
        }
    }

    public enum TopologyNodeHealth {
        HEALTHY("healthy"),
        UNKNOWN("unknown"),
        DEGRADED("degraded"),
        UNREACHABLE("unreachable");

        private final String wireName;

        TopologyNodeHealth(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TopologyNodeHealth fromWireName(String value) {
            for (TopologyNodeHealth candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TopologyNodeHealth wire value: " + value);
        }
    }

    public enum TopologyPath {
        DIRECT("direct"),
        RELAY("relay");

        private final String wireName;

        TopologyPath(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TopologyPath fromWireName(String value) {
            for (TopologyPath candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TopologyPath wire value: " + value);
        }
    }

    public enum TrafficDecisionReason {
        FIRST_MATCH("first_match"),
        DEFAULT("default");

        private final String wireName;

        TrafficDecisionReason(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficDecisionReason fromWireName(String value) {
            for (TrafficDecisionReason candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficDecisionReason wire value: " + value);
        }
    }

    public enum TrafficDefaultConfirmedBy {
        OWNER("owner"),
        ADMINISTRATOR("administrator");

        private final String wireName;

        TrafficDefaultConfirmedBy(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficDefaultConfirmedBy fromWireName(String value) {
            for (TrafficDefaultConfirmedBy candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficDefaultConfirmedBy wire value: " + value);
        }
    }

    public enum TrafficFailureDecisionReason {
        DEFAULT_FAIL_CLOSED("default_fail_closed"),
        NOT_ALLOWED_BY_POLICY("not_allowed_by_policy"),
        EXPLICIT_DIRECT_FALLBACK("explicit_direct_fallback"),
        UNSAFE_FAILURE_CLASS("unsafe_failure_class"),
        REJECT_RULE("reject_rule"),
        FIXED_EXIT("fixed_exit"),
        FIXED_NETWORK("fixed_network"),
        DIRECT_ACTION_HAS_NO_ALTERNATE("direct_action_has_no_alternate");

        private final String wireName;

        TrafficFailureDecisionReason(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficFailureDecisionReason fromWireName(String value) {
            for (TrafficFailureDecisionReason candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficFailureDecisionReason wire value: " + value);
        }
    }

    public enum TrafficFailureKind {
        UNKNOWN_APPLICATION("unknown_application"),
        DNS_RESOLUTION_TIMEOUT("dns_resolution_timeout"),
        DNS_POLLUTION_DETECTED("dns_pollution_detected"),
        EXIT_UNAVAILABLE("exit_unavailable"),
        NETWORK_SELECTION_UNAVAILABLE("network_selection_unavailable"),
        CONNECTION_TIMEOUT("connection_timeout"),
        HANDSHAKE_INTERRUPTED("handshake_interrupted"),
        RUNTIME_DISCONNECTED("runtime_disconnected"),
        PARTIAL_CONNECTION_FAILURE("partial_connection_failure");

        private final String wireName;

        TrafficFailureKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficFailureKind fromWireName(String value) {
            for (TrafficFailureKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficFailureKind wire value: " + value);
        }
    }

    public enum TrafficFailureOutcome {
        FAIL_CLOSED("fail_closed"),
        DIRECT_FALLBACK("direct_fallback");

        private final String wireName;

        TrafficFailureOutcome(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficFailureOutcome fromWireName(String value) {
            for (TrafficFailureOutcome candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficFailureOutcome wire value: " + value);
        }
    }

    public enum TrafficFailureRecoveryAction {
        RETRY_REQUESTED_ROUTE("retry_requested_route");

        private final String wireName;

        TrafficFailureRecoveryAction(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficFailureRecoveryAction fromWireName(String value) {
            for (TrafficFailureRecoveryAction candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficFailureRecoveryAction wire value: " + value);
        }
    }

    public enum TrafficPolicyChangeAction {
        APPLY("apply"),
        ROLLBACK("rollback");

        private final String wireName;

        TrafficPolicyChangeAction(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficPolicyChangeAction fromWireName(String value) {
            for (TrafficPolicyChangeAction candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficPolicyChangeAction wire value: " + value);
        }
    }

    public enum TrafficPolicyChangeKind {
        RULE_ADDED("rule_added"),
        RULE_REMOVED("rule_removed"),
        RULE_UPDATED("rule_updated"),
        RULES_REORDERED("rules_reordered"),
        DEFAULT_POLICY_CHANGED("default_policy_changed"),
        FAILURE_POLICY_CHANGED("failure_policy_changed");

        private final String wireName;

        TrafficPolicyChangeKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficPolicyChangeKind fromWireName(String value) {
            for (TrafficPolicyChangeKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficPolicyChangeKind wire value: " + value);
        }
    }

    public enum TrafficPolicyHistoryOutcome {
        APPLIED("applied"),
        ROLLED_BACK("rolled_back"),
        FAILED("failed"),
        RECOVERED("recovered");

        private final String wireName;

        TrafficPolicyHistoryOutcome(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficPolicyHistoryOutcome fromWireName(String value) {
            for (TrafficPolicyHistoryOutcome candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficPolicyHistoryOutcome wire value: " + value);
        }
    }

    public enum TrafficPolicyObjectKind {
        RULE("rule"),
        DEFAULT_POLICY("default_policy"),
        FAILURE_POLICY("failure_policy"),
        NETWORK("network"),
        EXIT("exit");

        private final String wireName;

        TrafficPolicyObjectKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficPolicyObjectKind fromWireName(String value) {
            for (TrafficPolicyObjectKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficPolicyObjectKind wire value: " + value);
        }
    }

    public enum TrafficProtectionState {
        IDLE("idle"),
        CONNECTING("connecting"),
        MIGRATING("migrating"),
        PROTECTED("protected"),
        FAIL_CLOSED("fail_closed"),
        EXPLICIT_DIRECT_FALLBACK("explicit_direct_fallback");

        private final String wireName;

        TrafficProtectionState(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficProtectionState fromWireName(String value) {
            for (TrafficProtectionState candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficProtectionState wire value: " + value);
        }
    }

    public enum TrafficProtocol {
        TCP("tcp"),
        UDP("udp"),
        ICMP("icmp");

        private final String wireName;

        TrafficProtocol(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficProtocol fromWireName(String value) {
            for (TrafficProtocol candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficProtocol wire value: " + value);
        }
    }

    public enum TrafficRoutingRuleChange {
        DISABLE("disable"),
        DELETE("delete");

        private final String wireName;

        TrafficRoutingRuleChange(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficRoutingRuleChange fromWireName(String value) {
            for (TrafficRoutingRuleChange candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficRoutingRuleChange wire value: " + value);
        }
    }

    public enum TrafficRoutingRuleDirection {
        UP("up"),
        DOWN("down");

        private final String wireName;

        TrafficRoutingRuleDirection(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficRoutingRuleDirection fromWireName(String value) {
            for (TrafficRoutingRuleDirection candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficRoutingRuleDirection wire value: " + value);
        }
    }

    public enum TrafficRoutingTargetKind {
        DIRECT("direct"),
        NETWORK("network"),
        EXIT("exit"),
        REJECT("reject");

        private final String wireName;

        TrafficRoutingTargetKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficRoutingTargetKind fromWireName(String value) {
            for (TrafficRoutingTargetKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficRoutingTargetKind wire value: " + value);
        }
    }

    public enum TrafficSessionEventKind {
        CONNECTING("connecting"),
        RECOVERY_STARTED("recovery_started"),
        MIGRATION_STARTED("migration_started"),
        FAILURE_DETECTED("failure_detected"),
        PROTECTION_ESTABLISHED("protection_established"),
        FAIL_CLOSED("fail_closed"),
        DIRECT_FALLBACK("direct_fallback");

        private final String wireName;

        TrafficSessionEventKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TrafficSessionEventKind fromWireName(String value) {
            for (TrafficSessionEventKind candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TrafficSessionEventKind wire value: " + value);
        }
    }

    public enum TunCapabilityReason {
        PLATFORM_UNSUPPORTED("platform_unsupported"),
        PERMISSION_DENIED("permission_denied"),
        DEVICE_UNAVAILABLE("device_unavailable"),
        TOOL_UNAVAILABLE("tool_unavailable"),
        UNKNOWN("unknown");

        private final String wireName;

        TunCapabilityReason(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TunCapabilityReason fromWireName(String value) {
            for (TunCapabilityReason candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TunCapabilityReason wire value: " + value);
        }
    }

    public enum TunPlatform {
        LINUX("linux"),
        MACOS("macos"),
        WINDOWS("windows"),
        OTHER("other");

        private final String wireName;

        TunPlatform(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static TunPlatform fromWireName(String value) {
            for (TunPlatform candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown TunPlatform wire value: " + value);
        }
    }

    public enum UiMode {
        WEB_UI("web_ui"),
        WEB_VIEW_SHELL("web_view_shell");

        private final String wireName;

        UiMode(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static UiMode fromWireName(String value) {
            for (UiMode candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown UiMode wire value: " + value);
        }
    }

    public enum UiModeRequest {
        AUTO("auto"),
        WEB_UI("web_ui"),
        HEADLESS("headless"),
        WEB_VIEW_SHELL("web_view_shell");

        private final String wireName;

        UiModeRequest(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static UiModeRequest fromWireName(String value) {
            for (UiModeRequest candidate : values()) {
                if (candidate.wireName.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("unknown UiModeRequest wire value: " + value);
        }
    }

    /** DTO for AccessDecisionView. */
    public static final class AccessDecisionView {
        public final Boolean allowed;
        public final String code;

        public AccessDecisionView(Boolean allowed, String code) {
            this.allowed = allowed;
            this.code = code;
        }
    }

    /** DTO for ActivityEntry. */
    public static final class ActivityEntry {
        public final String action;
        public final String actor;
        public final String actor_display_name;
        public final String actor_role;
        public final String audit_id;
        public final ActivityCategory category;
        public final Map<String, Object> details;
        public final String network_id;
        public final String object_id;
        public final String object_kind;
        public final Long occurred_at_unix_ms;
        public final String operation_id;
        public final AuditOutcome outcome;
        public final String reason;
        public final String resource;
        public final ActivitySeverity severity;
        public final String summary;

        public ActivityEntry(String action, String actor, String actor_display_name, String actor_role, String audit_id, ActivityCategory category, Map<String, Object> details, String network_id, String object_id, String object_kind, Long occurred_at_unix_ms, String operation_id, AuditOutcome outcome, String reason, String resource, ActivitySeverity severity, String summary) {
            this.action = action;
            this.actor = actor;
            this.actor_display_name = actor_display_name;
            this.actor_role = actor_role;
            this.audit_id = audit_id;
            this.category = category;
            this.details = details;
            this.network_id = network_id;
            this.object_id = object_id;
            this.object_kind = object_kind;
            this.occurred_at_unix_ms = occurred_at_unix_ms;
            this.operation_id = operation_id;
            this.outcome = outcome;
            this.reason = reason;
            this.resource = resource;
            this.severity = severity;
            this.summary = summary;
        }
    }

    /** DTO for AdminRecoveryApproval. */
    public static final class AdminRecoveryApproval {
        public final String signature;
        public final Long signed_at_unix_ms;
        public final String signer;
        public final String signer_public_key;

        public AdminRecoveryApproval(String signature, Long signed_at_unix_ms, String signer, String signer_public_key) {
            this.signature = signature;
            this.signed_at_unix_ms = signed_at_unix_ms;
            this.signer = signer;
            this.signer_public_key = signer_public_key;
        }
    }

    /** DTO for AdminRecoveryImpact. */
    public static final class AdminRecoveryImpact {
        public final List<String> administrators_added;
        public final List<String> administrators_removed;
        public final List<String> members_added;
        public final List<String> members_removed;
        public final String owner_after;
        public final String owner_before;

        public AdminRecoveryImpact(List<String> administrators_added, List<String> administrators_removed, List<String> members_added, List<String> members_removed, String owner_after, String owner_before) {
            this.administrators_added = administrators_added;
            this.administrators_removed = administrators_removed;
            this.members_added = members_added;
            this.members_removed = members_removed;
            this.owner_after = owner_after;
            this.owner_before = owner_before;
        }
    }

    /** DTO for AdminRecoveryProposal. */
    public static final class AdminRecoveryProposal {
        public final Long expires_at_unix_ms;
        public final String initiated_by;
        public final Long issued_at_unix_ms;
        public final String network_id;
        public final String nonce;
        public final AdminRecoveryReason reason;
        public final String request_id;
        public final AdminRecoveryRevocationPlan revocation;
        public final Integer schema_version;
        public final AdminRecoverySnapshot snapshot;
        public final AdminRecoveryTarget target;

        public AdminRecoveryProposal(Long expires_at_unix_ms, String initiated_by, Long issued_at_unix_ms, String network_id, String nonce, AdminRecoveryReason reason, String request_id, AdminRecoveryRevocationPlan revocation, Integer schema_version, AdminRecoverySnapshot snapshot, AdminRecoveryTarget target) {
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.initiated_by = initiated_by;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.network_id = network_id;
            this.nonce = nonce;
            this.reason = reason;
            this.request_id = request_id;
            this.revocation = revocation;
            this.schema_version = schema_version;
            this.snapshot = snapshot;
            this.target = target;
        }
    }

    /** DTO for AdminRecoveryRequest. */
    public static final class AdminRecoveryRequest {
        public final List<AdminRecoveryApproval> approvals;
        public final AdminRecoveryProposal proposal;

        public AdminRecoveryRequest(List<AdminRecoveryApproval> approvals, AdminRecoveryProposal proposal) {
            this.approvals = approvals;
            this.proposal = proposal;
        }
    }

    /** DTO for AdminRecoveryRevocationPlan. */
    public static final class AdminRecoveryRevocationPlan {
        public final Boolean old_sessions;
        public final Boolean pending_invitations;
        public final Boolean unconfirmed_writes;

        public AdminRecoveryRevocationPlan(Boolean old_sessions, Boolean pending_invitations, Boolean unconfirmed_writes) {
            this.old_sessions = old_sessions;
            this.pending_invitations = pending_invitations;
            this.unconfirmed_writes = unconfirmed_writes;
        }
    }

    /** DTO for AdminRecoverySnapshot. */
    public static final class AdminRecoverySnapshot {
        public final List<String> administrators;
        public final List<String> members;
        public final Long network_revision;
        public final String owner;
        public final String roster_digest;

        public AdminRecoverySnapshot(List<String> administrators, List<String> members, Long network_revision, String owner, String roster_digest) {
            this.administrators = administrators;
            this.members = members;
            this.network_revision = network_revision;
            this.owner = owner;
            this.roster_digest = roster_digest;
        }
    }

    /** DTO for AdminRecoveryStatusView. */
    public static final class AdminRecoveryStatusView {
        public final Boolean can_execute;
        public final String denial_key;
        public final Long expires_at_unix_ms;
        public final AdminRecoveryImpact impact;
        public final String initiator;
        public final Long issued_at_unix_ms;
        public final String network_id;
        public final List<String> participants;
        public final String request_id;
        public final Long required_signatures;
        public final AdminRecoveryRevocationPlan revocation;
        public final Long signature_count;
        public final AdminRecoveryState state;

        public AdminRecoveryStatusView(Boolean can_execute, String denial_key, Long expires_at_unix_ms, AdminRecoveryImpact impact, String initiator, Long issued_at_unix_ms, String network_id, List<String> participants, String request_id, Long required_signatures, AdminRecoveryRevocationPlan revocation, Long signature_count, AdminRecoveryState state) {
            this.can_execute = can_execute;
            this.denial_key = denial_key;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.impact = impact;
            this.initiator = initiator;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.network_id = network_id;
            this.participants = participants;
            this.request_id = request_id;
            this.required_signatures = required_signatures;
            this.revocation = revocation;
            this.signature_count = signature_count;
            this.state = state;
        }
    }

    /** DTO for AdminRecoveryTarget. */
    public static final class AdminRecoveryTarget {
        public final List<String> administrators;
        public final List<String> members;
        public final String owner;

        public AdminRecoveryTarget(List<String> administrators, List<String> members, String owner) {
            this.administrators = administrators;
            this.members = members;
            this.owner = owner;
        }
    }

    /** DTO for ConfigurationApplyResult. */
    public static final class ConfigurationApplyResult {
        public final ConfigurationHistoryEntry audit;
        public final List<ConfigurationDiffEntry> diffs;
        public final ConfigurationDocument document;
        public final Boolean no_op;
        public final Long previous_revision;
        public final Long revision;

        public ConfigurationApplyResult(ConfigurationHistoryEntry audit, List<ConfigurationDiffEntry> diffs, ConfigurationDocument document, Boolean no_op, Long previous_revision, Long revision) {
            this.audit = audit;
            this.diffs = diffs;
            this.document = document;
            this.no_op = no_op;
            this.previous_revision = previous_revision;
            this.revision = revision;
        }
    }

    /** DTO for ConfigurationDiffEntry. */
    public static final class ConfigurationDiffEntry {
        public final Object after;
        public final Object before;
        public final String impact;
        public final String path;

        public ConfigurationDiffEntry(Object after, Object before, String impact, String path) {
            this.after = after;
            this.before = before;
            this.impact = impact;
            this.path = path;
        }
    }

    /** DTO for ConfigurationDocument. */
    public static final class ConfigurationDocument {
        public final Map<String, Object> networks;
        public final Long revision;
        public final Integer schema_version;

        public ConfigurationDocument(Map<String, Object> networks, Long revision, Integer schema_version) {
            this.networks = networks;
            this.revision = revision;
            this.schema_version = schema_version;
        }
    }

    /** DTO for ConfigurationHistoryEntry. */
    public static final class ConfigurationHistoryEntry {
        public final ConfigurationChangeAction action;
        public final String actor;
        public final List<String> changed_paths;
        public final String occurred_at;
        public final Long previous_revision;
        public final Long revision;
        public final String source;
        public final Long target_revision;
        public final String transaction_id;

        public ConfigurationHistoryEntry(ConfigurationChangeAction action, String actor, List<String> changed_paths, String occurred_at, Long previous_revision, Long revision, String source, Long target_revision, String transaction_id) {
            this.action = action;
            this.actor = actor;
            this.changed_paths = changed_paths;
            this.occurred_at = occurred_at;
            this.previous_revision = previous_revision;
            this.revision = revision;
            this.source = source;
            this.target_revision = target_revision;
            this.transaction_id = transaction_id;
        }
    }

    /** DTO for ConfigurationPreview. */
    public static final class ConfigurationPreview {
        public final Boolean can_apply;
        public final ConfigurationDocument candidate;
        public final Long candidate_revision;
        public final ConfigurationDocument current;
        public final Long current_revision;
        public final List<ConfigurationDiffEntry> diffs;
        public final Long expected_revision;
        public final Boolean has_changes;
        public final Boolean revision_conflict;
        public final List<ConfigurationValidationIssue> validation_errors;

        public ConfigurationPreview(Boolean can_apply, ConfigurationDocument candidate, Long candidate_revision, ConfigurationDocument current, Long current_revision, List<ConfigurationDiffEntry> diffs, Long expected_revision, Boolean has_changes, Boolean revision_conflict, List<ConfigurationValidationIssue> validation_errors) {
            this.can_apply = can_apply;
            this.candidate = candidate;
            this.candidate_revision = candidate_revision;
            this.current = current;
            this.current_revision = current_revision;
            this.diffs = diffs;
            this.expected_revision = expected_revision;
            this.has_changes = has_changes;
            this.revision_conflict = revision_conflict;
            this.validation_errors = validation_errors;
        }
    }

    /** DTO for ConfigurationValidationIssue. */
    public static final class ConfigurationValidationIssue {
        public final ConfigurationValidationCode code;
        public final String message;
        public final String path;

        public ConfigurationValidationIssue(ConfigurationValidationCode code, String message, String path) {
            this.code = code;
            this.message = message;
            this.path = path;
        }
    }

    /** DTO for ConfirmedTrafficDirectFallback. */
    public static final class ConfirmedTrafficDirectFallback {
        public final List<String> allowed_failures;
        public final Long confirmed_at_unix_ms;
        public final TrafficDefaultConfirmedBy confirmed_by;

        public ConfirmedTrafficDirectFallback(List<String> allowed_failures, Long confirmed_at_unix_ms, TrafficDefaultConfirmedBy confirmed_by) {
            this.allowed_failures = allowed_failures;
            this.confirmed_at_unix_ms = confirmed_at_unix_ms;
            this.confirmed_by = confirmed_by;
        }
    }

    /** DTO for CoordinatorCandidate. */
    public static final class CoordinatorCandidate {
        public final String node_id;
        public final Long priority;

        public CoordinatorCandidate(String node_id, Long priority) {
            this.node_id = node_id;
            this.priority = priority;
        }
    }

    /** DTO for CoordinatorCandidateConfig. */
    public static final class CoordinatorCandidateConfig {
        public final List<CoordinatorCandidate> candidates;
        public final Long effective_from_unix_ms;
        public final Long expires_at_unix_ms;
        public final String network_id;
        public final Long revision;
        public final Integer schema_version;
        public final String signature;
        public final String signer;
        public final String signer_public_key;

        public CoordinatorCandidateConfig(List<CoordinatorCandidate> candidates, Long effective_from_unix_ms, Long expires_at_unix_ms, String network_id, Long revision, Integer schema_version, String signature, String signer, String signer_public_key) {
            this.candidates = candidates;
            this.effective_from_unix_ms = effective_from_unix_ms;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.network_id = network_id;
            this.revision = revision;
            this.schema_version = schema_version;
            this.signature = signature;
            this.signer = signer;
            this.signer_public_key = signer_public_key;
        }
    }

    /** DTO for CoordinatorCandidateDeclaration. */
    public static final class CoordinatorCandidateDeclaration {
        public final Long candidate_config_revision;
        public final Long expires_at_unix_ms;
        public final String network_id;
        public final String node_id;
        public final String node_public_key;
        public final Long observed_at_unix_ms;
        public final CoordinatorPublicReachability public_reachability;
        public final CoordinatorCandidateResources resources;
        public final Integer schema_version;
        public final String signature;
        public final CoordinatorCandidateWillingness willingness;

        public CoordinatorCandidateDeclaration(Long candidate_config_revision, Long expires_at_unix_ms, String network_id, String node_id, String node_public_key, Long observed_at_unix_ms, CoordinatorPublicReachability public_reachability, CoordinatorCandidateResources resources, Integer schema_version, String signature, CoordinatorCandidateWillingness willingness) {
            this.candidate_config_revision = candidate_config_revision;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.network_id = network_id;
            this.node_id = node_id;
            this.node_public_key = node_public_key;
            this.observed_at_unix_ms = observed_at_unix_ms;
            this.public_reachability = public_reachability;
            this.resources = resources;
            this.schema_version = schema_version;
            this.signature = signature;
            this.willingness = willingness;
        }
    }

    /** DTO for CoordinatorCandidateResources. */
    public static final class CoordinatorCandidateResources {
        public final Integer cpu_cores;
        public final Long max_connections;
        public final Long memory_bytes;

        public CoordinatorCandidateResources(Integer cpu_cores, Long max_connections, Long memory_bytes) {
            this.cpu_cores = cpu_cores;
            this.max_connections = max_connections;
            this.memory_bytes = memory_bytes;
        }
    }

    /** DTO for CoordinatorCandidateStatus. */
    public static final class CoordinatorCandidateStatus {
        public final List<CoordinatorCandidateStatusEntry> candidates;
        public final CoordinatorCandidateConfig config;
        public final CoordinatorCandidateConfigState config_state;
        public final CoordinatorControlPlaneStatus control_plane;
        public final String current_leader;
        public final CoordinatorEmergencyState emergency;
        public final CoordinatorEmergencyLeaderStatus emergency_leader;
        public final Long generated_at_unix_ms;
        public final CoordinatorElectionSession latest_election;
        public final CoordinatorTerm latest_term;
        public final CoordinatorLeaseStatus lease;
        public final String network_id;

        public CoordinatorCandidateStatus(List<CoordinatorCandidateStatusEntry> candidates, CoordinatorCandidateConfig config, CoordinatorCandidateConfigState config_state, CoordinatorControlPlaneStatus control_plane, String current_leader, CoordinatorEmergencyState emergency, CoordinatorEmergencyLeaderStatus emergency_leader, Long generated_at_unix_ms, CoordinatorElectionSession latest_election, CoordinatorTerm latest_term, CoordinatorLeaseStatus lease, String network_id) {
            this.candidates = candidates;
            this.config = config;
            this.config_state = config_state;
            this.control_plane = control_plane;
            this.current_leader = current_leader;
            this.emergency = emergency;
            this.emergency_leader = emergency_leader;
            this.generated_at_unix_ms = generated_at_unix_ms;
            this.latest_election = latest_election;
            this.latest_term = latest_term;
            this.lease = lease;
            this.network_id = network_id;
        }
    }

    /** DTO for CoordinatorCandidateStatusEntry. */
    public static final class CoordinatorCandidateStatusEntry {
        public final CoordinatorCandidateDeclaration declaration;
        public final Boolean eligible_for_election;
        public final CoordinatorCandidateHealth health;
        public final String node_id;
        public final Long priority;
        public final String reason_code;

        public CoordinatorCandidateStatusEntry(CoordinatorCandidateDeclaration declaration, Boolean eligible_for_election, CoordinatorCandidateHealth health, String node_id, Long priority, String reason_code) {
            this.declaration = declaration;
            this.eligible_for_election = eligible_for_election;
            this.health = health;
            this.node_id = node_id;
            this.priority = priority;
            this.reason_code = reason_code;
        }
    }

    /** DTO for CoordinatorControlPlaneStatus. */
    public static final class CoordinatorControlPlaneStatus {
        public final Boolean governance_writable;
        public final CoordinatorQuorumStatus quorum;
        public final String reason_code;
        public final String state;

        public CoordinatorControlPlaneStatus(Boolean governance_writable, CoordinatorQuorumStatus quorum, String reason_code, String state) {
            this.governance_writable = governance_writable;
            this.quorum = quorum;
            this.reason_code = reason_code;
            this.state = state;
        }
    }

    /** DTO for CoordinatorElectionProposal. */
    public static final class CoordinatorElectionProposal {
        public final Long candidate_config_revision;
        public final List<String> candidate_group;
        public final Long expires_at_unix_ms;
        public final String leader;
        public final String network_id;
        public final String proposal_id;
        public final Long proposed_at_unix_ms;
        public final String proposer;
        public final String proposer_public_key;
        public final Integer schema_version;
        public final String signature;
        public final Long term;

        public CoordinatorElectionProposal(Long candidate_config_revision, List<String> candidate_group, Long expires_at_unix_ms, String leader, String network_id, String proposal_id, Long proposed_at_unix_ms, String proposer, String proposer_public_key, Integer schema_version, String signature, Long term) {
            this.candidate_config_revision = candidate_config_revision;
            this.candidate_group = candidate_group;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.leader = leader;
            this.network_id = network_id;
            this.proposal_id = proposal_id;
            this.proposed_at_unix_ms = proposed_at_unix_ms;
            this.proposer = proposer;
            this.proposer_public_key = proposer_public_key;
            this.schema_version = schema_version;
            this.signature = signature;
            this.term = term;
        }
    }

    /** DTO for CoordinatorElectionSession. */
    public static final class CoordinatorElectionSession {
        public final Long deadline_unix_ms;
        public final List<String> participants;
        public final CoordinatorElectionProposal proposal;
        public final String rejection_reason;
        public final CoordinatorTerm result_term;
        public final Integer schema_version;
        public final CoordinatorElectionStage stage;
        public final Long started_at_unix_ms;
        public final Long updated_at_unix_ms;
        public final List<CoordinatorElectionVote> votes;

        public CoordinatorElectionSession(Long deadline_unix_ms, List<String> participants, CoordinatorElectionProposal proposal, String rejection_reason, CoordinatorTerm result_term, Integer schema_version, CoordinatorElectionStage stage, Long started_at_unix_ms, Long updated_at_unix_ms, List<CoordinatorElectionVote> votes) {
            this.deadline_unix_ms = deadline_unix_ms;
            this.participants = participants;
            this.proposal = proposal;
            this.rejection_reason = rejection_reason;
            this.result_term = result_term;
            this.schema_version = schema_version;
            this.stage = stage;
            this.started_at_unix_ms = started_at_unix_ms;
            this.updated_at_unix_ms = updated_at_unix_ms;
            this.votes = votes;
        }
    }

    /** DTO for CoordinatorElectionVote. */
    public static final class CoordinatorElectionVote {
        public final Long candidate_config_revision;
        public final List<String> candidate_group;
        public final Long expires_at_unix_ms;
        public final Long issued_at_unix_ms;
        public final String leader;
        public final String network_id;
        public final Integer schema_version;
        public final String signature;
        public final Long term;
        public final String voter;
        public final String voter_public_key;

        public CoordinatorElectionVote(Long candidate_config_revision, List<String> candidate_group, Long expires_at_unix_ms, Long issued_at_unix_ms, String leader, String network_id, Integer schema_version, String signature, Long term, String voter, String voter_public_key) {
            this.candidate_config_revision = candidate_config_revision;
            this.candidate_group = candidate_group;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.leader = leader;
            this.network_id = network_id;
            this.schema_version = schema_version;
            this.signature = signature;
            this.term = term;
            this.voter = voter;
            this.voter_public_key = voter_public_key;
        }
    }

    /** DTO for CoordinatorEmergencyLeaderStatus. */
    public static final class CoordinatorEmergencyLeaderStatus {
        public final List<CoordinatorWriteKind> allowed_writes;
        public final Long candidate_config_revision;
        public final Boolean data_plane_allowed;
        public final Long emergency_epoch;
        public final Long expires_at_unix_ms;
        public final Boolean governance_writable;
        public final Long hard_expires_at_unix_ms;
        public final Boolean health_checks_allowed;
        public final Long issued_at_unix_ms;
        public final String leader;
        public final String network_id;
        public final Long remaining_ms;
        public final Boolean runtime_coordination_allowed;
        public final CoordinatorEmergencyLeaderState state;
        public final List<String> unavailable_candidates;

        public CoordinatorEmergencyLeaderStatus(List<CoordinatorWriteKind> allowed_writes, Long candidate_config_revision, Boolean data_plane_allowed, Long emergency_epoch, Long expires_at_unix_ms, Boolean governance_writable, Long hard_expires_at_unix_ms, Boolean health_checks_allowed, Long issued_at_unix_ms, String leader, String network_id, Long remaining_ms, Boolean runtime_coordination_allowed, CoordinatorEmergencyLeaderState state, List<String> unavailable_candidates) {
            this.allowed_writes = allowed_writes;
            this.candidate_config_revision = candidate_config_revision;
            this.data_plane_allowed = data_plane_allowed;
            this.emergency_epoch = emergency_epoch;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.governance_writable = governance_writable;
            this.hard_expires_at_unix_ms = hard_expires_at_unix_ms;
            this.health_checks_allowed = health_checks_allowed;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.leader = leader;
            this.network_id = network_id;
            this.remaining_ms = remaining_ms;
            this.runtime_coordination_allowed = runtime_coordination_allowed;
            this.state = state;
            this.unavailable_candidates = unavailable_candidates;
        }
    }

    /** DTO for CoordinatorLeaseStatus. */
    public static final class CoordinatorLeaseStatus {
        public final Long lease_expires_at_unix_ms;
        public final Long max_clock_skew_ms;
        public final Long observed_clock_skew_ms;
        public final String reason_code;
        public final Long remaining_ms;
        public final String state;

        public CoordinatorLeaseStatus(Long lease_expires_at_unix_ms, Long max_clock_skew_ms, Long observed_clock_skew_ms, String reason_code, Long remaining_ms, String state) {
            this.lease_expires_at_unix_ms = lease_expires_at_unix_ms;
            this.max_clock_skew_ms = max_clock_skew_ms;
            this.observed_clock_skew_ms = observed_clock_skew_ms;
            this.reason_code = reason_code;
            this.remaining_ms = remaining_ms;
            this.state = state;
        }
    }

    /** DTO for CoordinatorPublicReachability. */
    public static final class CoordinatorPublicReachability {
        public final String public_endpoint;
        public final Boolean reachable_via_relay;

        public CoordinatorPublicReachability(String public_endpoint, Boolean reachable_via_relay) {
            this.public_endpoint = public_endpoint;
            this.reachable_via_relay = reachable_via_relay;
        }
    }

    /** DTO for CoordinatorQuorumStatus. */
    public static final class CoordinatorQuorumStatus {
        public final Long participant_count;
        public final Long received_votes;
        public final Long required_votes;

        public CoordinatorQuorumStatus(Long participant_count, Long received_votes, Long required_votes) {
            this.participant_count = participant_count;
            this.received_votes = received_votes;
            this.required_votes = required_votes;
        }
    }

    /** DTO for CoordinatorTerm. */
    public static final class CoordinatorTerm {
        public final String authority;
        public final Long candidate_config_revision;
        public final List<String> candidate_group;
        public final Long expires_at_unix_ms;
        public final Long fencing_token;
        public final Long issued_at_unix_ms;
        public final String leader;
        public final List<String> majority_proof;
        public final List<CoordinatorElectionVote> majority_votes;
        public final String network_id;
        public final CoordinatorPhase phase;
        public final Long term;

        public CoordinatorTerm(String authority, Long candidate_config_revision, List<String> candidate_group, Long expires_at_unix_ms, Long fencing_token, Long issued_at_unix_ms, String leader, List<String> majority_proof, List<CoordinatorElectionVote> majority_votes, String network_id, CoordinatorPhase phase, Long term) {
            this.authority = authority;
            this.candidate_config_revision = candidate_config_revision;
            this.candidate_group = candidate_group;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.fencing_token = fencing_token;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.leader = leader;
            this.majority_proof = majority_proof;
            this.majority_votes = majority_votes;
            this.network_id = network_id;
            this.phase = phase;
            this.term = term;
        }
    }

    /** DTO for CoordinatorWriteCredential. */
    public static final class CoordinatorWriteCredential {
        public final Long fencing_token;
        public final String leader;
        public final String network_id;
        public final Long term;

        public CoordinatorWriteCredential(Long fencing_token, String leader, String network_id, Long term) {
            this.fencing_token = fencing_token;
            this.leader = leader;
            this.network_id = network_id;
            this.term = term;
        }
    }

    /** DTO for DomainActorRef. */
    public static final class DomainActorRef {
        public final String display;
        public final String node_id;

        public DomainActorRef(String display, String node_id) {
            this.display = display;
            this.node_id = node_id;
        }
    }

    /** DTO for DomainObjectRef. */
    public static final class DomainObjectRef {
        public final String id;
        public final ObjectKind kind;

        public DomainObjectRef(String id, ObjectKind kind) {
            this.id = id;
            this.kind = kind;
        }
    }

    /** DTO for DynamicGroupSelector. */
    public static final class DynamicGroupSelector {
        public final List<CapabilityKind> capabilities;
        public final List<String> nodes;
        public final List<NetworkRole> roles;

        public DynamicGroupSelector(List<CapabilityKind> capabilities, List<String> nodes, List<NetworkRole> roles) {
            this.capabilities = capabilities;
            this.nodes = nodes;
            this.roles = roles;
        }
    }

    /** DTO for EffectiveAccess. */
    public static final class EffectiveAccess {
        public final Boolean allowed;
        public final String code;
        public final Long evaluated_at_unix_ms;
        public final List<String> expired_grant_ids;
        public final EffectivePolicyLayer layer;
        public final Long local_policy_revision;
        public final List<String> matched_allow_rule_ids;
        public final List<String> matched_deny_rule_ids;
        public final Long network_acl_revision;
        public final EffectiveAccessReason reason;
        public final List<String> reauthentication_required_grant_ids;
        public final Boolean reauthentication_satisfied;
        public final List<String> revoked_grant_ids;
        public final String rule_id;

        public EffectiveAccess(Boolean allowed, String code, Long evaluated_at_unix_ms, List<String> expired_grant_ids, EffectivePolicyLayer layer, Long local_policy_revision, List<String> matched_allow_rule_ids, List<String> matched_deny_rule_ids, Long network_acl_revision, EffectiveAccessReason reason, List<String> reauthentication_required_grant_ids, Boolean reauthentication_satisfied, List<String> revoked_grant_ids, String rule_id) {
            this.allowed = allowed;
            this.code = code;
            this.evaluated_at_unix_ms = evaluated_at_unix_ms;
            this.expired_grant_ids = expired_grant_ids;
            this.layer = layer;
            this.local_policy_revision = local_policy_revision;
            this.matched_allow_rule_ids = matched_allow_rule_ids;
            this.matched_deny_rule_ids = matched_deny_rule_ids;
            this.network_acl_revision = network_acl_revision;
            this.reason = reason;
            this.reauthentication_required_grant_ids = reauthentication_required_grant_ids;
            this.reauthentication_satisfied = reauthentication_satisfied;
            this.revoked_grant_ids = revoked_grant_ids;
            this.rule_id = rule_id;
        }
    }

    /** DTO for ExitContributionAvailability. */
    public static final class ExitContributionAvailability {
        public final Boolean declared_available;
        public final Long observed_at_unix_ms;
        public final String reason_code;
        public final ExitAvailabilitySource source;
        public final ExitAvailabilityState state;

        public ExitContributionAvailability(Boolean declared_available, Long observed_at_unix_ms, String reason_code, ExitAvailabilitySource source, ExitAvailabilityState state) {
            this.declared_available = declared_available;
            this.observed_at_unix_ms = observed_at_unix_ms;
            this.reason_code = reason_code;
            this.source = source;
            this.state = state;
        }
    }

    /** DTO for ExitContributionRestrictions. */
    public static final class ExitContributionRestrictions {
        public final Long max_bandwidth_kbps;
        public final ExitContributionMemberScope members;
        public final List<ExitContributionTimeWindow> time_windows_utc;
        public final ExitContributionTrafficQuota traffic_quota;

        public ExitContributionRestrictions(Long max_bandwidth_kbps, ExitContributionMemberScope members, List<ExitContributionTimeWindow> time_windows_utc, ExitContributionTrafficQuota traffic_quota) {
            this.max_bandwidth_kbps = max_bandwidth_kbps;
            this.members = members;
            this.time_windows_utc = time_windows_utc;
            this.traffic_quota = traffic_quota;
        }
    }

    /** DTO for ExitContributionTimeWindow. */
    public static final class ExitContributionTimeWindow {
        public final Integer end_minute_utc;
        public final Integer start_minute_utc;
        public final List<Integer> weekdays;

        public ExitContributionTimeWindow(Integer end_minute_utc, Integer start_minute_utc, List<Integer> weekdays) {
            this.end_minute_utc = end_minute_utc;
            this.start_minute_utc = start_minute_utc;
            this.weekdays = weekdays;
        }
    }

    /** DTO for ExitContributionTrafficQuota. */
    public static final class ExitContributionTrafficQuota {
        public final Long max_bytes;
        public final ExitContributionQuotaPeriod period;

        public ExitContributionTrafficQuota(Long max_bytes, ExitContributionQuotaPeriod period) {
            this.max_bytes = max_bytes;
            this.period = period;
        }
    }

    /** DTO for ExitHealthAssessment. */
    public static final class ExitHealthAssessment {
        public final List<ExitHealthLayer> affected_layers;
        public final List<ExitHealthProtocol> affected_protocols;
        public final List<ExitHealthTarget> affected_targets;
        public final Boolean default_candidate;
        public final Long fresh_evidence_count;
        public final Long observed_at_unix_ms;
        public final String reason_code;
        public final ExitHealthSource source;
        public final ExitHealthState state;

        public ExitHealthAssessment(List<ExitHealthLayer> affected_layers, List<ExitHealthProtocol> affected_protocols, List<ExitHealthTarget> affected_targets, Boolean default_candidate, Long fresh_evidence_count, Long observed_at_unix_ms, String reason_code, ExitHealthSource source, ExitHealthState state) {
            this.affected_layers = affected_layers;
            this.affected_protocols = affected_protocols;
            this.affected_targets = affected_targets;
            this.default_candidate = default_candidate;
            this.fresh_evidence_count = fresh_evidence_count;
            this.observed_at_unix_ms = observed_at_unix_ms;
            this.reason_code = reason_code;
            this.source = source;
            this.state = state;
        }
    }

    /** DTO for ExitHealthEvidence. */
    public static final class ExitHealthEvidence {
        public final Long duration_ms;
        public final String error_code;
        public final ExitHealthLayer layer;
        public final Long observed_at_unix_ms;
        public final ExitHealthProtocol protocol;
        public final ExitHealthSource source;
        public final ExitHealthEvidenceState state;
        public final ExitHealthTarget target;

        public ExitHealthEvidence(Long duration_ms, String error_code, ExitHealthLayer layer, Long observed_at_unix_ms, ExitHealthProtocol protocol, ExitHealthSource source, ExitHealthEvidenceState state, ExitHealthTarget target) {
            this.duration_ms = duration_ms;
            this.error_code = error_code;
            this.layer = layer;
            this.observed_at_unix_ms = observed_at_unix_ms;
            this.protocol = protocol;
            this.source = source;
            this.state = state;
            this.target = target;
        }
    }

    /** DTO for ExitHealthRetest. */
    public static final class ExitHealthRetest {
        public final Long finished_at_unix_ms;
        public final ExitHealthRetestPhase phase;
        public final Long requested_at_unix_ms;
        public final Long started_at_unix_ms;

        public ExitHealthRetest(Long finished_at_unix_ms, ExitHealthRetestPhase phase, Long requested_at_unix_ms, Long started_at_unix_ms) {
            this.finished_at_unix_ms = finished_at_unix_ms;
            this.phase = phase;
            this.requested_at_unix_ms = requested_at_unix_ms;
            this.started_at_unix_ms = started_at_unix_ms;
        }
    }

    /** DTO for ExitHealthSnapshot. */
    public static final class ExitHealthSnapshot {
        public final List<ExitHealthEvidence> evidence;
        public final Long max_age_ms;
        public final ExitHealthRetest retest;

        public ExitHealthSnapshot(List<ExitHealthEvidence> evidence, Long max_age_ms, ExitHealthRetest retest) {
            this.evidence = evidence;
            this.max_age_ms = max_age_ms;
            this.retest = retest;
        }
    }

    /** DTO for ExitNodeCapabilities. */
    public static final class ExitNodeCapabilities {
        public final Boolean cleanup;
        public final Boolean ipv4_forwarding;
        public final Boolean ipv6_forwarding;
        public final Boolean nat;
        public final ExitNodePlatform platform;
        public final Integer schema_version;
        public final Boolean supported;
        public final List<ExitNodeUnsupportedReason> unsupported_reasons;

        public ExitNodeCapabilities(Boolean cleanup, Boolean ipv4_forwarding, Boolean ipv6_forwarding, Boolean nat, ExitNodePlatform platform, Integer schema_version, Boolean supported, List<ExitNodeUnsupportedReason> unsupported_reasons) {
            this.cleanup = cleanup;
            this.ipv4_forwarding = ipv4_forwarding;
            this.ipv6_forwarding = ipv6_forwarding;
            this.nat = nat;
            this.platform = platform;
            this.schema_version = schema_version;
            this.supported = supported;
            this.unsupported_reasons = unsupported_reasons;
        }
    }

    /** DTO for ExitSelectionCandidate. */
    public static final class ExitSelectionCandidate {
        public final ExitContributionAvailability availability;
        public final String exit;
        public final Boolean is_default;
        public final String reason_code;
        public final Boolean selectable;
        public final ExitSelectionSource source;

        public ExitSelectionCandidate(ExitContributionAvailability availability, String exit, Boolean is_default, String reason_code, Boolean selectable, ExitSelectionSource source) {
            this.availability = availability;
            this.exit = exit;
            this.is_default = is_default;
            this.reason_code = reason_code;
            this.selectable = selectable;
            this.source = source;
        }
    }

    /** DTO for ExitSelectionGroupRule. */
    public static final class ExitSelectionGroupRule {
        public final List<String> allow;
        public final List<String> deny;
        public final String group_id;
        public final List<String> members;

        public ExitSelectionGroupRule(List<String> allow, List<String> deny, String group_id, List<String> members) {
            this.allow = allow;
            this.deny = deny;
            this.group_id = group_id;
            this.members = members;
        }
    }

    /** DTO for ExitSelectionMemberRule. */
    public static final class ExitSelectionMemberRule {
        public final List<String> allow;
        public final List<String> deny;
        public final String node_id;

        public ExitSelectionMemberRule(List<String> allow, List<String> deny, String node_id) {
            this.allow = allow;
            this.deny = deny;
            this.node_id = node_id;
        }
    }

    /** DTO for ExitSelectionPolicy. */
    public static final class ExitSelectionPolicy {
        public final List<String> available_exits;
        public final String default_exit;
        public final List<String> denied_exits;
        public final List<ExitSelectionGroupRule> groups;
        public final List<ExitSelectionMemberRule> members;
        public final ExitSelectionMode mode;
        public final ExitSessionTransitionPolicy session_transition;

        public ExitSelectionPolicy(List<String> available_exits, String default_exit, List<String> denied_exits, List<ExitSelectionGroupRule> groups, List<ExitSelectionMemberRule> members, ExitSelectionMode mode, ExitSessionTransitionPolicy session_transition) {
            this.available_exits = available_exits;
            this.default_exit = default_exit;
            this.denied_exits = denied_exits;
            this.groups = groups;
            this.members = members;
            this.mode = mode;
            this.session_transition = session_transition;
        }
    }

    /** DTO for ExitSelectionResolution. */
    public static final class ExitSelectionResolution {
        public final List<ExitSelectionCandidate> candidates;
        public final String default_exit;
        public final String fixed_exit;
        public final ExitSelectionMode mode;
        public final Long policy_revision;
        public final List<String> selectable_exits;
        public final String selected_default;
        public final String subject;

        public ExitSelectionResolution(List<ExitSelectionCandidate> candidates, String default_exit, String fixed_exit, ExitSelectionMode mode, Long policy_revision, List<String> selectable_exits, String selected_default, String subject) {
            this.candidates = candidates;
            this.default_exit = default_exit;
            this.fixed_exit = fixed_exit;
            this.mode = mode;
            this.policy_revision = policy_revision;
            this.selectable_exits = selectable_exits;
            this.selected_default = selected_default;
            this.subject = subject;
        }
    }

    /** DTO for FieldPrivacyPolicy. */
    public static final class FieldPrivacyPolicy {
        public final Long effective_at_unix_ms;
        public final Long expires_at_unix_ms;
        public final Long issued_at_unix_ms;
        public final String network_id;
        public final Long revision;
        public final List<FieldVisibilityRule> rules;

        public FieldPrivacyPolicy(Long effective_at_unix_ms, Long expires_at_unix_ms, Long issued_at_unix_ms, String network_id, Long revision, List<FieldVisibilityRule> rules) {
            this.effective_at_unix_ms = effective_at_unix_ms;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.network_id = network_id;
            this.revision = revision;
            this.rules = rules;
        }
    }

    /** DTO for FieldVisibilityRule. */
    public static final class FieldVisibilityRule {
        public final PrivacyField field;
        public final FieldVisibility visibility;

        public FieldVisibilityRule(PrivacyField field, FieldVisibility visibility) {
            this.field = field;
            this.visibility = visibility;
        }
    }

    /** DTO for GroupCatalog. */
    public static final class GroupCatalog {
        public final List<NetworkGroup> groups;
        public final String network_id;
        public final Long revision;

        public GroupCatalog(List<NetworkGroup> groups, String network_id, Long revision) {
            this.groups = groups;
            this.network_id = network_id;
            this.revision = revision;
        }
    }

    /** DTO for GroupChangePreview. */
    public static final class GroupChangePreview {
        public final List<String> added_group_ids;
        public final Boolean applicable;
        public final Long base_revision;
        public final List<GroupReference> blocking_references;
        public final Long candidate_revision;
        public final Long identity_changes;
        public final List<GroupMemberChange> member_changes;
        public final List<MemberAccessChange> permission_impact;
        public final List<String> removed_group_ids;
        public final List<String> updated_group_ids;

        public GroupChangePreview(List<String> added_group_ids, Boolean applicable, Long base_revision, List<GroupReference> blocking_references, Long candidate_revision, Long identity_changes, List<GroupMemberChange> member_changes, List<MemberAccessChange> permission_impact, List<String> removed_group_ids, List<String> updated_group_ids) {
            this.added_group_ids = added_group_ids;
            this.applicable = applicable;
            this.base_revision = base_revision;
            this.blocking_references = blocking_references;
            this.candidate_revision = candidate_revision;
            this.identity_changes = identity_changes;
            this.member_changes = member_changes;
            this.permission_impact = permission_impact;
            this.removed_group_ids = removed_group_ids;
            this.updated_group_ids = updated_group_ids;
        }
    }

    /** DTO for GroupDelete. */
    public static final class GroupDelete {
        public final String group_id;
        public final String replacement;

        public GroupDelete(String group_id, String replacement) {
            this.group_id = group_id;
            this.replacement = replacement;
        }
    }

    /** DTO for GroupEvaluation. */
    public static final class GroupEvaluation {
        public final List<String> direct_members;
        public final String group_id;
        public final GroupKind kind;
        public final List<String> resolved_members;
        public final Map<String, Object> via;

        public GroupEvaluation(List<String> direct_members, String group_id, GroupKind kind, List<String> resolved_members, Map<String, Object> via) {
            this.direct_members = direct_members;
            this.group_id = group_id;
            this.kind = kind;
            this.resolved_members = resolved_members;
            this.via = via;
        }
    }

    /** DTO for GroupMemberChange. */
    public static final class GroupMemberChange {
        public final List<String> added_nodes;
        public final String group_id;
        public final List<String> removed_nodes;

        public GroupMemberChange(List<String> added_nodes, String group_id, List<String> removed_nodes) {
            this.added_nodes = added_nodes;
            this.group_id = group_id;
            this.removed_nodes = removed_nodes;
        }
    }

    /** DTO for GroupReference. */
    public static final class GroupReference {
        public final String group_id;
        public final GroupReferenceSource source;

        public GroupReference(String group_id, GroupReferenceSource source) {
            this.group_id = group_id;
            this.source = source;
        }
    }

    /** DTO for GroupRosterEntry. */
    public static final class GroupRosterEntry {
        public final String display_name;
        public final String node_id;

        public GroupRosterEntry(String display_name, String node_id) {
            this.display_name = display_name;
            this.node_id = node_id;
        }
    }

    /** DTO for InvitationPreview. */
    public static final class InvitationPreview {
        public final Boolean can_accept;
        public final List<CapabilityKind> capabilities;
        public final Boolean creates_permanent_membership;
        public final String denial_key;
        public final Long expires_at_unix_ms;
        public final String invitation_id;
        public final Long invitation_revision;
        public final String network_id;
        public final String network_name;
        public final Long network_revision;
        public final List<String> permission_changes;
        public final String preview_digest;
        public final Long remaining_uses;
        public final Boolean requires_recent_reauthentication;
        public final MembershipRole role;
        public final InvitationState state;
        public final MembershipTerms terms;
        public final String terms_hash;

        public InvitationPreview(Boolean can_accept, List<CapabilityKind> capabilities, Boolean creates_permanent_membership, String denial_key, Long expires_at_unix_ms, String invitation_id, Long invitation_revision, String network_id, String network_name, Long network_revision, List<String> permission_changes, String preview_digest, Long remaining_uses, Boolean requires_recent_reauthentication, MembershipRole role, InvitationState state, MembershipTerms terms, String terms_hash) {
            this.can_accept = can_accept;
            this.capabilities = capabilities;
            this.creates_permanent_membership = creates_permanent_membership;
            this.denial_key = denial_key;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.invitation_id = invitation_id;
            this.invitation_revision = invitation_revision;
            this.network_id = network_id;
            this.network_name = network_name;
            this.network_revision = network_revision;
            this.permission_changes = permission_changes;
            this.preview_digest = preview_digest;
            this.remaining_uses = remaining_uses;
            this.requires_recent_reauthentication = requires_recent_reauthentication;
            this.role = role;
            this.state = state;
            this.terms = terms;
            this.terms_hash = terms_hash;
        }
    }

    /** DTO for InvitationRecord. */
    public static final class InvitationRecord {
        public final List<CapabilityKind> capabilities;
        public final Long created_at_unix_ms;
        public final String created_by;
        public final Long expires_at_unix_ms;
        public final String invitation_id;
        public final Long max_uses;
        public final String network_id;
        public final Long revision;
        public final Long revoked_at_unix_ms;
        public final String revoked_by;
        public final MembershipRole role;
        public final Long used_count;

        public InvitationRecord(List<CapabilityKind> capabilities, Long created_at_unix_ms, String created_by, Long expires_at_unix_ms, String invitation_id, Long max_uses, String network_id, Long revision, Long revoked_at_unix_ms, String revoked_by, MembershipRole role, Long used_count) {
            this.capabilities = capabilities;
            this.created_at_unix_ms = created_at_unix_ms;
            this.created_by = created_by;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.invitation_id = invitation_id;
            this.max_uses = max_uses;
            this.network_id = network_id;
            this.revision = revision;
            this.revoked_at_unix_ms = revoked_at_unix_ms;
            this.revoked_by = revoked_by;
            this.role = role;
            this.used_count = used_count;
        }
    }

    /** DTO for InvitationRedeemRequest. */
    public static final class InvitationRedeemRequest {
        public final Long acknowledged_at_unix_ms;
        public final String code;
        public final Boolean exit_contribution_acknowledged;
        public final Long expected_invitation_revision;
        public final String invitation_id;
        public final String network_id;
        public final String preview_digest;
        public final String terms_hash;

        public InvitationRedeemRequest(Long acknowledged_at_unix_ms, String code, Boolean exit_contribution_acknowledged, Long expected_invitation_revision, String invitation_id, String network_id, String preview_digest, String terms_hash) {
            this.acknowledged_at_unix_ms = acknowledged_at_unix_ms;
            this.code = code;
            this.exit_contribution_acknowledged = exit_contribution_acknowledged;
            this.expected_invitation_revision = expected_invitation_revision;
            this.invitation_id = invitation_id;
            this.network_id = network_id;
            this.preview_digest = preview_digest;
            this.terms_hash = terms_hash;
        }
    }

    /** DTO for InvitationRedemption. */
    public static final class InvitationRedemption {
        public final Boolean already_redeemed;
        public final List<CapabilityKind> capabilities;
        public final Boolean grants_permanent_membership;
        public final String invitation_id;
        public final Long invitation_revision;
        public final String invited_by;
        public final Long joined_at_unix_ms;
        public final String network_id;
        public final Long network_revision;
        public final String node_id;
        public final MembershipRole role;

        public InvitationRedemption(Boolean already_redeemed, List<CapabilityKind> capabilities, Boolean grants_permanent_membership, String invitation_id, Long invitation_revision, String invited_by, Long joined_at_unix_ms, String network_id, Long network_revision, String node_id, MembershipRole role) {
            this.already_redeemed = already_redeemed;
            this.capabilities = capabilities;
            this.grants_permanent_membership = grants_permanent_membership;
            this.invitation_id = invitation_id;
            this.invitation_revision = invitation_revision;
            this.invited_by = invited_by;
            this.joined_at_unix_ms = joined_at_unix_ms;
            this.network_id = network_id;
            this.network_revision = network_revision;
            this.node_id = node_id;
            this.role = role;
        }
    }

    /** DTO for InvitationStatusView. */
    public static final class InvitationStatusView {
        public final InvitationRecord invitation;
        public final Long remaining_uses;
        public final InvitationState state;

        public InvitationStatusView(InvitationRecord invitation, Long remaining_uses, InvitationState state) {
            this.invitation = invitation;
            this.remaining_uses = remaining_uses;
            this.state = state;
        }
    }

    /** DTO for IssuedInvitation. */
    public static final class IssuedInvitation {
        public final String code;
        public final InvitationStatusView status;

        public IssuedInvitation(String code, InvitationStatusView status) {
            this.code = code;
            this.status = status;
        }
    }

    /** DTO for JoinApplicantProfile. */
    public static final class JoinApplicantProfile {
        public final String display_name;
        public final String node_id;
        public final String public_key_fingerprint;

        public JoinApplicantProfile(String display_name, String node_id, String public_key_fingerprint) {
            this.display_name = display_name;
            this.node_id = node_id;
            this.public_key_fingerprint = public_key_fingerprint;
        }
    }

    /** DTO for JoinRequest. */
    public static final class JoinRequest {
        public final JoinApplicantProfile applicant;
        public final Long approved_at_unix_ms;
        public final Long created_at_unix_ms;
        public final Long decided_at_unix_ms;
        public final Long expires_at_unix_ms;
        public final JoinRequestGrantPreview grant_preview;
        public final String information_request;
        public final String network_id;
        public final String reason;
        public final Long reason_retention_until_unix_ms;
        public final JoinRequestReasonVisibility reason_visibility;
        public final String request_id;
        public final String reviewer_node_id;
        public final Long revision;
        public final Integer schema_version;
        public final JoinRequestState state;
        public final MembershipTerms terms;
        public final Long updated_at_unix_ms;

        public JoinRequest(JoinApplicantProfile applicant, Long approved_at_unix_ms, Long created_at_unix_ms, Long decided_at_unix_ms, Long expires_at_unix_ms, JoinRequestGrantPreview grant_preview, String information_request, String network_id, String reason, Long reason_retention_until_unix_ms, JoinRequestReasonVisibility reason_visibility, String request_id, String reviewer_node_id, Long revision, Integer schema_version, JoinRequestState state, MembershipTerms terms, Long updated_at_unix_ms) {
            this.applicant = applicant;
            this.approved_at_unix_ms = approved_at_unix_ms;
            this.created_at_unix_ms = created_at_unix_ms;
            this.decided_at_unix_ms = decided_at_unix_ms;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.grant_preview = grant_preview;
            this.information_request = information_request;
            this.network_id = network_id;
            this.reason = reason;
            this.reason_retention_until_unix_ms = reason_retention_until_unix_ms;
            this.reason_visibility = reason_visibility;
            this.request_id = request_id;
            this.reviewer_node_id = reviewer_node_id;
            this.revision = revision;
            this.schema_version = schema_version;
            this.state = state;
            this.terms = terms;
            this.updated_at_unix_ms = updated_at_unix_ms;
        }
    }

    /** DTO for JoinRequestGrantPreview. */
    public static final class JoinRequestGrantPreview {
        public final List<CapabilityKind> capabilities;
        public final ExitContributionObligation exit_contribution;
        public final String exit_contribution_mode;
        public final String exit_contribution_scope;
        public final Boolean file_access;
        public final Boolean grants_data_plane_access;
        public final MembershipRole role;

        public JoinRequestGrantPreview(List<CapabilityKind> capabilities, ExitContributionObligation exit_contribution, String exit_contribution_mode, String exit_contribution_scope, Boolean file_access, Boolean grants_data_plane_access, MembershipRole role) {
            this.capabilities = capabilities;
            this.exit_contribution = exit_contribution;
            this.exit_contribution_mode = exit_contribution_mode;
            this.exit_contribution_scope = exit_contribution_scope;
            this.file_access = file_access;
            this.grants_data_plane_access = grants_data_plane_access;
            this.role = role;
        }
    }

    /** DTO for LeakDetectionAssessment. */
    public static final class LeakDetectionAssessment {
        public final List<LeakDetectionProtocol> affected_protocols;
        public final List<LeakDetectionTarget> affected_targets;
        public final Boolean fail_closed_required;
        public final String reason_code;
        public final LeakDetectionState state;

        public LeakDetectionAssessment(List<LeakDetectionProtocol> affected_protocols, List<LeakDetectionTarget> affected_targets, Boolean fail_closed_required, String reason_code, LeakDetectionState state) {
            this.affected_protocols = affected_protocols;
            this.affected_targets = affected_targets;
            this.fail_closed_required = fail_closed_required;
            this.reason_code = reason_code;
            this.state = state;
        }
    }

    /** DTO for LeakDetectionEnvironment. */
    public static final class LeakDetectionEnvironment {
        public final LeakDetectionDnsMode dns_mode;
        public final Boolean ipv4_carrier_available;
        public final Boolean ipv6_carrier_available;
        public final LeakDetectionPlatform platform;
        public final Boolean protected_path_active;

        public LeakDetectionEnvironment(LeakDetectionDnsMode dns_mode, Boolean ipv4_carrier_available, Boolean ipv6_carrier_available, LeakDetectionPlatform platform, Boolean protected_path_active) {
            this.dns_mode = dns_mode;
            this.ipv4_carrier_available = ipv4_carrier_available;
            this.ipv6_carrier_available = ipv6_carrier_available;
            this.platform = platform;
            this.protected_path_active = protected_path_active;
        }
    }

    /** DTO for LeakDetectionEvidence. */
    public static final class LeakDetectionEvidence {
        public final Long duration_ms;
        public final String error_code;
        public final LeakDetectionIsolationAction isolation_action;
        public final Long observed_at_unix_ms;
        public final LeakDetectionSource source;
        public final LeakDetectionEvidenceState state;
        public final LeakDetectionTarget target;

        public LeakDetectionEvidence(Long duration_ms, String error_code, LeakDetectionIsolationAction isolation_action, Long observed_at_unix_ms, LeakDetectionSource source, LeakDetectionEvidenceState state, LeakDetectionTarget target) {
            this.duration_ms = duration_ms;
            this.error_code = error_code;
            this.isolation_action = isolation_action;
            this.observed_at_unix_ms = observed_at_unix_ms;
            this.source = source;
            this.state = state;
            this.target = target;
        }
    }

    /** DTO for LeakDetectionSnapshot. */
    public static final class LeakDetectionSnapshot {
        public final LeakDetectionEnvironment environment;
        public final List<LeakDetectionEvidence> evidence;
        public final Long generated_at_unix_ms;
        public final Long max_age_ms;

        public LeakDetectionSnapshot(LeakDetectionEnvironment environment, List<LeakDetectionEvidence> evidence, Long generated_at_unix_ms, Long max_age_ms) {
            this.environment = environment;
            this.evidence = evidence;
            this.generated_at_unix_ms = generated_at_unix_ms;
            this.max_age_ms = max_age_ms;
        }
    }

    /** DTO for LocalExitCapabilitySnapshot. */
    public static final class LocalExitCapabilitySnapshot {
        public final Long active_clients;
        public final Boolean healthy;
        public final Long last_transition_at_unix_ms;
        public final Boolean network_allowed;
        public final Boolean owner_exit_enabled;
        public final NodeProblem problem;
        public final LocalExitCapabilityStage stage;
        public final Long total_clients;

        public LocalExitCapabilitySnapshot(Long active_clients, Boolean healthy, Long last_transition_at_unix_ms, Boolean network_allowed, Boolean owner_exit_enabled, NodeProblem problem, LocalExitCapabilityStage stage, Long total_clients) {
            this.active_clients = active_clients;
            this.healthy = healthy;
            this.last_transition_at_unix_ms = last_transition_at_unix_ms;
            this.network_allowed = network_allowed;
            this.owner_exit_enabled = owner_exit_enabled;
            this.problem = problem;
            this.stage = stage;
            this.total_clients = total_clients;
        }
    }

    /** DTO for MemberAccessChange. */
    public static final class MemberAccessChange {
        public final AccessDecisionView after;
        public final AccessDecisionView before;
        public final String node_id;

        public MemberAccessChange(AccessDecisionView after, AccessDecisionView before, String node_id) {
            this.after = after;
            this.before = before;
            this.node_id = node_id;
        }
    }

    /** DTO for MemberLifecycleChange. */
    public static final class MemberLifecycleChange {
        public final Long access_epoch;
        public final Boolean access_revoked;
        public final MemberLifecycleAction action;
        public final String audit_id;
        public final Boolean idempotent;
        public final String network_id;
        public final String operation_id;
        public final Boolean requires_reapproval;
        public final Boolean requires_reauthentication;
        public final Long revision;
        public final MemberLifecycleStatus status;
        public final String target_node_id;

        public MemberLifecycleChange(Long access_epoch, Boolean access_revoked, MemberLifecycleAction action, String audit_id, Boolean idempotent, String network_id, String operation_id, Boolean requires_reapproval, Boolean requires_reauthentication, Long revision, MemberLifecycleStatus status, String target_node_id) {
            this.access_epoch = access_epoch;
            this.access_revoked = access_revoked;
            this.action = action;
            this.audit_id = audit_id;
            this.idempotent = idempotent;
            this.network_id = network_id;
            this.operation_id = operation_id;
            this.requires_reapproval = requires_reapproval;
            this.requires_reauthentication = requires_reauthentication;
            this.revision = revision;
            this.status = status;
            this.target_node_id = target_node_id;
        }
    }

    /** DTO for MemberRemovalPreview. */
    public static final class MemberRemovalPreview {
        public final Long access_epoch;
        public final List<CapabilityKind> active_capabilities;
        public final Boolean can_remove;
        public final Boolean credentials_revoked;
        public final String denial_key;
        public final String display_name;
        public final Boolean file_access_revoked;
        public final List<String> impact_keys;
        public final Boolean incomplete_transfers_resume_blocked;
        public final MemberLifecycleStatus lifecycle_state;
        public final Boolean local_files_deleted;
        public final Boolean network_access_revoked;
        public final String network_id;
        public final Boolean old_access_epoch_invalidated;
        public final NetworkMemberPresence presence;
        public final Long revision;
        public final MembershipRole role;
        public final Boolean safe_undo_requires_reapproval;
        public final Boolean safe_undo_restores_old_credentials;
        public final NetworkMemberStatus status;
        public final String target_node_id;

        public MemberRemovalPreview(Long access_epoch, List<CapabilityKind> active_capabilities, Boolean can_remove, Boolean credentials_revoked, String denial_key, String display_name, Boolean file_access_revoked, List<String> impact_keys, Boolean incomplete_transfers_resume_blocked, MemberLifecycleStatus lifecycle_state, Boolean local_files_deleted, Boolean network_access_revoked, String network_id, Boolean old_access_epoch_invalidated, NetworkMemberPresence presence, Long revision, MembershipRole role, Boolean safe_undo_requires_reapproval, Boolean safe_undo_restores_old_credentials, NetworkMemberStatus status, String target_node_id) {
            this.access_epoch = access_epoch;
            this.active_capabilities = active_capabilities;
            this.can_remove = can_remove;
            this.credentials_revoked = credentials_revoked;
            this.denial_key = denial_key;
            this.display_name = display_name;
            this.file_access_revoked = file_access_revoked;
            this.impact_keys = impact_keys;
            this.incomplete_transfers_resume_blocked = incomplete_transfers_resume_blocked;
            this.lifecycle_state = lifecycle_state;
            this.local_files_deleted = local_files_deleted;
            this.network_access_revoked = network_access_revoked;
            this.network_id = network_id;
            this.old_access_epoch_invalidated = old_access_epoch_invalidated;
            this.presence = presence;
            this.revision = revision;
            this.role = role;
            this.safe_undo_requires_reapproval = safe_undo_requires_reapproval;
            this.safe_undo_restores_old_credentials = safe_undo_restores_old_credentials;
            this.status = status;
            this.target_node_id = target_node_id;
        }
    }

    /** DTO for MembershipTerms. */
    public static final class MembershipTerms {
        public final ExitContributionObligation exit_contribution;
        public final String exit_contribution_mode;
        public final String exit_contribution_scope;
        public final Long member_limit;
        public final Long network_policy_revision;
        public final Long privacy_policy_revision;

        public MembershipTerms(ExitContributionObligation exit_contribution, String exit_contribution_mode, String exit_contribution_scope, Long member_limit, Long network_policy_revision, Long privacy_policy_revision) {
            this.exit_contribution = exit_contribution;
            this.exit_contribution_mode = exit_contribution_mode;
            this.exit_contribution_scope = exit_contribution_scope;
            this.member_limit = member_limit;
            this.network_policy_revision = network_policy_revision;
            this.privacy_policy_revision = privacy_policy_revision;
        }
    }

    /** DTO for NetworkAcl. */
    public static final class NetworkAcl {
        public final Long expires_at_unix_ms;
        public final List<NetworkAclGrant> grants;
        public final Long issued_at_unix_ms;
        public final String network_id;
        public final RelayLimitPolicy relay_limits;
        public final Long revision;
        public final List<PermissionRule> rules;

        public NetworkAcl(Long expires_at_unix_ms, List<NetworkAclGrant> grants, Long issued_at_unix_ms, String network_id, RelayLimitPolicy relay_limits, Long revision, List<PermissionRule> rules) {
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.grants = grants;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.network_id = network_id;
            this.relay_limits = relay_limits;
            this.revision = revision;
            this.rules = rules;
        }
    }

    /** DTO for NetworkAclGrant. */
    public static final class NetworkAclGrant {
        public final List<PolicyAction> actions;
        public final Long expires_at_unix_ms;
        public final String grant_id;
        public final Long issued_at_unix_ms;
        public final Boolean requires_recent_reauthentication;
        public final List<ResourceKind> resources;
        public final Long revoked_at_unix_ms;
        public final String revoked_by;
        public final List<SubjectSelector> subjects;

        public NetworkAclGrant(List<PolicyAction> actions, Long expires_at_unix_ms, String grant_id, Long issued_at_unix_ms, Boolean requires_recent_reauthentication, List<ResourceKind> resources, Long revoked_at_unix_ms, String revoked_by, List<SubjectSelector> subjects) {
            this.actions = actions;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.grant_id = grant_id;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.requires_recent_reauthentication = requires_recent_reauthentication;
            this.resources = resources;
            this.revoked_at_unix_ms = revoked_at_unix_ms;
            this.revoked_by = revoked_by;
            this.subjects = subjects;
        }
    }

    /** DTO for NetworkAdminProfileProjection. */
    public static final class NetworkAdminProfileProjection {
        public final Long administrator_count;
        public final Long member_count;
        public final Long policy_revision;
        public final NetworkPublicProfileDocument profile;
        public final Long revision;

        public NetworkAdminProfileProjection(Long administrator_count, Long member_count, Long policy_revision, NetworkPublicProfileDocument profile, Long revision) {
            this.administrator_count = administrator_count;
            this.member_count = member_count;
            this.policy_revision = policy_revision;
            this.profile = profile;
            this.revision = revision;
        }
    }

    /** DTO for NetworkDiscoveryDocument. */
    public static final class NetworkDiscoveryDocument {
        public final List<String> administrators;
        public final List<CapabilityKind> capability_summary;
        public final List<NetworkEndpoint> endpoints;
        public final ExitContributionObligation exit_contribution;
        public final String exit_contribution_mode;
        public final String exit_contribution_scope;
        public final Long expires_at_unix_ms;
        public final Long issued_at_unix_ms;
        public final String join_mode;
        public final String language;
        public final Long member_count;
        public final Long member_limit;
        public final String name;
        public final String network_id;
        public final String owner;
        public final Long policy_revision;
        public final List<String> privacy_changes;
        public final Long privacy_policy_revision;
        public final String public_key;
        public final String publisher;
        public final String purpose;
        public final String region;
        public final Long revision;
        public final Long revoked_at_unix_ms;
        public final Integer schema_version;
        public final List<String> tags;
        public final NetworkVisibility visibility;

        public NetworkDiscoveryDocument(List<String> administrators, List<CapabilityKind> capability_summary, List<NetworkEndpoint> endpoints, ExitContributionObligation exit_contribution, String exit_contribution_mode, String exit_contribution_scope, Long expires_at_unix_ms, Long issued_at_unix_ms, String join_mode, String language, Long member_count, Long member_limit, String name, String network_id, String owner, Long policy_revision, List<String> privacy_changes, Long privacy_policy_revision, String public_key, String publisher, String purpose, String region, Long revision, Long revoked_at_unix_ms, Integer schema_version, List<String> tags, NetworkVisibility visibility) {
            this.administrators = administrators;
            this.capability_summary = capability_summary;
            this.endpoints = endpoints;
            this.exit_contribution = exit_contribution;
            this.exit_contribution_mode = exit_contribution_mode;
            this.exit_contribution_scope = exit_contribution_scope;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.join_mode = join_mode;
            this.language = language;
            this.member_count = member_count;
            this.member_limit = member_limit;
            this.name = name;
            this.network_id = network_id;
            this.owner = owner;
            this.policy_revision = policy_revision;
            this.privacy_changes = privacy_changes;
            this.privacy_policy_revision = privacy_policy_revision;
            this.public_key = public_key;
            this.publisher = publisher;
            this.purpose = purpose;
            this.region = region;
            this.revision = revision;
            this.revoked_at_unix_ms = revoked_at_unix_ms;
            this.schema_version = schema_version;
            this.tags = tags;
            this.visibility = visibility;
        }
    }

    /** DTO for NetworkDiscoveryRecord. */
    public static final class NetworkDiscoveryRecord {
        public final NetworkDiscoveryDocument document;
        public final String signature;

        public NetworkDiscoveryRecord(NetworkDiscoveryDocument document, String signature) {
            this.document = document;
            this.signature = signature;
        }
    }

    /** DTO for NetworkEndpoint. */
    public static final class NetworkEndpoint {
        public final String host;
        public final Integer port;
        public final DiscoveryTransport transport;

        public NetworkEndpoint(String host, Integer port, DiscoveryTransport transport) {
            this.host = host;
            this.port = port;
            this.transport = transport;
        }
    }

    /** DTO for NetworkGroup. */
    public static final class NetworkGroup {
        public final GroupDefinition definition;
        public final String group_id;
        public final String name;
        public final String network_id;

        public NetworkGroup(GroupDefinition definition, String group_id, String name, String network_id) {
            this.definition = definition;
            this.group_id = group_id;
            this.name = name;
            this.network_id = network_id;
        }
    }

    /** DTO for NetworkGroupAclImpact. */
    public static final class NetworkGroupAclImpact {
        public final PolicyAction action;
        public final AccessDecisionView after;
        public final AccessDecisionView before;
        public final String node_id;
        public final ResourceKind resource;

        public NetworkGroupAclImpact(PolicyAction action, AccessDecisionView after, AccessDecisionView before, String node_id, ResourceKind resource) {
            this.action = action;
            this.after = after;
            this.before = before;
            this.node_id = node_id;
            this.resource = resource;
        }
    }

    /** DTO for NetworkGroupChange. */
    public static final class NetworkGroupChange {
        public final NetworkGroupEdit edit;
        public final Long expected_revision;
        public final String network_id;

        public NetworkGroupChange(NetworkGroupEdit edit, Long expected_revision, String network_id) {
            this.edit = edit;
            this.expected_revision = expected_revision;
            this.network_id = network_id;
        }
    }

    /** DTO for NetworkGroupPreview. */
    public static final class NetworkGroupPreview {
        public final List<NetworkGroupAclImpact> acl_impact;
        public final List<String> affected_rule_ids;
        public final GroupChangePreview changes;
        public final String network_id;

        public NetworkGroupPreview(List<NetworkGroupAclImpact> acl_impact, List<String> affected_rule_ids, GroupChangePreview changes, String network_id) {
            this.acl_impact = acl_impact;
            this.affected_rule_ids = affected_rule_ids;
            this.changes = changes;
            this.network_id = network_id;
        }
    }

    /** DTO for NetworkGroupState. */
    public static final class NetworkGroupState {
        public final List<GroupRosterEntry> available_members;
        public final Boolean can_rollback;
        public final GroupCatalog catalog;
        public final List<GroupEvaluation> evaluations;

        public NetworkGroupState(List<GroupRosterEntry> available_members, Boolean can_rollback, GroupCatalog catalog, List<GroupEvaluation> evaluations) {
            this.available_members = available_members;
            this.can_rollback = can_rollback;
            this.catalog = catalog;
            this.evaluations = evaluations;
        }
    }

    /** DTO for NetworkJoinPreview. */
    public static final class NetworkJoinPreview {
        public final Long expires_at_unix_ms;
        public final Long issued_at_unix_ms;
        public final String join_mode;
        public final String network_id;
        public final String network_name;
        public final String owner;
        public final Long policy_revision;
        public final String preview_digest;
        public final Long privacy_policy_revision;
        public final String public_key;
        public final Long revision;
        public final String signature;
        public final NetworkJoinTerms terms;
        public final String terms_hash;

        public NetworkJoinPreview(Long expires_at_unix_ms, Long issued_at_unix_ms, String join_mode, String network_id, String network_name, String owner, Long policy_revision, String preview_digest, Long privacy_policy_revision, String public_key, Long revision, String signature, NetworkJoinTerms terms, String terms_hash) {
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.join_mode = join_mode;
            this.network_id = network_id;
            this.network_name = network_name;
            this.owner = owner;
            this.policy_revision = policy_revision;
            this.preview_digest = preview_digest;
            this.privacy_policy_revision = privacy_policy_revision;
            this.public_key = public_key;
            this.revision = revision;
            this.signature = signature;
            this.terms = terms;
            this.terms_hash = terms_hash;
        }
    }

    /** DTO for NetworkJoinTerms. */
    public static final class NetworkJoinTerms {
        public final ExitContributionObligation exit_contribution;
        public final String exit_contribution_mode;
        public final String exit_contribution_scope;
        public final Long member_limit;
        public final Long network_policy_revision;
        public final Long privacy_policy_revision;

        public NetworkJoinTerms(ExitContributionObligation exit_contribution, String exit_contribution_mode, String exit_contribution_scope, Long member_limit, Long network_policy_revision, Long privacy_policy_revision) {
            this.exit_contribution = exit_contribution;
            this.exit_contribution_mode = exit_contribution_mode;
            this.exit_contribution_scope = exit_contribution_scope;
            this.member_limit = member_limit;
            this.network_policy_revision = network_policy_revision;
            this.privacy_policy_revision = privacy_policy_revision;
        }
    }

    /** DTO for NetworkLocalSecretProjection. */
    public static final class NetworkLocalSecretProjection {
        public final Boolean identity_present;
        public final String public_key_fingerprint;
        public final Boolean secret_material_included;
        public final String storage;

        public NetworkLocalSecretProjection(Boolean identity_present, String public_key_fingerprint, Boolean secret_material_included, String storage) {
            this.identity_present = identity_present;
            this.public_key_fingerprint = public_key_fingerprint;
            this.secret_material_included = secret_material_included;
            this.storage = storage;
        }
    }

    /** DTO for NetworkMember. */
    public static final class NetworkMember {
        public final Long access_epoch;
        public final List<MemberLifecycleAction> available_actions;
        public final List<CapabilityKind> capabilities;
        public final String display_name;
        public final ExitContributionAvailability exit_availability;
        public final List<NetworkMemberGroup> groups;
        public final String identity_fingerprint;
        public final Long joined_at_unix_ms;
        public final MemberLifecycleStatus lifecycle_state;
        public final String node_id;
        public final NetworkMemberPresence presence;
        public final Long revision;
        public final MembershipRole role;
        public final NetworkMemberStatus status;

        public NetworkMember(Long access_epoch, List<MemberLifecycleAction> available_actions, List<CapabilityKind> capabilities, String display_name, ExitContributionAvailability exit_availability, List<NetworkMemberGroup> groups, String identity_fingerprint, Long joined_at_unix_ms, MemberLifecycleStatus lifecycle_state, String node_id, NetworkMemberPresence presence, Long revision, MembershipRole role, NetworkMemberStatus status) {
            this.access_epoch = access_epoch;
            this.available_actions = available_actions;
            this.capabilities = capabilities;
            this.display_name = display_name;
            this.exit_availability = exit_availability;
            this.groups = groups;
            this.identity_fingerprint = identity_fingerprint;
            this.joined_at_unix_ms = joined_at_unix_ms;
            this.lifecycle_state = lifecycle_state;
            this.node_id = node_id;
            this.presence = presence;
            this.revision = revision;
            this.role = role;
            this.status = status;
        }
    }

    /** DTO for NetworkMemberDirectory. */
    public static final class NetworkMemberDirectory {
        public final Boolean can_manage_members;
        public final List<CapabilityKind> capability_declarations;
        public final ExitSelectionPolicy exit_selection_policy;
        public final Long exit_selection_policy_revision;
        public final Long generated_at_unix_ms;
        public final List<NetworkMember> members;
        public final String network_id;
        public final Long network_revision;
        public final MembershipRole viewer_role;

        public NetworkMemberDirectory(Boolean can_manage_members, List<CapabilityKind> capability_declarations, ExitSelectionPolicy exit_selection_policy, Long exit_selection_policy_revision, Long generated_at_unix_ms, List<NetworkMember> members, String network_id, Long network_revision, MembershipRole viewer_role) {
            this.can_manage_members = can_manage_members;
            this.capability_declarations = capability_declarations;
            this.exit_selection_policy = exit_selection_policy;
            this.exit_selection_policy_revision = exit_selection_policy_revision;
            this.generated_at_unix_ms = generated_at_unix_ms;
            this.members = members;
            this.network_id = network_id;
            this.network_revision = network_revision;
            this.viewer_role = viewer_role;
        }
    }

    /** DTO for NetworkMemberPresence. */
    public static final class NetworkMemberPresence {
        public final Long observed_at_unix_ms;
        public final NetworkMemberObservationSource source;
        public final NetworkMemberOnlineState state;

        public NetworkMemberPresence(Long observed_at_unix_ms, NetworkMemberObservationSource source, NetworkMemberOnlineState state) {
            this.observed_at_unix_ms = observed_at_unix_ms;
            this.source = source;
            this.state = state;
        }
    }

    /** DTO for NetworkMemberProfileProjection. */
    public static final class NetworkMemberProfileProjection {
        public final Long administrator_count;
        public final Long member_count;
        public final NetworkPublicProfileDocument profile;

        public NetworkMemberProfileProjection(Long administrator_count, Long member_count, NetworkPublicProfileDocument profile) {
            this.administrator_count = administrator_count;
            this.member_count = member_count;
            this.profile = profile;
        }
    }

    /** DTO for NetworkProfileApplyResult. */
    public static final class NetworkProfileApplyResult {
        public final Long applied_at_unix_ms;
        public final String audit_action;
        public final List<String> changed_paths;
        public final String network_name;
        public final Long previous_revision;
        public final NetworkProfileProjections projections;
        public final Long revision;
        public final NetworkPublicProfileRecord signed_profile;
        public final List<NetworkProfileWarning> warnings;

        public NetworkProfileApplyResult(Long applied_at_unix_ms, String audit_action, List<String> changed_paths, String network_name, Long previous_revision, NetworkProfileProjections projections, Long revision, NetworkPublicProfileRecord signed_profile, List<NetworkProfileWarning> warnings) {
            this.applied_at_unix_ms = applied_at_unix_ms;
            this.audit_action = audit_action;
            this.changed_paths = changed_paths;
            this.network_name = network_name;
            this.previous_revision = previous_revision;
            this.projections = projections;
            this.revision = revision;
            this.signed_profile = signed_profile;
            this.warnings = warnings;
        }
    }

    /** DTO for NetworkProfileDiffEntry. */
    public static final class NetworkProfileDiffEntry {
        public final String after;
        public final String before;
        public final String path;

        public NetworkProfileDiffEntry(String after, String before, String path) {
            this.after = after;
            this.before = before;
            this.path = path;
        }
    }

    /** DTO for NetworkProfilePreview. */
    public static final class NetworkProfilePreview {
        public final Boolean can_apply;
        public final Long candidate_revision;
        public final Boolean conflict;
        public final Long current_revision;
        public final List<NetworkProfileDiffEntry> diff;
        public final Long expected_revision;
        public final String network_name;
        public final NetworkProfileProjections projections;
        public final List<NetworkProfileWarning> warnings;

        public NetworkProfilePreview(Boolean can_apply, Long candidate_revision, Boolean conflict, Long current_revision, List<NetworkProfileDiffEntry> diff, Long expected_revision, String network_name, NetworkProfileProjections projections, List<NetworkProfileWarning> warnings) {
            this.can_apply = can_apply;
            this.candidate_revision = candidate_revision;
            this.conflict = conflict;
            this.current_revision = current_revision;
            this.diff = diff;
            this.expected_revision = expected_revision;
            this.network_name = network_name;
            this.projections = projections;
            this.warnings = warnings;
        }
    }

    /** DTO for NetworkProfileProjections. */
    public static final class NetworkProfileProjections {
        public final NetworkAdminProfileProjection administrator_view;
        public final NetworkLocalSecretProjection local_secret;
        public final NetworkMemberProfileProjection member_view;
        public final NetworkPublicProfileProjection public_card;

        public NetworkProfileProjections(NetworkAdminProfileProjection administrator_view, NetworkLocalSecretProjection local_secret, NetworkMemberProfileProjection member_view, NetworkPublicProfileProjection public_card) {
            this.administrator_view = administrator_view;
            this.local_secret = local_secret;
            this.member_view = member_view;
            this.public_card = public_card;
        }
    }

    /** DTO for NetworkProfileUpdate. */
    public static final class NetworkProfileUpdate {
        public final List<CapabilityKind> capability_declarations;
        public final ExitContributionObligation exit_contribution;
        public final String exit_contribution_mode;
        public final String exit_contribution_scope;
        public final ExitSelectionPolicy exit_selection_policy;
        public final String icon;
        public final String join_mode;
        public final String language;
        public final String purpose;
        public final String region;
        public final List<String> tags;
        public final NetworkVisibility visibility;

        public NetworkProfileUpdate(List<CapabilityKind> capability_declarations, ExitContributionObligation exit_contribution, String exit_contribution_mode, String exit_contribution_scope, ExitSelectionPolicy exit_selection_policy, String icon, String join_mode, String language, String purpose, String region, List<String> tags, NetworkVisibility visibility) {
            this.capability_declarations = capability_declarations;
            this.exit_contribution = exit_contribution;
            this.exit_contribution_mode = exit_contribution_mode;
            this.exit_contribution_scope = exit_contribution_scope;
            this.exit_selection_policy = exit_selection_policy;
            this.icon = icon;
            this.join_mode = join_mode;
            this.language = language;
            this.purpose = purpose;
            this.region = region;
            this.tags = tags;
            this.visibility = visibility;
        }
    }

    /** DTO for NetworkProfileWarning. */
    public static final class NetworkProfileWarning {
        public final CapabilityKind capability;
        public final NetworkProfileWarningCode code;
        public final String field;
        public final String message;

        public NetworkProfileWarning(CapabilityKind capability, NetworkProfileWarningCode code, String field, String message) {
            this.capability = capability;
            this.code = code;
            this.field = field;
            this.message = message;
        }
    }

    /** DTO for NetworkPublicProfileDocument. */
    public static final class NetworkPublicProfileDocument {
        public final List<CapabilityKind> capability_declarations;
        public final Long expires_at_unix_ms;
        public final String icon;
        public final Long issued_at_unix_ms;
        public final String join_mode;
        public final String language;
        public final String name;
        public final String network_id;
        public final String owner;
        public final String public_key;
        public final String purpose;
        public final String region;
        public final Long revision;
        public final Integer schema_version;
        public final List<String> tags;
        public final NetworkVisibility visibility;

        public NetworkPublicProfileDocument(List<CapabilityKind> capability_declarations, Long expires_at_unix_ms, String icon, Long issued_at_unix_ms, String join_mode, String language, String name, String network_id, String owner, String public_key, String purpose, String region, Long revision, Integer schema_version, List<String> tags, NetworkVisibility visibility) {
            this.capability_declarations = capability_declarations;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.icon = icon;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.join_mode = join_mode;
            this.language = language;
            this.name = name;
            this.network_id = network_id;
            this.owner = owner;
            this.public_key = public_key;
            this.purpose = purpose;
            this.region = region;
            this.revision = revision;
            this.schema_version = schema_version;
            this.tags = tags;
            this.visibility = visibility;
        }
    }

    /** DTO for NetworkPublicProfileProjection. */
    public static final class NetworkPublicProfileProjection {
        public final NetworkPublicProfileDocument candidate;
        public final NetworkPublicProfileRecord currently_published;
        public final List<String> withheld_categories;

        public NetworkPublicProfileProjection(NetworkPublicProfileDocument candidate, NetworkPublicProfileRecord currently_published, List<String> withheld_categories) {
            this.candidate = candidate;
            this.currently_published = currently_published;
            this.withheld_categories = withheld_categories;
        }
    }

    /** DTO for NetworkPublicProfileRecord. */
    public static final class NetworkPublicProfileRecord {
        public final NetworkPublicProfileDocument document;
        public final String signature;

        public NetworkPublicProfileRecord(NetworkPublicProfileDocument document, String signature) {
            this.document = document;
            this.signature = signature;
        }
    }

    /** DTO for NodeAccessControlSnapshot. */
    public static final class NodeAccessControlSnapshot {
        public final List<FieldPrivacyPolicy> field_privacy_policies;
        public final NodeLocalAccessPolicy local_policy;
        public final List<NetworkAcl> network_acls;

        public NodeAccessControlSnapshot(List<FieldPrivacyPolicy> field_privacy_policies, NodeLocalAccessPolicy local_policy, List<NetworkAcl> network_acls) {
            this.field_privacy_policies = field_privacy_policies;
            this.local_policy = local_policy;
            this.network_acls = network_acls;
        }
    }

    /** DTO for NodeAcknowledgeMembershipPolicyCommand. */
    public static final class NodeAcknowledgeMembershipPolicyCommand {
        public final Long acknowledged_at_unix_ms;
        public final Boolean exit_contribution_acknowledged;
        public final String expected_terms_hash;
        public final String network_id;

        public NodeAcknowledgeMembershipPolicyCommand(Long acknowledged_at_unix_ms, Boolean exit_contribution_acknowledged, String expected_terms_hash, String network_id) {
            this.acknowledged_at_unix_ms = acknowledged_at_unix_ms;
            this.exit_contribution_acknowledged = exit_contribution_acknowledged;
            this.expected_terms_hash = expected_terms_hash;
            this.network_id = network_id;
        }
    }

    /** DTO for NodeAdminRecoveryListCommand. */
    public static final class NodeAdminRecoveryListCommand {
        public final String network_name;

        public NodeAdminRecoveryListCommand(String network_name) {
            this.network_name = network_name;
        }
    }

    /** DTO for NodeAdminRecoveryStatusCommand. */
    public static final class NodeAdminRecoveryStatusCommand {
        public final String network_name;
        public final String request_id;

        public NodeAdminRecoveryStatusCommand(String network_name, String request_id) {
            this.network_name = network_name;
            this.request_id = request_id;
        }
    }

    /** DTO for NodeApiCommandResponse. */
    public static final class NodeApiCommandResponse {
        public final NodeOperationSnapshot operation;
        public final Long request_id;
        public final ProjectedNodeCommandResult result;
        public final Integer schema_version;
        public final String server_time;

        public NodeApiCommandResponse(NodeOperationSnapshot operation, Long request_id, ProjectedNodeCommandResult result, Integer schema_version, String server_time) {
            this.operation = operation;
            this.request_id = request_id;
            this.result = result;
            this.schema_version = schema_version;
            this.server_time = server_time;
        }
    }

    /** DTO for NodeApiErrorResponse. */
    public static final class NodeApiErrorResponse {
        public final NodeErrorCategory category;
        public final NodeHttpErrorCode code;
        public final NodeEventCursor latest_cursor;
        public final String message;
        public final String message_key;
        public final DomainObjectRef object;
        public final Map<String, Object> params;
        public final NodeProblem problem;
        public final OperationRecovery recovery;
        public final Long request_id;
        public final NodeEventCursor requested_cursor;
        public final Integer requested_schema_version;
        public final NodeEventReplayReason resync_reason;
        public final Boolean retryable;
        public final Integer schema_version;
        public final String server_time;
        public final Integer supported_schema_version;

        public NodeApiErrorResponse(NodeErrorCategory category, NodeHttpErrorCode code, NodeEventCursor latest_cursor, String message, String message_key, DomainObjectRef object, Map<String, Object> params, NodeProblem problem, OperationRecovery recovery, Long request_id, NodeEventCursor requested_cursor, Integer requested_schema_version, NodeEventReplayReason resync_reason, Boolean retryable, Integer schema_version, String server_time, Integer supported_schema_version) {
            this.category = category;
            this.code = code;
            this.latest_cursor = latest_cursor;
            this.message = message;
            this.message_key = message_key;
            this.object = object;
            this.params = params;
            this.problem = problem;
            this.recovery = recovery;
            this.request_id = request_id;
            this.requested_cursor = requested_cursor;
            this.requested_schema_version = requested_schema_version;
            this.resync_reason = resync_reason;
            this.retryable = retryable;
            this.schema_version = schema_version;
            this.server_time = server_time;
            this.supported_schema_version = supported_schema_version;
        }
    }

    /** DTO for NodeApiManifestResponse. */
    public static final class NodeApiManifestResponse {
        public final NodeUiManifest manifest;
        public final Long request_id;
        public final Integer schema_version;
        public final String server_time;

        public NodeApiManifestResponse(NodeUiManifest manifest, Long request_id, Integer schema_version, String server_time) {
            this.manifest = manifest;
            this.request_id = request_id;
            this.schema_version = schema_version;
            this.server_time = server_time;
        }
    }

    /** DTO for NodeApiObjectResponse. */
    public static final class NodeApiObjectResponse {
        public final NodeApiObject object;
        public final Long request_id;
        public final Integer schema_version;
        public final String server_time;

        public NodeApiObjectResponse(NodeApiObject object, Long request_id, Integer schema_version, String server_time) {
            this.object = object;
            this.request_id = request_id;
            this.schema_version = schema_version;
            this.server_time = server_time;
        }
    }

    /** DTO for NodeApiOperationResponse. */
    public static final class NodeApiOperationResponse {
        public final NodeOperationSnapshot operation;
        public final Long request_id;
        public final Integer schema_version;
        public final String server_time;

        public NodeApiOperationResponse(NodeOperationSnapshot operation, Long request_id, Integer schema_version, String server_time) {
            this.operation = operation;
            this.request_id = request_id;
            this.schema_version = schema_version;
            this.server_time = server_time;
        }
    }

    /** DTO for NodeApiSnapshotResponse. */
    public static final class NodeApiSnapshotResponse {
        public final Long request_id;
        public final Integer schema_version;
        public final String server_time;
        public final ProjectedNodeSnapshot snapshot;

        public NodeApiSnapshotResponse(Long request_id, Integer schema_version, String server_time, ProjectedNodeSnapshot snapshot) {
            this.request_id = request_id;
            this.schema_version = schema_version;
            this.server_time = server_time;
            this.snapshot = snapshot;
        }
    }

    /** DTO for NodeApplyConfigurationCommand. */
    public static final class NodeApplyConfigurationCommand {
        public final Long expected_revision;
        public final Map<String, Object> networks;

        public NodeApplyConfigurationCommand(Long expected_revision, Map<String, Object> networks) {
            this.expected_revision = expected_revision;
            this.networks = networks;
        }
    }

    /** DTO for NodeApplyPolicyCommand. */
    public static final class NodeApplyPolicyCommand {
        public final PolicySnapshot candidate;
        public final Boolean confirm_privilege_expansion;
        public final Long expected_revision;
        public final Boolean includes_local_policy;
        public final List<String> network_ids;

        public NodeApplyPolicyCommand(PolicySnapshot candidate, Boolean confirm_privilege_expansion, Long expected_revision, Boolean includes_local_policy, List<String> network_ids) {
            this.candidate = candidate;
            this.confirm_privilege_expansion = confirm_privilege_expansion;
            this.expected_revision = expected_revision;
            this.includes_local_policy = includes_local_policy;
            this.network_ids = network_ids;
        }
    }

    /** DTO for NodeApplyTrafficPolicyCommand. */
    public static final class NodeApplyTrafficPolicyCommand {
        public final Boolean confirm_risk;
        public final TrafficPolicyDraft draft;
        public final Long expected_revision;

        public NodeApplyTrafficPolicyCommand(Boolean confirm_risk, TrafficPolicyDraft draft, Long expected_revision) {
            this.confirm_risk = confirm_risk;
            this.draft = draft;
            this.expected_revision = expected_revision;
        }
    }

    /** DTO for NodeBatchReviewJoinRequestsCommand. */
    public static final class NodeBatchReviewJoinRequestsCommand {
        public final String network_id;
        public final List<NodeJoinRequestReviewItem> reviews;

        public NodeBatchReviewJoinRequestsCommand(String network_id, List<NodeJoinRequestReviewItem> reviews) {
            this.network_id = network_id;
            this.reviews = reviews;
        }
    }

    /** DTO for NodeBlacklistSnapshot. */
    public static final class NodeBlacklistSnapshot {
        public final Boolean changed;
        public final List<String> clients;
        public final String network_name;

        public NodeBlacklistSnapshot(Boolean changed, List<String> clients, String network_name) {
            this.changed = changed;
            this.clients = clients;
            this.network_name = network_name;
        }
    }

    /** DTO for NodeCapabilityRegistrySnapshot. */
    public static final class NodeCapabilityRegistrySnapshot {
        public final List<NodeCapabilitySnapshot> capabilities;

        public NodeCapabilityRegistrySnapshot(List<NodeCapabilitySnapshot> capabilities) {
            this.capabilities = capabilities;
        }
    }

    /** DTO for NodeCapabilitySnapshot. */
    public static final class NodeCapabilitySnapshot {
        public final CapabilityKind kind;
        public final String state;

        public NodeCapabilitySnapshot(CapabilityKind kind, String state) {
            this.kind = kind;
            this.state = state;
        }
    }

    /** DTO for NodeChangeMemberLifecycleBatchCommand. */
    public static final class NodeChangeMemberLifecycleBatchCommand {
        public final MemberLifecycleAction action;
        public final String network_id;
        public final String reason;
        public final List<NodeMemberLifecycleBatchTarget> targets;

        public NodeChangeMemberLifecycleBatchCommand(MemberLifecycleAction action, String network_id, String reason, List<NodeMemberLifecycleBatchTarget> targets) {
            this.action = action;
            this.network_id = network_id;
            this.reason = reason;
            this.targets = targets;
        }
    }

    /** DTO for NodeChangeMemberLifecycleCommand. */
    public static final class NodeChangeMemberLifecycleCommand {
        public final MemberLifecycleAction action;
        public final Long expected_revision;
        public final String network_id;
        public final String reason;
        public final MembershipRole role;
        public final String target_node_id;

        public NodeChangeMemberLifecycleCommand(MemberLifecycleAction action, Long expected_revision, String network_id, String reason, MembershipRole role, String target_node_id) {
            this.action = action;
            this.expected_revision = expected_revision;
            this.network_id = network_id;
            this.reason = reason;
            this.role = role;
            this.target_node_id = target_node_id;
        }
    }

    /** DTO for NodeCleanupFailureSnapshot. */
    public static final class NodeCleanupFailureSnapshot {
        public final String network_name;
        public final NodeCleanupFailureReason reason;

        public NodeCleanupFailureSnapshot(String network_name, NodeCleanupFailureReason reason) {
            this.network_name = network_name;
            this.reason = reason;
        }
    }

    /** DTO for NodeCleanupStepSnapshot. */
    public static final class NodeCleanupStepSnapshot {
        public final String detail;
        public final String network_name;
        public final String resource;
        public final NodeCleanupStepStatus status;

        public NodeCleanupStepSnapshot(String detail, String network_name, String resource, NodeCleanupStepStatus status) {
            this.detail = detail;
            this.network_name = network_name;
            this.resource = resource;
            this.status = status;
        }
    }

    /** DTO for NodeClientBlacklistCommand. */
    public static final class NodeClientBlacklistCommand {
        public final String client_id;
        public final String network_name;

        public NodeClientBlacklistCommand(String client_id, String network_name) {
            this.client_id = client_id;
            this.network_name = network_name;
        }
    }

    /** DTO for NodeCommandHttpRequest. */
    public static final class NodeCommandHttpRequest {
        public final String idempotency_key;
        public final NodeCommandRequest request;
        public final Integer schema_version;

        public NodeCommandHttpRequest(String idempotency_key, NodeCommandRequest request, Integer schema_version) {
            this.idempotency_key = idempotency_key;
            this.request = request;
            this.schema_version = schema_version;
        }
    }

    /** DTO for NodeCommandHttpResponse. */
    public static final class NodeCommandHttpResponse {
        public final ProjectedNodeCommandResult result;
        public final Integer schema_version;

        public NodeCommandHttpResponse(ProjectedNodeCommandResult result, Integer schema_version) {
            this.result = result;
            this.schema_version = schema_version;
        }
    }

    /** DTO for NodeCommandRequest. */
    public static final class NodeCommandRequest {
        public final NodeCommand command;
        public final Long request_id;

        public NodeCommandRequest(NodeCommand command, Long request_id) {
            this.command = command;
            this.request_id = request_id;
        }
    }

    /** DTO for NodeCommandResult. */
    public static final class NodeCommandResult {
        public final NodeCommandOutcome outcome;
        public final Long request_id;
        public final NodeCommandWarning warning;

        public NodeCommandResult(NodeCommandOutcome outcome, Long request_id, NodeCommandWarning warning) {
            this.outcome = outcome;
            this.request_id = request_id;
            this.warning = warning;
        }
    }

    /** DTO for NodeConfigurationSnapshot. */
    public static final class NodeConfigurationSnapshot {
        public final List<NodeNetworkConfigSnapshot> networks;

        public NodeConfigurationSnapshot(List<NodeNetworkConfigSnapshot> networks) {
            this.networks = networks;
        }
    }

    /** DTO for NodeContributionVeto. */
    public static final class NodeContributionVeto {
        public final List<ContributionKind> contributions;
        public final String network_id;
        public final String veto_id;

        public NodeContributionVeto(List<ContributionKind> contributions, String network_id, String veto_id) {
            this.contributions = contributions;
            this.network_id = network_id;
            this.veto_id = veto_id;
        }
    }

    /** DTO for NodeCoordinatorCandidateStatusCommand. */
    public static final class NodeCoordinatorCandidateStatusCommand {
        public final String network_name;

        public NodeCoordinatorCandidateStatusCommand(String network_name) {
            this.network_name = network_name;
        }
    }

    /** DTO for NodeCreateInvitationCommand. */
    public static final class NodeCreateInvitationCommand {
        public final List<CapabilityKind> capabilities;
        public final Long expires_in_ms;
        public final Long max_uses;
        public final String network_id;
        public final MembershipRole role;

        public NodeCreateInvitationCommand(List<CapabilityKind> capabilities, Long expires_in_ms, Long max_uses, String network_id, MembershipRole role) {
            this.capabilities = capabilities;
            this.expires_in_ms = expires_in_ms;
            this.max_uses = max_uses;
            this.network_id = network_id;
            this.role = role;
        }
    }

    /** DTO for NodeCreateNetworkCommand. */
    public static final class NodeCreateNetworkCommand {
        public final Boolean auto_connect;
        public final List<CapabilityKind> capability_declarations;
        public final ExitContributionObligation exit_contribution;
        public final String exit_contribution_mode;
        public final String exit_contribution_scope;
        public final ExitSelectionPolicy exit_selection_policy;
        public final String external_host;
        public final String icon;
        public final String join_mode;
        public final String language;
        public final String name;
        public final String purpose;
        public final String region;
        public final Integer relay_port;
        public final Integer signaling_port;
        public final List<String> tags;
        public final NetworkVisibility visibility;

        public NodeCreateNetworkCommand(Boolean auto_connect, List<CapabilityKind> capability_declarations, ExitContributionObligation exit_contribution, String exit_contribution_mode, String exit_contribution_scope, ExitSelectionPolicy exit_selection_policy, String external_host, String icon, String join_mode, String language, String name, String purpose, String region, Integer relay_port, Integer signaling_port, List<String> tags, NetworkVisibility visibility) {
            this.auto_connect = auto_connect;
            this.capability_declarations = capability_declarations;
            this.exit_contribution = exit_contribution;
            this.exit_contribution_mode = exit_contribution_mode;
            this.exit_contribution_scope = exit_contribution_scope;
            this.exit_selection_policy = exit_selection_policy;
            this.external_host = external_host;
            this.icon = icon;
            this.join_mode = join_mode;
            this.language = language;
            this.name = name;
            this.purpose = purpose;
            this.region = region;
            this.relay_port = relay_port;
            this.signaling_port = signaling_port;
            this.tags = tags;
            this.visibility = visibility;
        }
    }

    /** DTO for NodeCreatedNetwork. */
    public static final class NodeCreatedNetwork {
        public final Boolean config_saved;
        public final String invitation_ticket;
        public final String network_id;
        public final String network_name;
        public final List<NodeNetworkCreationNextStep> next_steps;
        public final MembershipRole owner_role;
        public final String public_key;
        public final Boolean started;

        public NodeCreatedNetwork(Boolean config_saved, String invitation_ticket, String network_id, String network_name, List<NodeNetworkCreationNextStep> next_steps, MembershipRole owner_role, String public_key, Boolean started) {
            this.config_saved = config_saved;
            this.invitation_ticket = invitation_ticket;
            this.network_id = network_id;
            this.network_name = network_name;
            this.next_steps = next_steps;
            this.owner_role = owner_role;
            this.public_key = public_key;
            this.started = started;
        }
    }

    /** DTO for NodeDiagnosticCheck. */
    public static final class NodeDiagnosticCheck {
        public final Long duration_ms;
        public final String error_code;
        public final NodeDiagnosticLayer layer;
        public final String message_key;
        public final Long started_at_unix_ms;
        public final NodeDiagnosticState state;
        public final String suggestion_key;

        public NodeDiagnosticCheck(Long duration_ms, String error_code, NodeDiagnosticLayer layer, String message_key, Long started_at_unix_ms, NodeDiagnosticState state, String suggestion_key) {
            this.duration_ms = duration_ms;
            this.error_code = error_code;
            this.layer = layer;
            this.message_key = message_key;
            this.started_at_unix_ms = started_at_unix_ms;
            this.state = state;
            this.suggestion_key = suggestion_key;
        }
    }

    /** DTO for NodeDiagnosticRecoveryAction. */
    public static final class NodeDiagnosticRecoveryAction {
        public final String action_id;
        public final Boolean confirmation_required;
        public final String impact_key;

        public NodeDiagnosticRecoveryAction(String action_id, Boolean confirmation_required, String impact_key) {
            this.action_id = action_id;
            this.confirmation_required = confirmation_required;
            this.impact_key = impact_key;
        }
    }

    /** DTO for NodeDiagnosticsSnapshot. */
    public static final class NodeDiagnosticsSnapshot {
        public final List<NodeDiagnosticCheck> checks;
        public final List<String> cleanup_candidate_networks;
        public final Long completed_at_unix_ms;
        public final String diagnostic_id;
        public final ExitHealthSnapshot exit_health;
        public final ExitHealthAssessment exit_health_assessment;
        public final LeakDetectionSnapshot leak_detection;
        public final LeakDetectionAssessment leak_detection_assessment;
        public final NodeLifecycleSnapshot lifecycle;
        public final List<NodeDiagnosticRecoveryAction> recovery_actions;
        public final NodeRuntimeResidueSnapshot residue;
        public final List<String> retained_owner_networks;
        public final String sanitized_report;
        public final Long started_at_unix_ms;
        public final Boolean timed_out;

        public NodeDiagnosticsSnapshot(List<NodeDiagnosticCheck> checks, List<String> cleanup_candidate_networks, Long completed_at_unix_ms, String diagnostic_id, ExitHealthSnapshot exit_health, ExitHealthAssessment exit_health_assessment, LeakDetectionSnapshot leak_detection, LeakDetectionAssessment leak_detection_assessment, NodeLifecycleSnapshot lifecycle, List<NodeDiagnosticRecoveryAction> recovery_actions, NodeRuntimeResidueSnapshot residue, List<String> retained_owner_networks, String sanitized_report, Long started_at_unix_ms, Boolean timed_out) {
            this.checks = checks;
            this.cleanup_candidate_networks = cleanup_candidate_networks;
            this.completed_at_unix_ms = completed_at_unix_ms;
            this.diagnostic_id = diagnostic_id;
            this.exit_health = exit_health;
            this.exit_health_assessment = exit_health_assessment;
            this.leak_detection = leak_detection;
            this.leak_detection_assessment = leak_detection_assessment;
            this.lifecycle = lifecycle;
            this.recovery_actions = recovery_actions;
            this.residue = residue;
            this.retained_owner_networks = retained_owner_networks;
            this.sanitized_report = sanitized_report;
            this.started_at_unix_ms = started_at_unix_ms;
            this.timed_out = timed_out;
        }
    }

    /** DTO for NodeDiscoveryIndexError. */
    public static final class NodeDiscoveryIndexError {
        public final NodeDiscoveryIndexErrorCategory category;
        public final Boolean retryable;

        public NodeDiscoveryIndexError(NodeDiscoveryIndexErrorCategory category, Boolean retryable) {
            this.category = category;
            this.retryable = retryable;
        }
    }

    /** DTO for NodeDiscoveryIndexMetrics. */
    public static final class NodeDiscoveryIndexMetrics {
        public final Long cancellations;
        public final Long last_request_duration_ms;
        public final Long records_accepted;
        public final Long records_rejected;
        public final Long request_attempts;
        public final Long requests_failed;
        public final Long requests_succeeded;
        public final Long retries_scheduled;

        public NodeDiscoveryIndexMetrics(Long cancellations, Long last_request_duration_ms, Long records_accepted, Long records_rejected, Long request_attempts, Long requests_failed, Long requests_succeeded, Long retries_scheduled) {
            this.cancellations = cancellations;
            this.last_request_duration_ms = last_request_duration_ms;
            this.records_accepted = records_accepted;
            this.records_rejected = records_rejected;
            this.request_attempts = request_attempts;
            this.requests_failed = requests_failed;
            this.requests_succeeded = requests_succeeded;
            this.retries_scheduled = retries_scheduled;
        }
    }

    /** DTO for NodeDiscoveryIndexRecordSnapshot. */
    public static final class NodeDiscoveryIndexRecordSnapshot {
        public final Long accepted_at_unix_ms;
        public final String digest;
        public final Boolean discoverable;
        public final String invalid_reason;
        public final NetworkDiscoveryRecord record;
        public final NodeDiscoveryIndexSource source;

        public NodeDiscoveryIndexRecordSnapshot(Long accepted_at_unix_ms, String digest, Boolean discoverable, String invalid_reason, NetworkDiscoveryRecord record, NodeDiscoveryIndexSource source) {
            this.accepted_at_unix_ms = accepted_at_unix_ms;
            this.digest = digest;
            this.discoverable = discoverable;
            this.invalid_reason = invalid_reason;
            this.record = record;
            this.source = source;
        }
    }

    /** DTO for NodeDiscoveryIndexSnapshot. */
    public static final class NodeDiscoveryIndexSnapshot {
        public final Boolean data_plane_affected;
        public final String index_url;
        public final Long last_attempt_unix_ms;
        public final NodeDiscoveryIndexError last_error;
        public final Long last_success_unix_ms;
        public final NodeDiscoveryIndexMetrics metrics;
        public final List<NodeDiscoveryIndexRecordSnapshot> records;
        public final Long rejected_record_count;
        public final Boolean search_history_stored;
        public final NodeDiscoveryIndexSource source;
        public final NodeDiscoveryIndexState state;

        public NodeDiscoveryIndexSnapshot(Boolean data_plane_affected, String index_url, Long last_attempt_unix_ms, NodeDiscoveryIndexError last_error, Long last_success_unix_ms, NodeDiscoveryIndexMetrics metrics, List<NodeDiscoveryIndexRecordSnapshot> records, Long rejected_record_count, Boolean search_history_stored, NodeDiscoveryIndexSource source, NodeDiscoveryIndexState state) {
            this.data_plane_affected = data_plane_affected;
            this.index_url = index_url;
            this.last_attempt_unix_ms = last_attempt_unix_ms;
            this.last_error = last_error;
            this.last_success_unix_ms = last_success_unix_ms;
            this.metrics = metrics;
            this.records = records;
            this.rejected_record_count = rejected_record_count;
            this.search_history_stored = search_history_stored;
            this.source = source;
            this.state = state;
        }
    }

    /** DTO for NodeEmbeddedServiceSnapshot. */
    public static final class NodeEmbeddedServiceSnapshot {
        public final CoordinatorCandidateStatus coordinator_candidates;
        public final String network_name;
        public final String public_coordinator_url;
        public final String relay_addr;
        public final RelayAuthorizationAuditSnapshot relay_authorization;
        public final RelayGovernanceAuditSnapshot relay_governance;
        public final RelayHealthSnapshot relay_health;
        public final NodeEmbeddedServiceStatus relay_status;
        public final String signaling_addr;
        public final NodeEmbeddedServiceStatus status;

        public NodeEmbeddedServiceSnapshot(CoordinatorCandidateStatus coordinator_candidates, String network_name, String public_coordinator_url, String relay_addr, RelayAuthorizationAuditSnapshot relay_authorization, RelayGovernanceAuditSnapshot relay_governance, RelayHealthSnapshot relay_health, NodeEmbeddedServiceStatus relay_status, String signaling_addr, NodeEmbeddedServiceStatus status) {
            this.coordinator_candidates = coordinator_candidates;
            this.network_name = network_name;
            this.public_coordinator_url = public_coordinator_url;
            this.relay_addr = relay_addr;
            this.relay_authorization = relay_authorization;
            this.relay_governance = relay_governance;
            this.relay_health = relay_health;
            this.relay_status = relay_status;
            this.signaling_addr = signaling_addr;
            this.status = status;
        }
    }

    /** DTO for NodeEvent. */
    public static final class NodeEvent {
        public final NodeEventKind kind;
        public final Long sequence;
        public final Long snapshot_revision;

        public NodeEvent(NodeEventKind kind, Long sequence, Long snapshot_revision) {
            this.kind = kind;
            this.sequence = sequence;
            this.snapshot_revision = snapshot_revision;
        }
    }

    /** DTO for NodeEventCursor. */
    public static final class NodeEventCursor {
        public final Long sequence;
        public final Long snapshot_revision;

        public NodeEventCursor(Long sequence, Long snapshot_revision) {
            this.sequence = sequence;
            this.snapshot_revision = snapshot_revision;
        }
    }

    /** DTO for NodeExecuteAdminRecoveryCommand. */
    public static final class NodeExecuteAdminRecoveryCommand {
        public final String network_name;
        public final String request_id;

        public NodeExecuteAdminRecoveryCommand(String network_name, String request_id) {
            this.network_name = network_name;
            this.request_id = request_id;
        }
    }

    /** DTO for NodeExitRegionSnapshot. */
    public static final class NodeExitRegionSnapshot {
        public final String network_id;
        public final String node_id;
        public final Long observed_at_unix_ms;
        public final String region;

        public NodeExitRegionSnapshot(String network_id, String node_id, Long observed_at_unix_ms, String region) {
            this.network_id = network_id;
            this.node_id = node_id;
            this.observed_at_unix_ms = observed_at_unix_ms;
            this.region = region;
        }
    }

    /** DTO for NodeExitSelectionSnapshot. */
    public static final class NodeExitSelectionSnapshot {
        public final Long directory_generated_at_unix_ms;
        public final Long directory_received_at_unix_ms;
        public final Long evaluated_at_unix_ms;
        public final String network_id;
        public final ExitSelectionPolicy policy;
        public final Long policy_revision;
        public final String reason_code;
        public final ExitSelectionResolution resolution;

        public NodeExitSelectionSnapshot(Long directory_generated_at_unix_ms, Long directory_received_at_unix_ms, Long evaluated_at_unix_ms, String network_id, ExitSelectionPolicy policy, Long policy_revision, String reason_code, ExitSelectionResolution resolution) {
            this.directory_generated_at_unix_ms = directory_generated_at_unix_ms;
            this.directory_received_at_unix_ms = directory_received_at_unix_ms;
            this.evaluated_at_unix_ms = evaluated_at_unix_ms;
            this.network_id = network_id;
            this.policy = policy;
            this.policy_revision = policy_revision;
            this.reason_code = reason_code;
            this.resolution = resolution;
        }
    }

    /** DTO for NodeFileCapabilitySnapshot. */
    public static final class NodeFileCapabilitySnapshot {
        public final Long access_epoch;
        public final Long active_transfers;
        public final Long available_bytes;
        public final String network_id;
        public final String root_error;
        public final Long share_revision;
        public final String state;

        public NodeFileCapabilitySnapshot(Long access_epoch, Long active_transfers, Long available_bytes, String network_id, String root_error, Long share_revision, String state) {
            this.access_epoch = access_epoch;
            this.active_transfers = active_transfers;
            this.available_bytes = available_bytes;
            this.network_id = network_id;
            this.root_error = root_error;
            this.share_revision = share_revision;
            this.state = state;
        }
    }

    /** DTO for NodeGetInvitationStatusCommand. */
    public static final class NodeGetInvitationStatusCommand {
        public final String invitation_id;
        public final String network_id;

        public NodeGetInvitationStatusCommand(String invitation_id, String network_id) {
            this.invitation_id = invitation_id;
            this.network_id = network_id;
        }
    }

    /** DTO for NodeHttpContract. */
    public static final class NodeHttpContract {
        public final NodeApiCommandResponse api_command_response;
        public final NodeApiErrorResponse api_error_response;
        public final NodeApiEvent api_event;
        public final NodeApiManifestResponse api_manifest_response;
        public final NodeApiObjectResponse api_object_response;
        public final NodeApiOperationResponse api_operation_response;
        public final NodeApiSnapshotResponse api_snapshot_response;
        public final NodeCommandHttpRequest command_request;
        public final NodeCommandHttpResponse command_response;
        public final NodeHttpErrorResponse error_response;
        public final NodeManifestResponse manifest_response;
        public final NodeSnapshotResponse snapshot_response;
        public final NodeWsMessage websocket_message;

        public NodeHttpContract(NodeApiCommandResponse api_command_response, NodeApiErrorResponse api_error_response, NodeApiEvent api_event, NodeApiManifestResponse api_manifest_response, NodeApiObjectResponse api_object_response, NodeApiOperationResponse api_operation_response, NodeApiSnapshotResponse api_snapshot_response, NodeCommandHttpRequest command_request, NodeCommandHttpResponse command_response, NodeHttpErrorResponse error_response, NodeManifestResponse manifest_response, NodeSnapshotResponse snapshot_response, NodeWsMessage websocket_message) {
            this.api_command_response = api_command_response;
            this.api_error_response = api_error_response;
            this.api_event = api_event;
            this.api_manifest_response = api_manifest_response;
            this.api_object_response = api_object_response;
            this.api_operation_response = api_operation_response;
            this.api_snapshot_response = api_snapshot_response;
            this.command_request = command_request;
            this.command_response = command_response;
            this.error_response = error_response;
            this.manifest_response = manifest_response;
            this.snapshot_response = snapshot_response;
            this.websocket_message = websocket_message;
        }
    }

    /** DTO for NodeHttpErrorResponse. */
    public static final class NodeHttpErrorResponse {
        public final NodeErrorCategory category;
        public final NodeHttpErrorCode code;
        public final String message;
        public final String message_key;
        public final DomainObjectRef object;
        public final Map<String, Object> params;
        public final NodeProblem problem;
        public final OperationRecovery recovery;
        public final Integer requested_schema_version;
        public final Boolean retryable;
        public final Integer schema_version;
        public final Integer supported_schema_version;

        public NodeHttpErrorResponse(NodeErrorCategory category, NodeHttpErrorCode code, String message, String message_key, DomainObjectRef object, Map<String, Object> params, NodeProblem problem, OperationRecovery recovery, Integer requested_schema_version, Boolean retryable, Integer schema_version, Integer supported_schema_version) {
            this.category = category;
            this.code = code;
            this.message = message;
            this.message_key = message_key;
            this.object = object;
            this.params = params;
            this.problem = problem;
            this.recovery = recovery;
            this.requested_schema_version = requested_schema_version;
            this.retryable = retryable;
            this.schema_version = schema_version;
            this.supported_schema_version = supported_schema_version;
        }
    }

    /** DTO for NodeIdentityRotationSnapshot. */
    public static final class NodeIdentityRotationSnapshot {
        public final Long affected_configured_network_count;
        public final Long created_at_unix_ms;
        public final String new_fingerprint;
        public final String new_node_id;
        public final String old_fingerprint;
        public final String old_node_id;
        public final Boolean owner_initialized;
        public final Boolean owner_sessions_invalidated;

        public NodeIdentityRotationSnapshot(Long affected_configured_network_count, Long created_at_unix_ms, String new_fingerprint, String new_node_id, String old_fingerprint, String old_node_id, Boolean owner_initialized, Boolean owner_sessions_invalidated) {
            this.affected_configured_network_count = affected_configured_network_count;
            this.created_at_unix_ms = created_at_unix_ms;
            this.new_fingerprint = new_fingerprint;
            this.new_node_id = new_node_id;
            this.old_fingerprint = old_fingerprint;
            this.old_node_id = old_node_id;
            this.owner_initialized = owner_initialized;
            this.owner_sessions_invalidated = owner_sessions_invalidated;
        }
    }

    /** DTO for NodeIdentitySnapshot. */
    public static final class NodeIdentitySnapshot {
        public final String avatar;
        public final Long created_at_unix_ms;
        public final String display_name;
        public final String node_id;
        public final String public_key_fingerprint;

        public NodeIdentitySnapshot(String avatar, Long created_at_unix_ms, String display_name, String node_id, String public_key_fingerprint) {
            this.avatar = avatar;
            this.created_at_unix_ms = created_at_unix_ms;
            this.display_name = display_name;
            this.node_id = node_id;
            this.public_key_fingerprint = public_key_fingerprint;
        }
    }

    /** DTO for NodeInterfaceAddress. */
    public static final class NodeInterfaceAddress {
        public final String address;
        public final Integer prefix_len;

        public NodeInterfaceAddress(String address, Integer prefix_len) {
            this.address = address;
            this.prefix_len = prefix_len;
        }
    }

    /** DTO for NodeInterfaceSnapshot. */
    public static final class NodeInterfaceSnapshot {
        public final List<NodeInterfaceAddress> addresses;
        public final Boolean default_ipv4;
        public final Boolean default_ipv6;
        public final Long index;
        public final NodeInterfaceKind kind;
        public final Long mtu;
        public final String name;
        public final NodeInterfaceOwnership ownership;
        public final NodeInterfaceStatus status;

        public NodeInterfaceSnapshot(List<NodeInterfaceAddress> addresses, Boolean default_ipv4, Boolean default_ipv6, Long index, NodeInterfaceKind kind, Long mtu, String name, NodeInterfaceOwnership ownership, NodeInterfaceStatus status) {
            this.addresses = addresses;
            this.default_ipv4 = default_ipv4;
            this.default_ipv6 = default_ipv6;
            this.index = index;
            this.kind = kind;
            this.mtu = mtu;
            this.name = name;
            this.ownership = ownership;
            this.status = status;
        }
    }

    /** DTO for NodeJoinNetworkCommand. */
    public static final class NodeJoinNetworkCommand {
        public final Long acknowledged_at_unix_ms;
        public final NetworkDiscoveryRecord discovery_record;
        public final Boolean exit_contribution_acknowledged;
        public final String network_id;
        public final String network_name;
        public final Long network_policy_revision;
        public final String preview_digest;
        public final Long privacy_policy_revision;
        public final NetworkJoinPreview signed_join_preview;
        public final Boolean start;
        public final String target;
        public final String terms_hash;

        public NodeJoinNetworkCommand(Long acknowledged_at_unix_ms, NetworkDiscoveryRecord discovery_record, Boolean exit_contribution_acknowledged, String network_id, String network_name, Long network_policy_revision, String preview_digest, Long privacy_policy_revision, NetworkJoinPreview signed_join_preview, Boolean start, String target, String terms_hash) {
            this.acknowledged_at_unix_ms = acknowledged_at_unix_ms;
            this.discovery_record = discovery_record;
            this.exit_contribution_acknowledged = exit_contribution_acknowledged;
            this.network_id = network_id;
            this.network_name = network_name;
            this.network_policy_revision = network_policy_revision;
            this.preview_digest = preview_digest;
            this.privacy_policy_revision = privacy_policy_revision;
            this.signed_join_preview = signed_join_preview;
            this.start = start;
            this.target = target;
            this.terms_hash = terms_hash;
        }
    }

    /** DTO for NodeJoinRequestListResult. */
    public static final class NodeJoinRequestListResult {
        public final String network_id;
        public final List<JoinRequest> requests;

        public NodeJoinRequestListResult(String network_id, List<JoinRequest> requests) {
            this.network_id = network_id;
            this.requests = requests;
        }
    }

    /** DTO for NodeJoinRequestReviewAck. */
    public static final class NodeJoinRequestReviewAck {
        public final String network_id;
        public final List<NodeJoinRequestReviewOutcome> reviews;

        public NodeJoinRequestReviewAck(String network_id, List<NodeJoinRequestReviewOutcome> reviews) {
            this.network_id = network_id;
            this.reviews = reviews;
        }
    }

    /** DTO for NodeJoinRequestReviewItem. */
    public static final class NodeJoinRequestReviewItem {
        public final JoinRequestReviewAction action;
        public final Long expected_revision;
        public final String note;
        public final String request_id;

        public NodeJoinRequestReviewItem(JoinRequestReviewAction action, Long expected_revision, String note, String request_id) {
            this.action = action;
            this.expected_revision = expected_revision;
            this.note = note;
            this.request_id = request_id;
        }
    }

    /** DTO for NodeJoinRequestReviewOutcome. */
    public static final class NodeJoinRequestReviewOutcome {
        public final String request_id;
        public final Long revision;
        public final JoinRequestState state;

        public NodeJoinRequestReviewOutcome(String request_id, Long revision, JoinRequestState state) {
            this.request_id = request_id;
            this.revision = revision;
            this.state = state;
        }
    }

    /** DTO for NodeLeaveNetworkCommand. */
    public static final class NodeLeaveNetworkCommand {
        public final String network_name;

        public NodeLeaveNetworkCommand(String network_name) {
            this.network_name = network_name;
        }
    }

    /** DTO for NodeLifecycleSnapshot. */
    public static final class NodeLifecycleSnapshot {
        public final Long active_networks;
        public final Long configured_networks;
        public final List<String> failed_networks;
        public final NodePhase phase;

        public NodeLifecycleSnapshot(Long active_networks, Long configured_networks, List<String> failed_networks, NodePhase phase) {
            this.active_networks = active_networks;
            this.configured_networks = configured_networks;
            this.failed_networks = failed_networks;
            this.phase = phase;
        }
    }

    /** DTO for NodeListInvitationsCommand. */
    public static final class NodeListInvitationsCommand {
        public final String network_id;

        public NodeListInvitationsCommand(String network_id) {
            this.network_id = network_id;
        }
    }

    /** DTO for NodeListJoinRequestsCommand. */
    public static final class NodeListJoinRequestsCommand {
        public final String network_id;

        public NodeListJoinRequestsCommand(String network_id) {
            this.network_id = network_id;
        }
    }

    /** DTO for NodeLocalAccessPolicy. */
    public static final class NodeLocalAccessPolicy {
        public final List<NodeContributionVeto> contribution_vetoes;
        public final ExitContributionRestrictions exit_contribution;
        public final Long expires_at_unix_ms;
        public final Long issued_at_unix_ms;
        public final NodeNetworkScope network_scope;
        public final String node_id;
        public final RelayLimitPolicy relay_limits;
        public final Long revision;
        public final List<PermissionRule> rules;

        public NodeLocalAccessPolicy(List<NodeContributionVeto> contribution_vetoes, ExitContributionRestrictions exit_contribution, Long expires_at_unix_ms, Long issued_at_unix_ms, NodeNetworkScope network_scope, String node_id, RelayLimitPolicy relay_limits, Long revision, List<PermissionRule> rules) {
            this.contribution_vetoes = contribution_vetoes;
            this.exit_contribution = exit_contribution;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.network_scope = network_scope;
            this.node_id = node_id;
            this.relay_limits = relay_limits;
            this.revision = revision;
            this.rules = rules;
        }
    }

    /** DTO for NodeLogEntry. */
    public static final class NodeLogEntry {
        public final NodeLogLevel level;
        public final String message;
        public final String target;
        public final Long unix_ms;

        public NodeLogEntry(NodeLogLevel level, String message, String target, Long unix_ms) {
            this.level = level;
            this.message = message;
            this.target = target;
            this.unix_ms = unix_ms;
        }
    }

    /** DTO for NodeManifestResponse. */
    public static final class NodeManifestResponse {
        public final NodeUiManifest manifest;
        public final Integer schema_version;

        public NodeManifestResponse(NodeUiManifest manifest, Integer schema_version) {
            this.manifest = manifest;
            this.schema_version = schema_version;
        }
    }

    /** DTO for NodeMemberLifecycleBatchItem. */
    public static final class NodeMemberLifecycleBatchItem {
        public final NodeMemberLifecycleBatchOutcome outcome;
        public final String target_node_id;

        public NodeMemberLifecycleBatchItem(NodeMemberLifecycleBatchOutcome outcome, String target_node_id) {
            this.outcome = outcome;
            this.target_node_id = target_node_id;
        }
    }

    /** DTO for NodeMemberLifecycleBatchResult. */
    public static final class NodeMemberLifecycleBatchResult {
        public final MemberLifecycleAction action;
        public final List<NodeMemberLifecycleBatchItem> items;
        public final String network_id;

        public NodeMemberLifecycleBatchResult(MemberLifecycleAction action, List<NodeMemberLifecycleBatchItem> items, String network_id) {
            this.action = action;
            this.items = items;
            this.network_id = network_id;
        }
    }

    /** DTO for NodeMemberLifecycleBatchTarget. */
    public static final class NodeMemberLifecycleBatchTarget {
        public final Long expected_revision;
        public final String target_node_id;

        public NodeMemberLifecycleBatchTarget(Long expected_revision, String target_node_id) {
            this.expected_revision = expected_revision;
            this.target_node_id = target_node_id;
        }
    }

    /** DTO for NodeMemberRemovalPreviewCommand. */
    public static final class NodeMemberRemovalPreviewCommand {
        public final String network_id;
        public final String target_node_id;

        public NodeMemberRemovalPreviewCommand(String network_id, String target_node_id) {
            this.network_id = network_id;
            this.target_node_id = target_node_id;
        }
    }

    /** DTO for NodeNatFamilySnapshot. */
    public static final class NodeNatFamilySnapshot {
        public final List<String> mapped_addresses;
        public final String nat_type;

        public NodeNatFamilySnapshot(List<String> mapped_addresses, String nat_type) {
            this.mapped_addresses = mapped_addresses;
            this.nat_type = nat_type;
        }
    }

    /** DTO for NodeNatSnapshot. */
    public static final class NodeNatSnapshot {
        public final Long detected_at_unix_ms;
        public final Boolean filtering_allows_changed_addr;
        public final NodeNatFamilySnapshot ipv4;
        public final NodeNatFamilySnapshot ipv6;
        public final List<String> mapped_addresses;
        public final String nat_type;

        public NodeNatSnapshot(Long detected_at_unix_ms, Boolean filtering_allows_changed_addr, NodeNatFamilySnapshot ipv4, NodeNatFamilySnapshot ipv6, List<String> mapped_addresses, String nat_type) {
            this.detected_at_unix_ms = detected_at_unix_ms;
            this.filtering_allows_changed_addr = filtering_allows_changed_addr;
            this.ipv4 = ipv4;
            this.ipv6 = ipv6;
            this.mapped_addresses = mapped_addresses;
            this.nat_type = nat_type;
        }
    }

    /** DTO for NodeNetworkAllocation. */
    public static final class NodeNetworkAllocation {
        public final String ipv4_pool;
        public final String ipv6_pool;
        public final String mode;

        public NodeNetworkAllocation(String ipv4_pool, String ipv6_pool, String mode) {
            this.ipv4_pool = ipv4_pool;
            this.ipv6_pool = ipv6_pool;
            this.mode = mode;
        }
    }

    /** DTO for NodeNetworkAllocationSnapshot. */
    public static final class NodeNetworkAllocationSnapshot {
        public final NodeNetworkAllocation allocation;
        public final Boolean config_saved;
        public final String network_name;

        public NodeNetworkAllocationSnapshot(NodeNetworkAllocation allocation, Boolean config_saved, String network_name) {
            this.allocation = allocation;
            this.config_saved = config_saved;
            this.network_name = network_name;
        }
    }

    /** DTO for NodeNetworkConfigSnapshot. */
    public static final class NodeNetworkConfigSnapshot {
        public final AclAction acl_default_action;
        public final Boolean acl_enabled;
        public final Long acl_rule_count;
        public final String coordinator_url;
        public final List<String> direct_cidrs;
        public final String exit_node;
        public final Boolean exit_node_allow_lan_access;
        public final List<String> exit_node_allowed_clients;
        public final Boolean exit_node_enabled;
        public final String exit_node_region;
        public final Boolean identity_configured;
        public final Boolean log_file_configured;
        public final String log_level;
        public final Integer mtu;
        public final String network_name;
        public final Long p2p_connect_timeout_secs;
        public final Long p2p_heartbeat_interval_secs;
        public final Integer p2p_listen_port;
        public final String preferred_ipv4;
        public final String preferred_ipv6;
        public final List<String> proxy_cidrs;
        public final NodeRoutingMode routing_mode;
        public final String tun_name;
        public final String virtual_mode;
        public final String virtual_network;

        public NodeNetworkConfigSnapshot(AclAction acl_default_action, Boolean acl_enabled, Long acl_rule_count, String coordinator_url, List<String> direct_cidrs, String exit_node, Boolean exit_node_allow_lan_access, List<String> exit_node_allowed_clients, Boolean exit_node_enabled, String exit_node_region, Boolean identity_configured, Boolean log_file_configured, String log_level, Integer mtu, String network_name, Long p2p_connect_timeout_secs, Long p2p_heartbeat_interval_secs, Integer p2p_listen_port, String preferred_ipv4, String preferred_ipv6, List<String> proxy_cidrs, NodeRoutingMode routing_mode, String tun_name, String virtual_mode, String virtual_network) {
            this.acl_default_action = acl_default_action;
            this.acl_enabled = acl_enabled;
            this.acl_rule_count = acl_rule_count;
            this.coordinator_url = coordinator_url;
            this.direct_cidrs = direct_cidrs;
            this.exit_node = exit_node;
            this.exit_node_allow_lan_access = exit_node_allow_lan_access;
            this.exit_node_allowed_clients = exit_node_allowed_clients;
            this.exit_node_enabled = exit_node_enabled;
            this.exit_node_region = exit_node_region;
            this.identity_configured = identity_configured;
            this.log_file_configured = log_file_configured;
            this.log_level = log_level;
            this.mtu = mtu;
            this.network_name = network_name;
            this.p2p_connect_timeout_secs = p2p_connect_timeout_secs;
            this.p2p_heartbeat_interval_secs = p2p_heartbeat_interval_secs;
            this.p2p_listen_port = p2p_listen_port;
            this.preferred_ipv4 = preferred_ipv4;
            this.preferred_ipv6 = preferred_ipv6;
            this.proxy_cidrs = proxy_cidrs;
            this.routing_mode = routing_mode;
            this.tun_name = tun_name;
            this.virtual_mode = virtual_mode;
            this.virtual_network = virtual_network;
        }
    }

    /** DTO for NodeNetworkDeviceCounts. */
    public static final class NodeNetworkDeviceCounts {
        public final Long online;
        public final Long total;
        public final Long unknown;

        public NodeNetworkDeviceCounts(Long online, Long total, Long unknown) {
            this.online = online;
            this.total = total;
            this.unknown = unknown;
        }
    }

    /** DTO for NodeNetworkDiscoveryCommand. */
    public static final class NodeNetworkDiscoveryCommand {
        public final String index_url;
        public final String network_name;

        public NodeNetworkDiscoveryCommand(String index_url, String network_name) {
            this.index_url = index_url;
            this.network_name = network_name;
        }
    }

    /** DTO for NodeNetworkJoinPreview. */
    public static final class NodeNetworkJoinPreview {
        public final List<String> administrators;
        public final Boolean already_member;
        public final String blocked_reason_key;
        public final Boolean can_join;
        public final Boolean can_join_without_local_exit;
        public final List<CapabilityKind> capability_summary;
        public final String contribution_policy_key;
        public final Long discovery_revision;
        public final List<NetworkEndpoint> endpoints;
        public final ExitContributionObligation exit_contribution;
        public final String exit_contribution_bandwidth_impact_key;
        public final String exit_contribution_disable_key;
        public final String exit_contribution_logging_boundary_key;
        public final String exit_contribution_mode;
        public final String exit_contribution_operational_impact_key;
        public final String exit_contribution_purpose_key;
        public final String exit_contribution_scope;
        public final String exit_contribution_traffic_impact_key;
        public final Long expires_at_unix_ms;
        public final Long issued_at_unix_ms;
        public final String join_mode;
        public final Boolean join_requires_exit_consent;
        public final Boolean local_exit_available;
        public final Boolean local_exit_enabled;
        public final List<CapabilityKind> locally_contributed_capabilities;
        public final Long member_count;
        public final Long member_limit;
        public final String network_id;
        public final String network_name;
        public final Long network_policy_revision;
        public final String owner;
        public final String preview_digest;
        public final List<String> privacy_changes;
        public final Long privacy_policy_revision;
        public final String public_key;
        public final String terms_hash;
        public final NetworkVisibility visibility;

        public NodeNetworkJoinPreview(List<String> administrators, Boolean already_member, String blocked_reason_key, Boolean can_join, Boolean can_join_without_local_exit, List<CapabilityKind> capability_summary, String contribution_policy_key, Long discovery_revision, List<NetworkEndpoint> endpoints, ExitContributionObligation exit_contribution, String exit_contribution_bandwidth_impact_key, String exit_contribution_disable_key, String exit_contribution_logging_boundary_key, String exit_contribution_mode, String exit_contribution_operational_impact_key, String exit_contribution_purpose_key, String exit_contribution_scope, String exit_contribution_traffic_impact_key, Long expires_at_unix_ms, Long issued_at_unix_ms, String join_mode, Boolean join_requires_exit_consent, Boolean local_exit_available, Boolean local_exit_enabled, List<CapabilityKind> locally_contributed_capabilities, Long member_count, Long member_limit, String network_id, String network_name, Long network_policy_revision, String owner, String preview_digest, List<String> privacy_changes, Long privacy_policy_revision, String public_key, String terms_hash, NetworkVisibility visibility) {
            this.administrators = administrators;
            this.already_member = already_member;
            this.blocked_reason_key = blocked_reason_key;
            this.can_join = can_join;
            this.can_join_without_local_exit = can_join_without_local_exit;
            this.capability_summary = capability_summary;
            this.contribution_policy_key = contribution_policy_key;
            this.discovery_revision = discovery_revision;
            this.endpoints = endpoints;
            this.exit_contribution = exit_contribution;
            this.exit_contribution_bandwidth_impact_key = exit_contribution_bandwidth_impact_key;
            this.exit_contribution_disable_key = exit_contribution_disable_key;
            this.exit_contribution_logging_boundary_key = exit_contribution_logging_boundary_key;
            this.exit_contribution_mode = exit_contribution_mode;
            this.exit_contribution_operational_impact_key = exit_contribution_operational_impact_key;
            this.exit_contribution_purpose_key = exit_contribution_purpose_key;
            this.exit_contribution_scope = exit_contribution_scope;
            this.exit_contribution_traffic_impact_key = exit_contribution_traffic_impact_key;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.join_mode = join_mode;
            this.join_requires_exit_consent = join_requires_exit_consent;
            this.local_exit_available = local_exit_available;
            this.local_exit_enabled = local_exit_enabled;
            this.locally_contributed_capabilities = locally_contributed_capabilities;
            this.member_count = member_count;
            this.member_limit = member_limit;
            this.network_id = network_id;
            this.network_name = network_name;
            this.network_policy_revision = network_policy_revision;
            this.owner = owner;
            this.preview_digest = preview_digest;
            this.privacy_changes = privacy_changes;
            this.privacy_policy_revision = privacy_policy_revision;
            this.public_key = public_key;
            this.terms_hash = terms_hash;
            this.visibility = visibility;
        }
    }

    /** DTO for NodeNetworkJoinResult. */
    public static final class NodeNetworkJoinResult {
        public final Boolean config_saved;
        public final Boolean idempotent;
        public final NodeNetworkMembershipSnapshot membership;
        public final NodeSnapshot snapshot;
        public final Boolean started;

        public NodeNetworkJoinResult(Boolean config_saved, Boolean idempotent, NodeNetworkMembershipSnapshot membership, NodeSnapshot snapshot, Boolean started) {
            this.config_saved = config_saved;
            this.idempotent = idempotent;
            this.membership = membership;
            this.snapshot = snapshot;
            this.started = started;
        }
    }

    /** DTO for NodeNetworkLeaveResult. */
    public static final class NodeNetworkLeaveResult {
        public final Boolean left;
        public final String network_name;
        public final NodeSnapshot snapshot;

        public NodeNetworkLeaveResult(Boolean left, String network_name, NodeSnapshot snapshot) {
            this.left = left;
            this.network_name = network_name;
            this.snapshot = snapshot;
        }
    }

    /** DTO for NodeNetworkMembersCommand. */
    public static final class NodeNetworkMembersCommand {
        public final String network_id;

        public NodeNetworkMembersCommand(String network_id) {
            this.network_id = network_id;
        }
    }

    /** DTO for NodeNetworkMembershipSnapshot. */
    public static final class NodeNetworkMembershipSnapshot {
        public final Long acknowledged_at_unix_ms;
        public final Long created_at_unix_ms;
        public final MembershipTerms current_terms;
        public final String current_terms_hash;
        public final String display_name;
        public final ExitContributionObligation exit_contribution;
        public final String exit_contribution_mode;
        public final String exit_contribution_scope;
        public final Long local_policy_revision;
        public final Long member_limit;
        public final String network_id;
        public final String network_name;
        public final Long network_policy_revision;
        public final String node_id;
        public final Boolean policy_confirmation_required;
        public final Long privacy_policy_revision;
        public final MembershipRole role;
        public final MembershipState state;
        public final String suspension_reason;
        public final String terms_hash;
        public final Long updated_at_unix_ms;

        public NodeNetworkMembershipSnapshot(Long acknowledged_at_unix_ms, Long created_at_unix_ms, MembershipTerms current_terms, String current_terms_hash, String display_name, ExitContributionObligation exit_contribution, String exit_contribution_mode, String exit_contribution_scope, Long local_policy_revision, Long member_limit, String network_id, String network_name, Long network_policy_revision, String node_id, Boolean policy_confirmation_required, Long privacy_policy_revision, MembershipRole role, MembershipState state, String suspension_reason, String terms_hash, Long updated_at_unix_ms) {
            this.acknowledged_at_unix_ms = acknowledged_at_unix_ms;
            this.created_at_unix_ms = created_at_unix_ms;
            this.current_terms = current_terms;
            this.current_terms_hash = current_terms_hash;
            this.display_name = display_name;
            this.exit_contribution = exit_contribution;
            this.exit_contribution_mode = exit_contribution_mode;
            this.exit_contribution_scope = exit_contribution_scope;
            this.local_policy_revision = local_policy_revision;
            this.member_limit = member_limit;
            this.network_id = network_id;
            this.network_name = network_name;
            this.network_policy_revision = network_policy_revision;
            this.node_id = node_id;
            this.policy_confirmation_required = policy_confirmation_required;
            this.privacy_policy_revision = privacy_policy_revision;
            this.role = role;
            this.state = state;
            this.suspension_reason = suspension_reason;
            this.terms_hash = terms_hash;
            this.updated_at_unix_ms = updated_at_unix_ms;
        }
    }

    /** DTO for NodeNetworkProfileCommand. */
    public static final class NodeNetworkProfileCommand {
        public final Long expected_revision;
        public final String network_name;
        public final NetworkProfileUpdate update;

        public NodeNetworkProfileCommand(Long expected_revision, String network_name, NetworkProfileUpdate update) {
            this.expected_revision = expected_revision;
            this.network_name = network_name;
            this.update = update;
        }
    }

    /** DTO for NodeNetworkProfileSnapshot. */
    public static final class NodeNetworkProfileSnapshot {
        public final List<CapabilityKind> capability_declarations;
        public final ExitContributionObligation exit_contribution;
        public final String exit_contribution_mode;
        public final String exit_contribution_scope;
        public final String icon;
        public final String join_mode;
        public final String language;
        public final String name;
        public final String network_id;
        public final Long policy_revision;
        public final String purpose;
        public final String region;
        public final Long revision;
        public final NodeSignedNetworkProfileSnapshot signed_profile;
        public final List<String> tags;
        public final NetworkVisibility visibility;

        public NodeNetworkProfileSnapshot(List<CapabilityKind> capability_declarations, ExitContributionObligation exit_contribution, String exit_contribution_mode, String exit_contribution_scope, String icon, String join_mode, String language, String name, String network_id, Long policy_revision, String purpose, String region, Long revision, NodeSignedNetworkProfileSnapshot signed_profile, List<String> tags, NetworkVisibility visibility) {
            this.capability_declarations = capability_declarations;
            this.exit_contribution = exit_contribution;
            this.exit_contribution_mode = exit_contribution_mode;
            this.exit_contribution_scope = exit_contribution_scope;
            this.icon = icon;
            this.join_mode = join_mode;
            this.language = language;
            this.name = name;
            this.network_id = network_id;
            this.policy_revision = policy_revision;
            this.purpose = purpose;
            this.region = region;
            this.revision = revision;
            this.signed_profile = signed_profile;
            this.tags = tags;
            this.visibility = visibility;
        }
    }

    /** DTO for NodeNetworkSnapshot. */
    public static final class NodeNetworkSnapshot {
        public final String assigned_ipv4;
        public final String assigned_ipv6;
        public final NodeNetworkDeviceCounts devices;
        public final Long last_disconnected_at_unix_ms;
        public final String name;
        public final NodeNatSnapshot nat;
        public final List<String> p2p_endpoints;
        public final String p2p_listen_addr;
        public final Long peer_count;
        public final String relay_provider_node_id;
        public final List<NodeNetworkRole> roles;
        public final NodeNetworkStatus status;
        public final NodeTrafficSnapshot traffic;
        public final String tun_name;
        public final Long uptime_secs;

        public NodeNetworkSnapshot(String assigned_ipv4, String assigned_ipv6, NodeNetworkDeviceCounts devices, Long last_disconnected_at_unix_ms, String name, NodeNatSnapshot nat, List<String> p2p_endpoints, String p2p_listen_addr, Long peer_count, String relay_provider_node_id, List<NodeNetworkRole> roles, NodeNetworkStatus status, NodeTrafficSnapshot traffic, String tun_name, Long uptime_secs) {
            this.assigned_ipv4 = assigned_ipv4;
            this.assigned_ipv6 = assigned_ipv6;
            this.devices = devices;
            this.last_disconnected_at_unix_ms = last_disconnected_at_unix_ms;
            this.name = name;
            this.nat = nat;
            this.p2p_endpoints = p2p_endpoints;
            this.p2p_listen_addr = p2p_listen_addr;
            this.peer_count = peer_count;
            this.relay_provider_node_id = relay_provider_node_id;
            this.roles = roles;
            this.status = status;
            this.traffic = traffic;
            this.tun_name = tun_name;
            this.uptime_secs = uptime_secs;
        }
    }

    /** DTO for NodeOperationSnapshot. */
    public static final class NodeOperationSnapshot {
        public final DomainActorRef actor;
        public final Long attempt;
        public final String cancel_blocked_reason;
        public final Boolean cancellable;
        public final Long created_at_unix_ms;
        public final OperationError error;
        public final String idempotency_key;
        public final OperationKind kind;
        public final Long max_attempts;
        public final String operation_id;
        public final ProjectedNodeCommandResult result;
        public final String stage;
        public final OperationState state;
        public final DomainObjectRef target;
        public final Long updated_at_unix_ms;

        public NodeOperationSnapshot(DomainActorRef actor, Long attempt, String cancel_blocked_reason, Boolean cancellable, Long created_at_unix_ms, OperationError error, String idempotency_key, OperationKind kind, Long max_attempts, String operation_id, ProjectedNodeCommandResult result, String stage, OperationState state, DomainObjectRef target, Long updated_at_unix_ms) {
            this.actor = actor;
            this.attempt = attempt;
            this.cancel_blocked_reason = cancel_blocked_reason;
            this.cancellable = cancellable;
            this.created_at_unix_ms = created_at_unix_ms;
            this.error = error;
            this.idempotency_key = idempotency_key;
            this.kind = kind;
            this.max_attempts = max_attempts;
            this.operation_id = operation_id;
            this.result = result;
            this.stage = stage;
            this.state = state;
            this.target = target;
            this.updated_at_unix_ms = updated_at_unix_ms;
        }
    }

    /** DTO for NodePeerProbeSnapshot. */
    public static final class NodePeerProbeSnapshot {
        public final String endpoint;
        public final Boolean p2p_active;
        public final String peer_id;
        public final Long rtt_us;
        public final Boolean timed_out;
        public final String virtual_ipv6;

        public NodePeerProbeSnapshot(String endpoint, Boolean p2p_active, String peer_id, Long rtt_us, Boolean timed_out, String virtual_ipv6) {
            this.endpoint = endpoint;
            this.p2p_active = p2p_active;
            this.peer_id = peer_id;
            this.rtt_us = rtt_us;
            this.timed_out = timed_out;
            this.virtual_ipv6 = virtual_ipv6;
        }
    }

    /** DTO for NodePeerSnapshot. */
    public static final class NodePeerSnapshot {
        public final String display_name;
        public final List<String> endpoints;
        public final PeerTrafficPath last_tx_path;
        public final Long loss_probe_count;
        public final Double loss_rate;
        public final String network_name;
        public final Boolean online;
        public final Boolean p2p_active;
        public final Boolean p2p_healthy;
        public final String peer_id;
        public final Long rtt_us;
        public final Long rtt_variation_us;
        public final NodeTrafficSnapshot traffic;
        public final String virtual_ipv4;
        public final String virtual_ipv6;

        public NodePeerSnapshot(String display_name, List<String> endpoints, PeerTrafficPath last_tx_path, Long loss_probe_count, Double loss_rate, String network_name, Boolean online, Boolean p2p_active, Boolean p2p_healthy, String peer_id, Long rtt_us, Long rtt_variation_us, NodeTrafficSnapshot traffic, String virtual_ipv4, String virtual_ipv6) {
            this.display_name = display_name;
            this.endpoints = endpoints;
            this.last_tx_path = last_tx_path;
            this.loss_probe_count = loss_probe_count;
            this.loss_rate = loss_rate;
            this.network_name = network_name;
            this.online = online;
            this.p2p_active = p2p_active;
            this.p2p_healthy = p2p_healthy;
            this.peer_id = peer_id;
            this.rtt_us = rtt_us;
            this.rtt_variation_us = rtt_variation_us;
            this.traffic = traffic;
            this.virtual_ipv4 = virtual_ipv4;
            this.virtual_ipv6 = virtual_ipv6;
        }
    }

    /** DTO for NodePermissionSnapshot. */
    public static final class NodePermissionSnapshot {
        public final NodeAccessModel access_model;
        public final List<NodePermission> permissions;

        public NodePermissionSnapshot(NodeAccessModel access_model, List<NodePermission> permissions) {
            this.access_model = access_model;
            this.permissions = permissions;
        }
    }

    /** DTO for NodePreviewConfigurationCommand. */
    public static final class NodePreviewConfigurationCommand {
        public final Long expected_revision;
        public final Map<String, Object> networks;

        public NodePreviewConfigurationCommand(Long expected_revision, Map<String, Object> networks) {
            this.expected_revision = expected_revision;
            this.networks = networks;
        }
    }

    /** DTO for NodePreviewInvitationCommand. */
    public static final class NodePreviewInvitationCommand {
        public final String code;
        public final String coordinator_url;
        public final String network_id;

        public NodePreviewInvitationCommand(String code, String coordinator_url, String network_id) {
            this.code = code;
            this.coordinator_url = coordinator_url;
            this.network_id = network_id;
        }
    }

    /** DTO for NodePreviewJoinNetworkCommand. */
    public static final class NodePreviewJoinNetworkCommand {
        public final String network_id;

        public NodePreviewJoinNetworkCommand(String network_id) {
            this.network_id = network_id;
        }
    }

    /** DTO for NodePreviewPolicyCommand. */
    public static final class NodePreviewPolicyCommand {
        public final PolicySnapshot candidate;
        public final Long expected_revision;

        public NodePreviewPolicyCommand(PolicySnapshot candidate, Long expected_revision) {
            this.candidate = candidate;
            this.expected_revision = expected_revision;
        }
    }

    /** DTO for NodePreviewPolicyRollbackCommand. */
    public static final class NodePreviewPolicyRollbackCommand {
        public final Long expected_revision;
        public final Long target_revision;

        public NodePreviewPolicyRollbackCommand(Long expected_revision, Long target_revision) {
            this.expected_revision = expected_revision;
            this.target_revision = target_revision;
        }
    }

    /** DTO for NodePreviewTrafficPolicyCommand. */
    public static final class NodePreviewTrafficPolicyCommand {
        public final TrafficPolicyDraft draft;
        public final Long expected_revision;

        public NodePreviewTrafficPolicyCommand(TrafficPolicyDraft draft, Long expected_revision) {
            this.draft = draft;
            this.expected_revision = expected_revision;
        }
    }

    /** DTO for NodePreviewTrafficPolicyRollbackCommand. */
    public static final class NodePreviewTrafficPolicyRollbackCommand {
        public final Long expected_revision;
        public final Long target_revision;

        public NodePreviewTrafficPolicyRollbackCommand(Long expected_revision, Long target_revision) {
            this.expected_revision = expected_revision;
            this.target_revision = target_revision;
        }
    }

    /** DTO for NodeProbePeerCommand. */
    public static final class NodeProbePeerCommand {
        public final String network_name;
        public final String target;
        public final Long timeout_ms;

        public NodeProbePeerCommand(String network_name, String target, Long timeout_ms) {
            this.network_name = network_name;
            this.target = target;
            this.timeout_ms = timeout_ms;
        }
    }

    /** DTO for NodeProblem. */
    public static final class NodeProblem {
        public final NodeErrorCategory category;
        public final String code;
        public final NodeProblemDetails details;
        public final String message;
        public final String message_key;
        public final String network_name;
        public final Map<String, Object> params;
        public final OperationRecovery recovery;
        public final Boolean retryable;

        public NodeProblem(NodeErrorCategory category, String code, NodeProblemDetails details, String message, String message_key, String network_name, Map<String, Object> params, OperationRecovery recovery, Boolean retryable) {
            this.category = category;
            this.code = code;
            this.details = details;
            this.message = message;
            this.message_key = message_key;
            this.network_name = network_name;
            this.params = params;
            this.recovery = recovery;
            this.retryable = retryable;
        }
    }

    /** DTO for NodeProblemDetails. */
    public static final class NodeProblemDetails {
        public final Long current_revision;
        public final Long expected_revision;
        public final List<NodeValidationIssue> validation_issues;

        public NodeProblemDetails(Long current_revision, Long expected_revision, List<NodeValidationIssue> validation_issues) {
            this.current_revision = current_revision;
            this.expected_revision = expected_revision;
            this.validation_issues = validation_issues;
        }
    }

    /** DTO for NodePublishCoordinatorCandidateDeclarationCommand. */
    public static final class NodePublishCoordinatorCandidateDeclarationCommand {
        public final String network_name;
        public final CoordinatorPublicReachability public_reachability;
        public final CoordinatorCandidateResources resources;
        public final Long validity_ms;
        public final CoordinatorCandidateWillingness willingness;

        public NodePublishCoordinatorCandidateDeclarationCommand(String network_name, CoordinatorPublicReachability public_reachability, CoordinatorCandidateResources resources, Long validity_ms, CoordinatorCandidateWillingness willingness) {
            this.network_name = network_name;
            this.public_reachability = public_reachability;
            this.resources = resources;
            this.validity_ms = validity_ms;
            this.willingness = willingness;
        }
    }

    /** DTO for NodeRedeemInvitationCommand. */
    public static final class NodeRedeemInvitationCommand {
        public final String coordinator_url;
        public final InvitationRedeemRequest request;

        public NodeRedeemInvitationCommand(String coordinator_url, InvitationRedeemRequest request) {
            this.coordinator_url = coordinator_url;
            this.request = request;
        }
    }

    /** DTO for NodeRelayTrafficConnection. */
    public static final class NodeRelayTrafficConnection {
        public final Long bytes;
        public final String destination_ip;
        public final Long last_seen_unix_ms;
        public final String network_name;
        public final String source_ip;

        public NodeRelayTrafficConnection(Long bytes, String destination_ip, Long last_seen_unix_ms, String network_name, String source_ip) {
            this.bytes = bytes;
            this.destination_ip = destination_ip;
            this.last_seen_unix_ms = last_seen_unix_ms;
            this.network_name = network_name;
            this.source_ip = source_ip;
        }
    }

    /** DTO for NodeResidualCleanupResult. */
    public static final class NodeResidualCleanupResult {
        public final List<String> cleaned_networks;
        public final List<NodeCleanupFailureSnapshot> failed_networks;
        public final NodeRuntimeResidueSnapshot residue;

        public NodeResidualCleanupResult(List<String> cleaned_networks, List<NodeCleanupFailureSnapshot> failed_networks, NodeRuntimeResidueSnapshot residue) {
            this.cleaned_networks = cleaned_networks;
            this.failed_networks = failed_networks;
            this.residue = residue;
        }
    }

    /** DTO for NodeResubmitJoinRequestCommand. */
    public static final class NodeResubmitJoinRequestCommand {
        public final Long expected_revision;
        public final String network_id;
        public final String reason;
        public final String request_id;

        public NodeResubmitJoinRequestCommand(Long expected_revision, String network_id, String reason, String request_id) {
            this.expected_revision = expected_revision;
            this.network_id = network_id;
            this.reason = reason;
            this.request_id = request_id;
        }
    }

    /** DTO for NodeReviewJoinRequestCommand. */
    public static final class NodeReviewJoinRequestCommand {
        public final String network_id;
        public final NodeJoinRequestReviewItem review;

        public NodeReviewJoinRequestCommand(String network_id, NodeJoinRequestReviewItem review) {
            this.network_id = network_id;
            this.review = review;
        }
    }

    /** DTO for NodeRevokeAdminRecoveryCommand. */
    public static final class NodeRevokeAdminRecoveryCommand {
        public final String network_name;
        public final String reason;
        public final String request_id;

        public NodeRevokeAdminRecoveryCommand(String network_name, String reason, String request_id) {
            this.network_name = network_name;
            this.reason = reason;
            this.request_id = request_id;
        }
    }

    /** DTO for NodeRevokeInvitationCommand. */
    public static final class NodeRevokeInvitationCommand {
        public final Long expected_revision;
        public final String invitation_id;
        public final String network_id;

        public NodeRevokeInvitationCommand(Long expected_revision, String invitation_id, String network_id) {
            this.expected_revision = expected_revision;
            this.invitation_id = invitation_id;
            this.network_id = network_id;
        }
    }

    /** DTO for NodeRollbackConfigurationCommand. */
    public static final class NodeRollbackConfigurationCommand {
        public final Long expected_revision;
        public final Long target_revision;

        public NodeRollbackConfigurationCommand(Long expected_revision, Long target_revision) {
            this.expected_revision = expected_revision;
            this.target_revision = target_revision;
        }
    }

    /** DTO for NodeRollbackPolicyCommand. */
    public static final class NodeRollbackPolicyCommand {
        public final Boolean confirm_privilege_expansion;
        public final Long expected_revision;
        public final Boolean includes_local_policy;
        public final List<String> network_ids;
        public final Long target_revision;

        public NodeRollbackPolicyCommand(Boolean confirm_privilege_expansion, Long expected_revision, Boolean includes_local_policy, List<String> network_ids, Long target_revision) {
            this.confirm_privilege_expansion = confirm_privilege_expansion;
            this.expected_revision = expected_revision;
            this.includes_local_policy = includes_local_policy;
            this.network_ids = network_ids;
            this.target_revision = target_revision;
        }
    }

    /** DTO for NodeRollbackTrafficPolicyCommand. */
    public static final class NodeRollbackTrafficPolicyCommand {
        public final Boolean confirm_risk;
        public final Long expected_revision;
        public final Long target_revision;

        public NodeRollbackTrafficPolicyCommand(Boolean confirm_risk, Long expected_revision, Long target_revision) {
            this.confirm_risk = confirm_risk;
            this.expected_revision = expected_revision;
            this.target_revision = target_revision;
        }
    }

    /** DTO for NodeRotateNodeIdentityCommand. */
    public static final class NodeRotateNodeIdentityCommand {
        public final String expected_fingerprint;

        public NodeRotateNodeIdentityCommand(String expected_fingerprint) {
            this.expected_fingerprint = expected_fingerprint;
        }
    }

    /** DTO for NodeRoutingSummarySnapshot. */
    public static final class NodeRoutingSummarySnapshot {
        public final NodeRoutingDefaultAction default_action;
        public final NodeRoutingTargetSnapshot effective_target;
        public final Long enabled_rule_count;
        public final Long last_applied_at_unix_ms;
        public final Long last_applied_revision;
        public final String network_name;
        public final NodeProblem problem;
        public final String status;

        public NodeRoutingSummarySnapshot(NodeRoutingDefaultAction default_action, NodeRoutingTargetSnapshot effective_target, Long enabled_rule_count, Long last_applied_at_unix_ms, Long last_applied_revision, String network_name, NodeProblem problem, String status) {
            this.default_action = default_action;
            this.effective_target = effective_target;
            this.enabled_rule_count = enabled_rule_count;
            this.last_applied_at_unix_ms = last_applied_at_unix_ms;
            this.last_applied_revision = last_applied_revision;
            this.network_name = network_name;
            this.problem = problem;
            this.status = status;
        }
    }

    /** DTO for NodeRuntimeResidueSnapshot. */
    public static final class NodeRuntimeResidueSnapshot {
        public final List<NodeCleanupStepSnapshot> cleanup_steps;
        public final Boolean configuration_retained;
        public final Long embedded_services_remaining;
        public final List<String> issues;
        public final Long listeners_remaining;
        public final Long peers_remaining;
        public final List<String> residual_networks;
        public final Long sessions_remaining;

        public NodeRuntimeResidueSnapshot(List<NodeCleanupStepSnapshot> cleanup_steps, Boolean configuration_retained, Long embedded_services_remaining, List<String> issues, Long listeners_remaining, Long peers_remaining, List<String> residual_networks, Long sessions_remaining) {
            this.cleanup_steps = cleanup_steps;
            this.configuration_retained = configuration_retained;
            this.embedded_services_remaining = embedded_services_remaining;
            this.issues = issues;
            this.listeners_remaining = listeners_remaining;
            this.peers_remaining = peers_remaining;
            this.residual_networks = residual_networks;
            this.sessions_remaining = sessions_remaining;
        }
    }

    /** DTO for NodeSetLocalExitCapabilityCommand. */
    public static final class NodeSetLocalExitCapabilityCommand {
        public final Boolean enabled;

        public NodeSetLocalExitCapabilityCommand(Boolean enabled) {
            this.enabled = enabled;
        }
    }

    /** DTO for NodeSetNetworkRoleCommand. */
    public static final class NodeSetNetworkRoleCommand {
        public final Boolean enabled;
        public final String network_name;
        public final NodeNetworkRole role;

        public NodeSetNetworkRoleCommand(Boolean enabled, String network_name, NodeNetworkRole role) {
            this.enabled = enabled;
            this.network_name = network_name;
            this.role = role;
        }
    }

    /** DTO for NodeSetNodeDisplayNameCommand. */
    public static final class NodeSetNodeDisplayNameCommand {
        public final String avatar;
        public final String display_name;

        public NodeSetNodeDisplayNameCommand(String avatar, String display_name) {
            this.avatar = avatar;
            this.display_name = display_name;
        }
    }

    /** DTO for NodeSignedNetworkProfileSnapshot. */
    public static final class NodeSignedNetworkProfileSnapshot {
        public final Long expires_at_unix_ms;
        public final Long issued_at_unix_ms;
        public final Integer schema_version;

        public NodeSignedNetworkProfileSnapshot(Long expires_at_unix_ms, Long issued_at_unix_ms, Integer schema_version) {
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.issued_at_unix_ms = issued_at_unix_ms;
            this.schema_version = schema_version;
        }
    }

    /** DTO for NodeSnapshot. */
    public static final class NodeSnapshot {
        public final NodeAccessControlSnapshot access_control;
        public final NodeCapabilityRegistrySnapshot capabilities;
        public final NodeConfigurationSnapshot configuration;
        public final List<NodeTrafficConnection> connections;
        public final NodeControlHealth control_health;
        public final NodeDiscoveryIndexSnapshot discovery_index;
        public final List<NodeEmbeddedServiceSnapshot> embedded_services;
        public final ExitNodeCapabilities exit_node_capabilities;
        public final List<NodeExitRegionSnapshot> exit_node_regions;
        public final List<NodeExitSelectionSnapshot> exit_selections;
        public final NodeFileCapabilitySnapshot file_capability;
        public final NodeIdentitySnapshot identity;
        public final List<NodeProblem> interface_problems;
        public final List<NodeInterfaceSnapshot> interfaces;
        public final NodeProblem last_error;
        public final NodeLifecycleSnapshot lifecycle;
        public final LocalExitCapabilitySnapshot local_exit;
        public final List<NodeLogEntry> logs;
        public final List<NodeNetworkMembershipSnapshot> memberships;
        public final List<NodeNetworkProfileSnapshot> network_profiles;
        public final List<NodeNetworkSnapshot> networks;
        public final List<NodePeerSnapshot> peers;
        public final NodePermissionSnapshot permissions;
        public final List<ActivityEntry> recent_activity;
        public final List<NodeRelayTrafficConnection> relay_connections;
        public final Long revision;
        public final List<NodeRoutingSummarySnapshot> routing_summaries;
        public final List<NodeSourceReadFailure> source_read_failures;
        public final TopologySnapshot topology;
        public final String traffic_exit_name;
        public final TrafficRoutingPageModel traffic_routing_page;
        public final TrafficSessionSnapshot traffic_session;
        public final TunCapabilities tun_capabilities;
        public final UiModeResolution ui_mode;

        public NodeSnapshot(NodeAccessControlSnapshot access_control, NodeCapabilityRegistrySnapshot capabilities, NodeConfigurationSnapshot configuration, List<NodeTrafficConnection> connections, NodeControlHealth control_health, NodeDiscoveryIndexSnapshot discovery_index, List<NodeEmbeddedServiceSnapshot> embedded_services, ExitNodeCapabilities exit_node_capabilities, List<NodeExitRegionSnapshot> exit_node_regions, List<NodeExitSelectionSnapshot> exit_selections, NodeFileCapabilitySnapshot file_capability, NodeIdentitySnapshot identity, List<NodeProblem> interface_problems, List<NodeInterfaceSnapshot> interfaces, NodeProblem last_error, NodeLifecycleSnapshot lifecycle, LocalExitCapabilitySnapshot local_exit, List<NodeLogEntry> logs, List<NodeNetworkMembershipSnapshot> memberships, List<NodeNetworkProfileSnapshot> network_profiles, List<NodeNetworkSnapshot> networks, List<NodePeerSnapshot> peers, NodePermissionSnapshot permissions, List<ActivityEntry> recent_activity, List<NodeRelayTrafficConnection> relay_connections, Long revision, List<NodeRoutingSummarySnapshot> routing_summaries, List<NodeSourceReadFailure> source_read_failures, TopologySnapshot topology, String traffic_exit_name, TrafficRoutingPageModel traffic_routing_page, TrafficSessionSnapshot traffic_session, TunCapabilities tun_capabilities, UiModeResolution ui_mode) {
            this.access_control = access_control;
            this.capabilities = capabilities;
            this.configuration = configuration;
            this.connections = connections;
            this.control_health = control_health;
            this.discovery_index = discovery_index;
            this.embedded_services = embedded_services;
            this.exit_node_capabilities = exit_node_capabilities;
            this.exit_node_regions = exit_node_regions;
            this.exit_selections = exit_selections;
            this.file_capability = file_capability;
            this.identity = identity;
            this.interface_problems = interface_problems;
            this.interfaces = interfaces;
            this.last_error = last_error;
            this.lifecycle = lifecycle;
            this.local_exit = local_exit;
            this.logs = logs;
            this.memberships = memberships;
            this.network_profiles = network_profiles;
            this.networks = networks;
            this.peers = peers;
            this.permissions = permissions;
            this.recent_activity = recent_activity;
            this.relay_connections = relay_connections;
            this.revision = revision;
            this.routing_summaries = routing_summaries;
            this.source_read_failures = source_read_failures;
            this.topology = topology;
            this.traffic_exit_name = traffic_exit_name;
            this.traffic_routing_page = traffic_routing_page;
            this.traffic_session = traffic_session;
            this.tun_capabilities = tun_capabilities;
            this.ui_mode = ui_mode;
        }
    }

    /** DTO for NodeSnapshotResponse. */
    public static final class NodeSnapshotResponse {
        public final Integer schema_version;
        public final ProjectedNodeSnapshot snapshot;

        public NodeSnapshotResponse(Integer schema_version, ProjectedNodeSnapshot snapshot) {
            this.schema_version = schema_version;
            this.snapshot = snapshot;
        }
    }

    /** DTO for NodeSourceReadFailure. */
    public static final class NodeSourceReadFailure {
        public final Long last_success_at_unix_ms;
        public final NodeReadSource source;

        public NodeSourceReadFailure(Long last_success_at_unix_ms, NodeReadSource source) {
            this.last_success_at_unix_ms = last_success_at_unix_ms;
            this.source = source;
        }
    }

    /** DTO for NodeSubmitAdminRecoveryCommand. */
    public static final class NodeSubmitAdminRecoveryCommand {
        public final String network_name;
        public final AdminRecoveryRequest request;

        public NodeSubmitAdminRecoveryCommand(String network_name, AdminRecoveryRequest request) {
            this.network_name = network_name;
            this.request = request;
        }
    }

    /** DTO for NodeSubmitJoinRequestCommand. */
    public static final class NodeSubmitJoinRequestCommand {
        public final String network_id;
        public final String reason;

        public NodeSubmitJoinRequestCommand(String network_id, String reason) {
            this.network_id = network_id;
            this.reason = reason;
        }
    }

    /** DTO for NodeTestTrafficPolicyCommand. */
    public static final class NodeTestTrafficPolicyCommand {
        public final TrafficPolicy candidate;
        public final TrafficPolicy current;
        public final TrafficPolicyTestInput input;

        public NodeTestTrafficPolicyCommand(TrafficPolicy candidate, TrafficPolicy current, TrafficPolicyTestInput input) {
            this.candidate = candidate;
            this.current = current;
            this.input = input;
        }
    }

    /** DTO for NodeTrafficConnection. */
    public static final class NodeTrafficConnection {
        public final Long bytes;
        public final String destination_ip;
        public final Long last_seen_unix_ms;
        public final String network_name;
        public final Integer protocol;
        public final String source_ip;

        public NodeTrafficConnection(Long bytes, String destination_ip, Long last_seen_unix_ms, String network_name, Integer protocol, String source_ip) {
            this.bytes = bytes;
            this.destination_ip = destination_ip;
            this.last_seen_unix_ms = last_seen_unix_ms;
            this.network_name = network_name;
            this.protocol = protocol;
            this.source_ip = source_ip;
        }
    }

    /** DTO for NodeTrafficSnapshot. */
    public static final class NodeTrafficSnapshot {
        public final Long error_count;
        public final Long p2p_rx_bytes;
        public final Long p2p_rx_packets;
        public final Long p2p_tx_bytes;
        public final Long p2p_tx_packets;
        public final Long tun_rx_bytes;
        public final Long tun_rx_packets;
        public final Long tun_tx_bytes;
        public final Long tun_tx_packets;

        public NodeTrafficSnapshot(Long error_count, Long p2p_rx_bytes, Long p2p_rx_packets, Long p2p_tx_bytes, Long p2p_tx_packets, Long tun_rx_bytes, Long tun_rx_packets, Long tun_tx_bytes, Long tun_tx_packets) {
            this.error_count = error_count;
            this.p2p_rx_bytes = p2p_rx_bytes;
            this.p2p_rx_packets = p2p_rx_packets;
            this.p2p_tx_bytes = p2p_tx_bytes;
            this.p2p_tx_packets = p2p_tx_packets;
            this.tun_rx_bytes = tun_rx_bytes;
            this.tun_rx_packets = tun_rx_packets;
            this.tun_tx_bytes = tun_tx_bytes;
            this.tun_tx_packets = tun_tx_packets;
        }
    }

    /** DTO for NodeUiAction. */
    public static final class NodeUiAction {
        public final NodeUiAudit audit;
        public final NodeUiAvailability availability;
        public final String backend_status;
        public final String command;
        public final NodeUiConfirmation confirmation;
        public final List<NodeUiField> fields;
        public final NodeUiActionGroup group;
        public final String group_label_key;
        public final String id;
        public final String label_key;
        public final Long member_lifecycle_batch_limit;
        public final NodePermission permission;

        public NodeUiAction(NodeUiAudit audit, NodeUiAvailability availability, String backend_status, String command, NodeUiConfirmation confirmation, List<NodeUiField> fields, NodeUiActionGroup group, String group_label_key, String id, String label_key, Long member_lifecycle_batch_limit, NodePermission permission) {
            this.audit = audit;
            this.availability = availability;
            this.backend_status = backend_status;
            this.command = command;
            this.confirmation = confirmation;
            this.fields = fields;
            this.group = group;
            this.group_label_key = group_label_key;
            this.id = id;
            this.label_key = label_key;
            this.member_lifecycle_batch_limit = member_lifecycle_batch_limit;
            this.permission = permission;
        }
    }

    /** DTO for NodeUiAudit. */
    public static final class NodeUiAudit {
        public final String action;
        public final NodeUiAuditPolicy policy;

        public NodeUiAudit(String action, NodeUiAuditPolicy policy) {
            this.action = action;
            this.policy = policy;
        }
    }

    /** DTO for NodeUiConfirmation. */
    public static final class NodeUiConfirmation {
        public final String consequence_key;
        public final Boolean destructive;
        public final Boolean recent_authentication_required;
        public final String title_key;

        public NodeUiConfirmation(String consequence_key, Boolean destructive, Boolean recent_authentication_required, String title_key) {
            this.consequence_key = consequence_key;
            this.destructive = destructive;
            this.recent_authentication_required = recent_authentication_required;
            this.title_key = title_key;
        }
    }

    /** DTO for NodeUiField. */
    public static final class NodeUiField {
        public final String id;
        public final NodeUiInputKind input;
        public final String label_key;
        public final Boolean required;
        public final NodeUiValidation validation;

        public NodeUiField(String id, NodeUiInputKind input, String label_key, Boolean required, NodeUiValidation validation) {
            this.id = id;
            this.input = input;
            this.label_key = label_key;
            this.required = required;
            this.validation = validation;
        }
    }

    /** DTO for NodeUiManifest. */
    public static final class NodeUiManifest {
        public final List<NodeUiActionBlockReason> action_block_reasons;
        public final List<NodeUiActionGroup> action_groups;
        public final List<NodeUiPageState> page_states;
        public final List<NodeUiPage> pages;
        public final Integer schema_version;

        public NodeUiManifest(List<NodeUiActionBlockReason> action_block_reasons, List<NodeUiActionGroup> action_groups, List<NodeUiPageState> page_states, List<NodeUiPage> pages, Integer schema_version) {
            this.action_block_reasons = action_block_reasons;
            this.action_groups = action_groups;
            this.page_states = page_states;
            this.pages = pages;
            this.schema_version = schema_version;
        }
    }

    /** DTO for NodeUiPage. */
    public static final class NodeUiPage {
        public final List<NodeUiAction> actions;
        public final String id;
        public final String nav_label_key;
        public final String title_key;

        public NodeUiPage(List<NodeUiAction> actions, String id, String nav_label_key, String title_key) {
            this.actions = actions;
            this.id = id;
            this.nav_label_key = nav_label_key;
            this.title_key = title_key;
        }
    }

    /** DTO for NodeUpdateCoordinatorCandidatesCommand. */
    public static final class NodeUpdateCoordinatorCandidatesCommand {
        public final List<CoordinatorCandidate> candidates;
        public final CoordinatorWriteCredential credential;
        public final Long effective_from_unix_ms;
        public final Long expected_revision;
        public final Long expires_at_unix_ms;
        public final String network_name;

        public NodeUpdateCoordinatorCandidatesCommand(List<CoordinatorCandidate> candidates, CoordinatorWriteCredential credential, Long effective_from_unix_ms, Long expected_revision, Long expires_at_unix_ms, String network_name) {
            this.candidates = candidates;
            this.credential = credential;
            this.effective_from_unix_ms = effective_from_unix_ms;
            this.expected_revision = expected_revision;
            this.expires_at_unix_ms = expires_at_unix_ms;
            this.network_name = network_name;
        }
    }

    /** DTO for NodeUpdateNetworkAllocationCommand. */
    public static final class NodeUpdateNetworkAllocationCommand {
        public final NodeNetworkAllocation allocation;
        public final String network_name;

        public NodeUpdateNetworkAllocationCommand(NodeNetworkAllocation allocation, String network_name) {
            this.allocation = allocation;
            this.network_name = network_name;
        }
    }

    /** DTO for NodeUpdateRoutingCommand. */
    public static final class NodeUpdateRoutingCommand {
        public final String exit_node;
        public final Boolean is_exit_node;
        public final NodeRoutingMode mode;
        public final String network_name;

        public NodeUpdateRoutingCommand(String exit_node, Boolean is_exit_node, NodeRoutingMode mode, String network_name) {
            this.exit_node = exit_node;
            this.is_exit_node = is_exit_node;
            this.mode = mode;
            this.network_name = network_name;
        }
    }

    /** DTO for NodeValidationIssue. */
    public static final class NodeValidationIssue {
        public final String code;
        public final String message;
        public final String path;

        public NodeValidationIssue(String code, String message, String path) {
            this.code = code;
            this.message = message;
            this.path = path;
        }
    }

    /** DTO for NodeWithdrawJoinRequestCommand. */
    public static final class NodeWithdrawJoinRequestCommand {
        public final String network_id;
        public final String request_id;

        public NodeWithdrawJoinRequestCommand(String network_id, String request_id) {
            this.network_id = network_id;
            this.request_id = request_id;
        }
    }

    /** DTO for OperationError. */
    public static final class OperationError {
        public final String code;
        public final String message_key;
        public final DomainObjectRef object;
        public final Map<String, Object> params;
        public final List<DomainObjectRef> partial_changes;
        public final OperationRecovery recovery;
        public final Boolean retryable;

        public OperationError(String code, String message_key, DomainObjectRef object, Map<String, Object> params, List<DomainObjectRef> partial_changes, OperationRecovery recovery, Boolean retryable) {
            this.code = code;
            this.message_key = message_key;
            this.object = object;
            this.params = params;
            this.partial_changes = partial_changes;
            this.recovery = recovery;
            this.retryable = retryable;
        }
    }

    /** DTO for OperationRecovery. */
    public static final class OperationRecovery {
        public final String hint_key;
        public final String kind;

        public OperationRecovery(String hint_key, String kind) {
            this.hint_key = hint_key;
            this.kind = kind;
        }
    }

    /** DTO for PermissionRule. */
    public static final class PermissionRule {
        public final List<PolicyAction> actions;
        public final List<PermissionCondition> conditions;
        public final PermissionEffect effect;
        public final List<ResourceKind> resources;
        public final String rule_id;
        public final List<SubjectSelector> subjects;

        public PermissionRule(List<PolicyAction> actions, List<PermissionCondition> conditions, PermissionEffect effect, List<ResourceKind> resources, String rule_id, List<SubjectSelector> subjects) {
            this.actions = actions;
            this.conditions = conditions;
            this.effect = effect;
            this.resources = resources;
            this.rule_id = rule_id;
            this.subjects = subjects;
        }
    }

    /** DTO for PolicyAffectedObject. */
    public static final class PolicyAffectedObject {
        public final PolicyObjectKind kind;
        public final String network_id;
        public final String object_id;

        public PolicyAffectedObject(PolicyObjectKind kind, String network_id, String object_id) {
            this.kind = kind;
            this.network_id = network_id;
            this.object_id = object_id;
        }
    }

    /** DTO for PolicyApplyResult. */
    public static final class PolicyApplyResult {
        public final List<PolicyAffectedObject> affected_objects;
        public final PolicyHistoryEntry audit;
        public final List<PolicyDiffEntry> diffs;
        public final Boolean no_op;
        public final Long previous_revision;
        public final Long revision;
        public final PolicyRiskSummary risk;
        public final PolicySnapshot snapshot;

        public PolicyApplyResult(List<PolicyAffectedObject> affected_objects, PolicyHistoryEntry audit, List<PolicyDiffEntry> diffs, Boolean no_op, Long previous_revision, Long revision, PolicyRiskSummary risk, PolicySnapshot snapshot) {
            this.affected_objects = affected_objects;
            this.audit = audit;
            this.diffs = diffs;
            this.no_op = no_op;
            this.previous_revision = previous_revision;
            this.revision = revision;
            this.risk = risk;
            this.snapshot = snapshot;
        }
    }

    /** DTO for PolicyCurrent. */
    public static final class PolicyCurrent {
        public final Long revision;
        public final PolicySnapshot snapshot;

        public PolicyCurrent(Long revision, PolicySnapshot snapshot) {
            this.revision = revision;
            this.snapshot = snapshot;
        }
    }

    /** DTO for PolicyDiffEntry. */
    public static final class PolicyDiffEntry {
        public final Object after;
        public final Object before;
        public final PolicyChangeKind change;
        public final String path;

        public PolicyDiffEntry(Object after, Object before, PolicyChangeKind change, String path) {
            this.after = after;
            this.before = before;
            this.change = change;
            this.path = path;
        }
    }

    /** DTO for PolicyHistoryEntry. */
    public static final class PolicyHistoryEntry {
        public final PolicyChangeAction action;
        public final String actor;
        public final List<PolicyAffectedObject> affected_objects;
        public final List<PolicyDiffEntry> diffs;
        public final Long local_policy_revision;
        public final Map<String, Object> network_acl_revisions;
        public final String occurred_at;
        public final Long previous_revision;
        public final Long revision;
        public final PolicyRiskSummary risk;
        public final String source;
        public final Long target_revision;
        public final String transaction_id;

        public PolicyHistoryEntry(PolicyChangeAction action, String actor, List<PolicyAffectedObject> affected_objects, List<PolicyDiffEntry> diffs, Long local_policy_revision, Map<String, Object> network_acl_revisions, String occurred_at, Long previous_revision, Long revision, PolicyRiskSummary risk, String source, Long target_revision, String transaction_id) {
            this.action = action;
            this.actor = actor;
            this.affected_objects = affected_objects;
            this.diffs = diffs;
            this.local_policy_revision = local_policy_revision;
            this.network_acl_revisions = network_acl_revisions;
            this.occurred_at = occurred_at;
            this.previous_revision = previous_revision;
            this.revision = revision;
            this.risk = risk;
            this.source = source;
            this.target_revision = target_revision;
            this.transaction_id = transaction_id;
        }
    }

    /** DTO for PolicyHistorySnapshot. */
    public static final class PolicyHistorySnapshot {
        public final Long current_revision;
        public final List<PolicyHistoryEntry> entries;

        public PolicyHistorySnapshot(Long current_revision, List<PolicyHistoryEntry> entries) {
            this.current_revision = current_revision;
            this.entries = entries;
        }
    }

    /** DTO for PolicyPrecedenceExplanation. */
    public static final class PolicyPrecedenceExplanation {
        public final PolicyPrecedence precedence;
        public final String rule_id;
        public final PolicyRuleSource source;
        public final Boolean triggered;

        public PolicyPrecedenceExplanation(PolicyPrecedence precedence, String rule_id, PolicyRuleSource source, Boolean triggered) {
            this.precedence = precedence;
            this.rule_id = rule_id;
            this.source = source;
            this.triggered = triggered;
        }
    }

    /** DTO for PolicyPreview. */
    public static final class PolicyPreview {
        public final List<PolicyAffectedObject> affected_objects;
        public final Boolean can_apply;
        public final PolicySnapshot candidate;
        public final PolicySnapshot current;
        public final Long current_revision;
        public final List<PolicyDiffEntry> diffs;
        public final Long expected_revision;
        public final Boolean has_changes;
        public final Boolean includes_local_policy;
        public final List<String> network_ids;
        public final Boolean revision_conflict;
        public final PolicyRiskSummary risk;
        public final Long rollback_target_revision;

        public PolicyPreview(List<PolicyAffectedObject> affected_objects, Boolean can_apply, PolicySnapshot candidate, PolicySnapshot current, Long current_revision, List<PolicyDiffEntry> diffs, Long expected_revision, Boolean has_changes, Boolean includes_local_policy, List<String> network_ids, Boolean revision_conflict, PolicyRiskSummary risk, Long rollback_target_revision) {
            this.affected_objects = affected_objects;
            this.can_apply = can_apply;
            this.candidate = candidate;
            this.current = current;
            this.current_revision = current_revision;
            this.diffs = diffs;
            this.expected_revision = expected_revision;
            this.has_changes = has_changes;
            this.includes_local_policy = includes_local_policy;
            this.network_ids = network_ids;
            this.revision_conflict = revision_conflict;
            this.risk = risk;
            this.rollback_target_revision = rollback_target_revision;
        }
    }

    /** DTO for PolicyRiskSummary. */
    public static final class PolicyRiskSummary {
        public final PolicyRiskLevel level;
        public final Boolean privilege_expansion;
        public final List<PolicyRiskReason> reasons;
        public final Boolean requires_explicit_confirmation;
        public final Boolean requires_recent_reauthentication;

        public PolicyRiskSummary(PolicyRiskLevel level, Boolean privilege_expansion, List<PolicyRiskReason> reasons, Boolean requires_explicit_confirmation, Boolean requires_recent_reauthentication) {
            this.level = level;
            this.privilege_expansion = privilege_expansion;
            this.reasons = reasons;
            this.requires_explicit_confirmation = requires_explicit_confirmation;
            this.requires_recent_reauthentication = requires_recent_reauthentication;
        }
    }

    /** DTO for PolicyRollbackResult. */
    public static final class PolicyRollbackResult {
        public final List<PolicyAffectedObject> affected_objects;
        public final PolicyHistoryEntry audit;
        public final List<PolicyDiffEntry> diffs;
        public final Long previous_revision;
        public final Long revision;
        public final PolicyRiskSummary risk;
        public final PolicySnapshot snapshot;
        public final Long target_revision;

        public PolicyRollbackResult(List<PolicyAffectedObject> affected_objects, PolicyHistoryEntry audit, List<PolicyDiffEntry> diffs, Long previous_revision, Long revision, PolicyRiskSummary risk, PolicySnapshot snapshot, Long target_revision) {
            this.affected_objects = affected_objects;
            this.audit = audit;
            this.diffs = diffs;
            this.previous_revision = previous_revision;
            this.revision = revision;
            this.risk = risk;
            this.snapshot = snapshot;
            this.target_revision = target_revision;
        }
    }

    /** DTO for PolicyRuleExplanation. */
    public static final class PolicyRuleExplanation {
        public final List<PolicyAction> actions;
        public final Boolean applied;
        public final List<PermissionCondition> conditions;
        public final PermissionEffect effect;
        public final Boolean matched;
        public final PolicyPrecedence precedence;
        public final List<ResourceKind> resources;
        public final String rule_id;
        public final PolicyRuleSource source;
        public final String source_path;
        public final List<SubjectSelector> subjects;

        public PolicyRuleExplanation(List<PolicyAction> actions, Boolean applied, List<PermissionCondition> conditions, PermissionEffect effect, Boolean matched, PolicyPrecedence precedence, List<ResourceKind> resources, String rule_id, PolicyRuleSource source, String source_path, List<SubjectSelector> subjects) {
            this.actions = actions;
            this.applied = applied;
            this.conditions = conditions;
            this.effect = effect;
            this.matched = matched;
            this.precedence = precedence;
            this.resources = resources;
            this.rule_id = rule_id;
            this.source = source;
            this.source_path = source_path;
            this.subjects = subjects;
        }
    }

    /** DTO for PolicySnapshot. */
    public static final class PolicySnapshot {
        public final NodeLocalAccessPolicy local_policy;
        public final List<NetworkAcl> network_acls;

        public PolicySnapshot(NodeLocalAccessPolicy local_policy, List<NetworkAcl> network_acls) {
            this.local_policy = local_policy;
            this.network_acls = network_acls;
        }
    }

    /** DTO for PolicyTestInput. */
    public static final class PolicyTestInput {
        public final String actor;
        public final Boolean emergency_coordinator;
        public final List<String> groups;
        public final NodeLocalAccessPolicy local_policy;
        public final Boolean membership_active;
        public final NetworkAcl network_acl;
        public final String network_id;
        public final Long now_unix_ms;
        public final Boolean recent_reauthentication;
        public final PolicyTestRequest request;
        public final NetworkRole role;

        public PolicyTestInput(String actor, Boolean emergency_coordinator, List<String> groups, NodeLocalAccessPolicy local_policy, Boolean membership_active, NetworkAcl network_acl, String network_id, Long now_unix_ms, Boolean recent_reauthentication, PolicyTestRequest request, NetworkRole role) {
            this.actor = actor;
            this.emergency_coordinator = emergency_coordinator;
            this.groups = groups;
            this.local_policy = local_policy;
            this.membership_active = membership_active;
            this.network_acl = network_acl;
            this.network_id = network_id;
            this.now_unix_ms = now_unix_ms;
            this.recent_reauthentication = recent_reauthentication;
            this.request = request;
            this.role = role;
        }
    }

    /** DTO for PolicyTestRequest. */
    public static final class PolicyTestRequest {
        public final PolicyAction action;
        public final PermissionIntent intent;
        public final String object_id;
        public final ResourceKind resource;
        public final String resource_network_id;

        public PolicyTestRequest(PolicyAction action, PermissionIntent intent, String object_id, ResourceKind resource, String resource_network_id) {
            this.action = action;
            this.intent = intent;
            this.object_id = object_id;
            this.resource = resource;
            this.resource_network_id = resource_network_id;
        }
    }

    /** DTO for PolicyTestResult. */
    public static final class PolicyTestResult {
        public final EffectiveAccess decision;
        public final List<PolicyRuleExplanation> explanations;
        public final List<PolicyPrecedenceExplanation> precedence;
        public final List<PolicyValidationIssue> validation_issues;

        public PolicyTestResult(EffectiveAccess decision, List<PolicyRuleExplanation> explanations, List<PolicyPrecedenceExplanation> precedence, List<PolicyValidationIssue> validation_issues) {
            this.decision = decision;
            this.explanations = explanations;
            this.precedence = precedence;
            this.validation_issues = validation_issues;
        }
    }

    /** DTO for PolicyValidationIssue. */
    public static final class PolicyValidationIssue {
        public final String code;
        public final String message;
        public final String path;
        public final String related_rule_id;
        public final PolicyValidationSource source;

        public PolicyValidationIssue(String code, String message, String path, String related_rule_id, PolicyValidationSource source) {
            this.code = code;
            this.message = message;
            this.path = path;
            this.related_rule_id = related_rule_id;
            this.source = source;
        }
    }

    /** DTO for PortRange. */
    public static final class PortRange {
        public final Integer end;
        public final Integer start;

        public PortRange(Integer end, Integer start) {
            this.end = end;
            this.start = start;
        }
    }

    /** DTO for ProjectedActivityEntry. */
    public static final class ProjectedActivityEntry {
        public final String action;
        public final String actor;
        public final String actor_display_name;
        public final String actor_role;
        public final String audit_id;
        public final ActivityCategory category;
        public final Map<String, Object> details;
        public final String network_id;
        public final String object_id;
        public final String object_kind;
        public final Long occurred_at_unix_ms;
        public final String operation_id;
        public final AuditOutcome outcome;
        public final String reason;
        public final String resource;
        public final ActivitySeverity severity;
        public final String summary;

        public ProjectedActivityEntry(String action, String actor, String actor_display_name, String actor_role, String audit_id, ActivityCategory category, Map<String, Object> details, String network_id, String object_id, String object_kind, Long occurred_at_unix_ms, String operation_id, AuditOutcome outcome, String reason, String resource, ActivitySeverity severity, String summary) {
            this.action = action;
            this.actor = actor;
            this.actor_display_name = actor_display_name;
            this.actor_role = actor_role;
            this.audit_id = audit_id;
            this.category = category;
            this.details = details;
            this.network_id = network_id;
            this.object_id = object_id;
            this.object_kind = object_kind;
            this.occurred_at_unix_ms = occurred_at_unix_ms;
            this.operation_id = operation_id;
            this.outcome = outcome;
            this.reason = reason;
            this.resource = resource;
            this.severity = severity;
            this.summary = summary;
        }
    }

    /** DTO for ProjectedNodeCommandResult. */
    public static final class ProjectedNodeCommandResult {
        public final ProjectedNodeCommandOutcome outcome;
        public final Long request_id;
        public final NodeCommandWarning warning;

        public ProjectedNodeCommandResult(ProjectedNodeCommandOutcome outcome, Long request_id, NodeCommandWarning warning) {
            this.outcome = outcome;
            this.request_id = request_id;
            this.warning = warning;
        }
    }

    /** DTO for ProjectedNodeEmbeddedServiceSnapshot. */
    public static final class ProjectedNodeEmbeddedServiceSnapshot {
        public final CoordinatorCandidateStatus coordinator_candidates;
        public final String network_name;
        public final String public_coordinator_url;
        public final String relay_addr;
        public final RelayAuthorizationAuditSnapshot relay_authorization;
        public final RelayGovernanceAuditSnapshot relay_governance;
        public final RelayHealthSnapshot relay_health;
        public final NodeEmbeddedServiceStatus relay_status;
        public final String signaling_addr;
        public final NodeEmbeddedServiceStatus status;

        public ProjectedNodeEmbeddedServiceSnapshot(CoordinatorCandidateStatus coordinator_candidates, String network_name, String public_coordinator_url, String relay_addr, RelayAuthorizationAuditSnapshot relay_authorization, RelayGovernanceAuditSnapshot relay_governance, RelayHealthSnapshot relay_health, NodeEmbeddedServiceStatus relay_status, String signaling_addr, NodeEmbeddedServiceStatus status) {
            this.coordinator_candidates = coordinator_candidates;
            this.network_name = network_name;
            this.public_coordinator_url = public_coordinator_url;
            this.relay_addr = relay_addr;
            this.relay_authorization = relay_authorization;
            this.relay_governance = relay_governance;
            this.relay_health = relay_health;
            this.relay_status = relay_status;
            this.signaling_addr = signaling_addr;
            this.status = status;
        }
    }

    /** DTO for ProjectedNodeEvent. */
    public static final class ProjectedNodeEvent {
        public final ProjectedNodeEventKind kind;
        public final Long sequence;
        public final Long snapshot_revision;

        public ProjectedNodeEvent(ProjectedNodeEventKind kind, Long sequence, Long snapshot_revision) {
            this.kind = kind;
            this.sequence = sequence;
            this.snapshot_revision = snapshot_revision;
        }
    }

    /** DTO for ProjectedNodeIdentitySnapshot. */
    public static final class ProjectedNodeIdentitySnapshot {
        public final String avatar;
        public final Long created_at_unix_ms;
        public final String display_name;
        public final String node_id;
        public final String public_key_fingerprint;

        public ProjectedNodeIdentitySnapshot(String avatar, Long created_at_unix_ms, String display_name, String node_id, String public_key_fingerprint) {
            this.avatar = avatar;
            this.created_at_unix_ms = created_at_unix_ms;
            this.display_name = display_name;
            this.node_id = node_id;
            this.public_key_fingerprint = public_key_fingerprint;
        }
    }

    /** DTO for ProjectedNodeInterfaceSnapshot. */
    public static final class ProjectedNodeInterfaceSnapshot {
        public final List<NodeInterfaceAddress> addresses;
        public final Boolean default_ipv4;
        public final Boolean default_ipv6;
        public final Long index;
        public final NodeInterfaceKind kind;
        public final Long mtu;
        public final String name;
        public final NodeInterfaceOwnership ownership;
        public final NodeInterfaceStatus status;

        public ProjectedNodeInterfaceSnapshot(List<NodeInterfaceAddress> addresses, Boolean default_ipv4, Boolean default_ipv6, Long index, NodeInterfaceKind kind, Long mtu, String name, NodeInterfaceOwnership ownership, NodeInterfaceStatus status) {
            this.addresses = addresses;
            this.default_ipv4 = default_ipv4;
            this.default_ipv6 = default_ipv6;
            this.index = index;
            this.kind = kind;
            this.mtu = mtu;
            this.name = name;
            this.ownership = ownership;
            this.status = status;
        }
    }

    /** DTO for ProjectedNodeNetworkJoinResult. */
    public static final class ProjectedNodeNetworkJoinResult {
        public final Boolean config_saved;
        public final Boolean idempotent;
        public final NodeNetworkMembershipSnapshot membership;
        public final ProjectedNodeSnapshot snapshot;
        public final Boolean started;

        public ProjectedNodeNetworkJoinResult(Boolean config_saved, Boolean idempotent, NodeNetworkMembershipSnapshot membership, ProjectedNodeSnapshot snapshot, Boolean started) {
            this.config_saved = config_saved;
            this.idempotent = idempotent;
            this.membership = membership;
            this.snapshot = snapshot;
            this.started = started;
        }
    }

    /** DTO for ProjectedNodeNetworkLeaveResult. */
    public static final class ProjectedNodeNetworkLeaveResult {
        public final Boolean left;
        public final String network_name;
        public final ProjectedNodeSnapshot snapshot;

        public ProjectedNodeNetworkLeaveResult(Boolean left, String network_name, ProjectedNodeSnapshot snapshot) {
            this.left = left;
            this.network_name = network_name;
            this.snapshot = snapshot;
        }
    }

    /** DTO for ProjectedNodeNetworkSnapshot. */
    public static final class ProjectedNodeNetworkSnapshot {
        public final String assigned_ipv4;
        public final String assigned_ipv6;
        public final NodeNetworkDeviceCounts devices;
        public final Long last_disconnected_at_unix_ms;
        public final String name;
        public final NodeNatSnapshot nat;
        public final List<String> p2p_endpoints;
        public final String p2p_listen_addr;
        public final Long peer_count;
        public final String relay_provider_node_id;
        public final List<NodeNetworkRole> roles;
        public final NodeNetworkStatus status;
        public final NodeTrafficSnapshot traffic;
        public final String tun_name;
        public final Long uptime_secs;

        public ProjectedNodeNetworkSnapshot(String assigned_ipv4, String assigned_ipv6, NodeNetworkDeviceCounts devices, Long last_disconnected_at_unix_ms, String name, NodeNatSnapshot nat, List<String> p2p_endpoints, String p2p_listen_addr, Long peer_count, String relay_provider_node_id, List<NodeNetworkRole> roles, NodeNetworkStatus status, NodeTrafficSnapshot traffic, String tun_name, Long uptime_secs) {
            this.assigned_ipv4 = assigned_ipv4;
            this.assigned_ipv6 = assigned_ipv6;
            this.devices = devices;
            this.last_disconnected_at_unix_ms = last_disconnected_at_unix_ms;
            this.name = name;
            this.nat = nat;
            this.p2p_endpoints = p2p_endpoints;
            this.p2p_listen_addr = p2p_listen_addr;
            this.peer_count = peer_count;
            this.relay_provider_node_id = relay_provider_node_id;
            this.roles = roles;
            this.status = status;
            this.traffic = traffic;
            this.tun_name = tun_name;
            this.uptime_secs = uptime_secs;
        }
    }

    /** DTO for ProjectedNodePeerSnapshot. */
    public static final class ProjectedNodePeerSnapshot {
        public final String display_name;
        public final List<String> endpoints;
        public final PeerTrafficPath last_tx_path;
        public final Long loss_probe_count;
        public final Double loss_rate;
        public final String network_name;
        public final Boolean online;
        public final Boolean p2p_active;
        public final Boolean p2p_healthy;
        public final String peer_id;
        public final Long rtt_us;
        public final Long rtt_variation_us;
        public final NodeTrafficSnapshot traffic;
        public final String virtual_ipv4;
        public final String virtual_ipv6;

        public ProjectedNodePeerSnapshot(String display_name, List<String> endpoints, PeerTrafficPath last_tx_path, Long loss_probe_count, Double loss_rate, String network_name, Boolean online, Boolean p2p_active, Boolean p2p_healthy, String peer_id, Long rtt_us, Long rtt_variation_us, NodeTrafficSnapshot traffic, String virtual_ipv4, String virtual_ipv6) {
            this.display_name = display_name;
            this.endpoints = endpoints;
            this.last_tx_path = last_tx_path;
            this.loss_probe_count = loss_probe_count;
            this.loss_rate = loss_rate;
            this.network_name = network_name;
            this.online = online;
            this.p2p_active = p2p_active;
            this.p2p_healthy = p2p_healthy;
            this.peer_id = peer_id;
            this.rtt_us = rtt_us;
            this.rtt_variation_us = rtt_variation_us;
            this.traffic = traffic;
            this.virtual_ipv4 = virtual_ipv4;
            this.virtual_ipv6 = virtual_ipv6;
        }
    }

    /** DTO for ProjectedNodeSnapshot. */
    public static final class ProjectedNodeSnapshot {
        public final NodeAccessControlSnapshot access_control;
        public final NodeCapabilityRegistrySnapshot capabilities;
        public final NodeConfigurationSnapshot configuration;
        public final List<NodeTrafficConnection> connections;
        public final NodeControlHealth control_health;
        public final NodeDiscoveryIndexSnapshot discovery_index;
        public final List<ProjectedNodeEmbeddedServiceSnapshot> embedded_services;
        public final ExitNodeCapabilities exit_node_capabilities;
        public final List<NodeExitSelectionSnapshot> exit_selections;
        public final ProjectedNodeIdentitySnapshot identity;
        public final List<NodeProblem> interface_problems;
        public final List<ProjectedNodeInterfaceSnapshot> interfaces;
        public final NodeProblem last_error;
        public final NodeLifecycleSnapshot lifecycle;
        public final LocalExitCapabilitySnapshot local_exit;
        public final List<NodeLogEntry> logs;
        public final List<NodeNetworkMembershipSnapshot> memberships;
        public final List<NodeNetworkProfileSnapshot> network_profiles;
        public final List<ProjectedNodeNetworkSnapshot> networks;
        public final List<ProjectedNodePeerSnapshot> peers;
        public final NodePermissionSnapshot permissions;
        public final List<ProjectedActivityEntry> recent_activity;
        public final List<NodeRelayTrafficConnection> relay_connections;
        public final Long revision;
        public final List<NodeRoutingSummarySnapshot> routing_summaries;
        public final List<NodeSourceReadFailure> source_read_failures;
        public final TopologySnapshot topology;
        public final String traffic_exit_name;
        public final TrafficRoutingPageModel traffic_routing_page;
        public final TrafficSessionSnapshot traffic_session;
        public final TunCapabilities tun_capabilities;
        public final UiModeResolution ui_mode;

        public ProjectedNodeSnapshot(NodeAccessControlSnapshot access_control, NodeCapabilityRegistrySnapshot capabilities, NodeConfigurationSnapshot configuration, List<NodeTrafficConnection> connections, NodeControlHealth control_health, NodeDiscoveryIndexSnapshot discovery_index, List<ProjectedNodeEmbeddedServiceSnapshot> embedded_services, ExitNodeCapabilities exit_node_capabilities, List<NodeExitSelectionSnapshot> exit_selections, ProjectedNodeIdentitySnapshot identity, List<NodeProblem> interface_problems, List<ProjectedNodeInterfaceSnapshot> interfaces, NodeProblem last_error, NodeLifecycleSnapshot lifecycle, LocalExitCapabilitySnapshot local_exit, List<NodeLogEntry> logs, List<NodeNetworkMembershipSnapshot> memberships, List<NodeNetworkProfileSnapshot> network_profiles, List<ProjectedNodeNetworkSnapshot> networks, List<ProjectedNodePeerSnapshot> peers, NodePermissionSnapshot permissions, List<ProjectedActivityEntry> recent_activity, List<NodeRelayTrafficConnection> relay_connections, Long revision, List<NodeRoutingSummarySnapshot> routing_summaries, List<NodeSourceReadFailure> source_read_failures, TopologySnapshot topology, String traffic_exit_name, TrafficRoutingPageModel traffic_routing_page, TrafficSessionSnapshot traffic_session, TunCapabilities tun_capabilities, UiModeResolution ui_mode) {
            this.access_control = access_control;
            this.capabilities = capabilities;
            this.configuration = configuration;
            this.connections = connections;
            this.control_health = control_health;
            this.discovery_index = discovery_index;
            this.embedded_services = embedded_services;
            this.exit_node_capabilities = exit_node_capabilities;
            this.exit_selections = exit_selections;
            this.identity = identity;
            this.interface_problems = interface_problems;
            this.interfaces = interfaces;
            this.last_error = last_error;
            this.lifecycle = lifecycle;
            this.local_exit = local_exit;
            this.logs = logs;
            this.memberships = memberships;
            this.network_profiles = network_profiles;
            this.networks = networks;
            this.peers = peers;
            this.permissions = permissions;
            this.recent_activity = recent_activity;
            this.relay_connections = relay_connections;
            this.revision = revision;
            this.routing_summaries = routing_summaries;
            this.source_read_failures = source_read_failures;
            this.topology = topology;
            this.traffic_exit_name = traffic_exit_name;
            this.traffic_routing_page = traffic_routing_page;
            this.traffic_session = traffic_session;
            this.tun_capabilities = tun_capabilities;
            this.ui_mode = ui_mode;
        }
    }

    /** DTO for RelayAuthorizationAuditSnapshot. */
    public static final class RelayAuthorizationAuditSnapshot {
        public final List<RelayAuthorizationDiagnostic> decisions;
        public final String existing_session_policy;
        public final String network_id;
        public final Long policy_revision;
        public final Long policy_updated_at_unix_ms;
        public final String provider_node_id;
        public final Boolean truncated;

        public RelayAuthorizationAuditSnapshot(List<RelayAuthorizationDiagnostic> decisions, String existing_session_policy, String network_id, Long policy_revision, Long policy_updated_at_unix_ms, String provider_node_id, Boolean truncated) {
            this.decisions = decisions;
            this.existing_session_policy = existing_session_policy;
            this.network_id = network_id;
            this.policy_revision = policy_revision;
            this.policy_updated_at_unix_ms = policy_updated_at_unix_ms;
            this.provider_node_id = provider_node_id;
            this.truncated = truncated;
        }
    }

    /** DTO for RelayAuthorizationDiagnostic. */
    public static final class RelayAuthorizationDiagnostic {
        public final Boolean allowed;
        public final RelayAuthorizationSourceDiagnostic consumer;
        public final EffectiveAccessReason final_reason;
        public final String node_id;
        public final RelayAuthorizationSourceDiagnostic provider;

        public RelayAuthorizationDiagnostic(Boolean allowed, RelayAuthorizationSourceDiagnostic consumer, EffectiveAccessReason final_reason, String node_id, RelayAuthorizationSourceDiagnostic provider) {
            this.allowed = allowed;
            this.consumer = consumer;
            this.final_reason = final_reason;
            this.node_id = node_id;
            this.provider = provider;
        }
    }

    /** DTO for RelayAuthorizationSourceDiagnostic. */
    public static final class RelayAuthorizationSourceDiagnostic {
        public final Boolean allowed;
        public final EffectivePolicyLayer layer;
        public final Long local_policy_revision;
        public final Long network_acl_revision;
        public final EffectiveAccessReason reason;
        public final Boolean reauthentication_satisfied;

        public RelayAuthorizationSourceDiagnostic(Boolean allowed, EffectivePolicyLayer layer, Long local_policy_revision, Long network_acl_revision, EffectiveAccessReason reason, Boolean reauthentication_satisfied) {
            this.allowed = allowed;
            this.layer = layer;
            this.local_policy_revision = local_policy_revision;
            this.network_acl_revision = network_acl_revision;
            this.reason = reason;
            this.reauthentication_satisfied = reauthentication_satisfied;
        }
    }

    /** DTO for RelayGovernanceAuditSnapshot. */
    public static final class RelayGovernanceAuditSnapshot {
        public final Long dropped_events;
        public final List<RelayGovernanceEvent> events;

        public RelayGovernanceAuditSnapshot(Long dropped_events, List<RelayGovernanceEvent> events) {
            this.dropped_events = dropped_events;
            this.events = events;
        }
    }

    /** DTO for RelayGovernanceEvent. */
    public static final class RelayGovernanceEvent {
        public final RelayGovernanceAction action;
        public final Long limit;
        public final String node_id;
        public final Long observed;
        public final Long occurred_at_unix_ms;
        public final Long policy_revision;
        public final Long previous_policy_revision;
        public final String reason_code;
        public final Long reset_at_unix_ms;

        public RelayGovernanceEvent(RelayGovernanceAction action, Long limit, String node_id, Long observed, Long occurred_at_unix_ms, Long policy_revision, Long previous_policy_revision, String reason_code, Long reset_at_unix_ms) {
            this.action = action;
            this.limit = limit;
            this.node_id = node_id;
            this.observed = observed;
            this.occurred_at_unix_ms = occurred_at_unix_ms;
            this.policy_revision = policy_revision;
            this.previous_policy_revision = previous_policy_revision;
            this.reason_code = reason_code;
            this.reset_at_unix_ms = reset_at_unix_ms;
        }
    }

    /** DTO for RelayHealthSnapshot. */
    public static final class RelayHealthSnapshot {
        public final Boolean authorization_valid;
        public final Boolean forwarding_observed;
        public final List<RelayHealthIssue> issues;
        public final RelayLifecycleState lifecycle;
        public final List<RelayLimitSource> limit_sources;
        public final RelayLimitPolicy limits;
        public final String listen_addr;
        public final Boolean listener_bound;
        public final RelayReachabilityState network_reachability;
        public final Long observed_at_unix_ms;
        public final Boolean quota_limited;
        public final String reason_code;
        public final RelayHealthStatus status;
        public final RelayUsageSnapshot usage;

        public RelayHealthSnapshot(Boolean authorization_valid, Boolean forwarding_observed, List<RelayHealthIssue> issues, RelayLifecycleState lifecycle, List<RelayLimitSource> limit_sources, RelayLimitPolicy limits, String listen_addr, Boolean listener_bound, RelayReachabilityState network_reachability, Long observed_at_unix_ms, Boolean quota_limited, String reason_code, RelayHealthStatus status, RelayUsageSnapshot usage) {
            this.authorization_valid = authorization_valid;
            this.forwarding_observed = forwarding_observed;
            this.issues = issues;
            this.lifecycle = lifecycle;
            this.limit_sources = limit_sources;
            this.limits = limits;
            this.listen_addr = listen_addr;
            this.listener_bound = listener_bound;
            this.network_reachability = network_reachability;
            this.observed_at_unix_ms = observed_at_unix_ms;
            this.quota_limited = quota_limited;
            this.reason_code = reason_code;
            this.status = status;
            this.usage = usage;
        }
    }

    /** DTO for RelayLimitPolicy. */
    public static final class RelayLimitPolicy {
        public final Long max_bandwidth_kbps;
        public final Long max_bytes;
        public final Long max_concurrent_streams;
        public final Long max_connections;
        public final Integer max_cpu_percent;
        public final Long max_memory_bytes;
        public final Long max_session_duration_secs;
        public final Long quota_reset_at_unix_ms;

        public RelayLimitPolicy(Long max_bandwidth_kbps, Long max_bytes, Long max_concurrent_streams, Long max_connections, Integer max_cpu_percent, Long max_memory_bytes, Long max_session_duration_secs, Long quota_reset_at_unix_ms) {
            this.max_bandwidth_kbps = max_bandwidth_kbps;
            this.max_bytes = max_bytes;
            this.max_concurrent_streams = max_concurrent_streams;
            this.max_connections = max_connections;
            this.max_cpu_percent = max_cpu_percent;
            this.max_memory_bytes = max_memory_bytes;
            this.max_session_duration_secs = max_session_duration_secs;
            this.quota_reset_at_unix_ms = quota_reset_at_unix_ms;
        }
    }

    /** DTO for RelayUsageSnapshot. */
    public static final class RelayUsageSnapshot {
        public final Long active_connections;
        public final Long active_sessions;
        public final Long active_streams;
        public final RelayMeasurementState cpu_measurement;
        public final Long forwarded_bytes;
        public final Long forwarded_packets;
        public final Long last_forwarded_at_unix_ms;
        public final Long last_forwarding_failure_at_unix_ms;
        public final RelayMeasurementState memory_measurement;
        public final Integer observed_cpu_percent;
        public final Long observed_memory_bytes;
        public final Long oldest_session_age_secs;
        public final Long quota_reset_at_unix_ms;
        public final Long quota_started_at_unix_ms;
        public final Long rejected_connections;
        public final Long rejected_packets;

        public RelayUsageSnapshot(Long active_connections, Long active_sessions, Long active_streams, RelayMeasurementState cpu_measurement, Long forwarded_bytes, Long forwarded_packets, Long last_forwarded_at_unix_ms, Long last_forwarding_failure_at_unix_ms, RelayMeasurementState memory_measurement, Integer observed_cpu_percent, Long observed_memory_bytes, Long oldest_session_age_secs, Long quota_reset_at_unix_ms, Long quota_started_at_unix_ms, Long rejected_connections, Long rejected_packets) {
            this.active_connections = active_connections;
            this.active_sessions = active_sessions;
            this.active_streams = active_streams;
            this.cpu_measurement = cpu_measurement;
            this.forwarded_bytes = forwarded_bytes;
            this.forwarded_packets = forwarded_packets;
            this.last_forwarded_at_unix_ms = last_forwarded_at_unix_ms;
            this.last_forwarding_failure_at_unix_ms = last_forwarding_failure_at_unix_ms;
            this.memory_measurement = memory_measurement;
            this.observed_cpu_percent = observed_cpu_percent;
            this.observed_memory_bytes = observed_memory_bytes;
            this.oldest_session_age_secs = oldest_session_age_secs;
            this.quota_reset_at_unix_ms = quota_reset_at_unix_ms;
            this.quota_started_at_unix_ms = quota_started_at_unix_ms;
            this.rejected_connections = rejected_connections;
            this.rejected_packets = rejected_packets;
        }
    }

    /** DTO for TopologyBoundary. */
    public static final class TopologyBoundary {
        public final List<CapabilityKind> capabilities;
        public final Long member_count;
        public final String name;
        public final String network_id;
        public final MembershipRole viewer_role;
        public final Long visible_member_count;

        public TopologyBoundary(List<CapabilityKind> capabilities, Long member_count, String name, String network_id, MembershipRole viewer_role, Long visible_member_count) {
            this.capabilities = capabilities;
            this.member_count = member_count;
            this.name = name;
            this.network_id = network_id;
            this.viewer_role = viewer_role;
            this.visible_member_count = visible_member_count;
        }
    }

    /** DTO for TopologyCluster. */
    public static final class TopologyCluster {
        public final Boolean expandable;
        public final Long hidden_member_count;
        public final String network_id;
        public final List<String> sample;

        public TopologyCluster(Boolean expandable, Long hidden_member_count, String network_id, List<String> sample) {
            this.expandable = expandable;
            this.hidden_member_count = hidden_member_count;
            this.network_id = network_id;
            this.sample = sample;
        }
    }

    /** DTO for TopologyConnection. */
    public static final class TopologyConnection {
        public final String connection_id;
        public final String from;
        public final List<String> networks;
        public final Long observed_at_unix_ms;
        public final TopologyPath path;
        public final String relay_node_id;
        public final TopologyConnectionState state;
        public final String to;

        public TopologyConnection(String connection_id, String from, List<String> networks, Long observed_at_unix_ms, TopologyPath path, String relay_node_id, TopologyConnectionState state, String to) {
            this.connection_id = connection_id;
            this.from = from;
            this.networks = networks;
            this.observed_at_unix_ms = observed_at_unix_ms;
            this.path = path;
            this.relay_node_id = relay_node_id;
            this.state = state;
            this.to = to;
        }
    }

    /** DTO for TopologyNode. */
    public static final class TopologyNode {
        public final List<CapabilityKind> capabilities;
        public final String display_name;
        public final TopologyNodeHealth health;
        public final Boolean is_self;
        public final List<TopologyNodeNetwork> networks;
        public final String node_id;

        public TopologyNode(List<CapabilityKind> capabilities, String display_name, TopologyNodeHealth health, Boolean is_self, List<TopologyNodeNetwork> networks, String node_id) {
            this.capabilities = capabilities;
            this.display_name = display_name;
            this.health = health;
            this.is_self = is_self;
            this.networks = networks;
            this.node_id = node_id;
        }
    }

    /** DTO for TopologyNodeNetwork. */
    public static final class TopologyNodeNetwork {
        public final List<CapabilityKind> capabilities;
        public final TopologyNodeHealth health;
        public final String network_id;
        public final NetworkMemberPresence presence;
        public final MembershipRole role;
        public final NetworkMemberStatus status;

        public TopologyNodeNetwork(List<CapabilityKind> capabilities, TopologyNodeHealth health, String network_id, NetworkMemberPresence presence, MembershipRole role, NetworkMemberStatus status) {
            this.capabilities = capabilities;
            this.health = health;
            this.network_id = network_id;
            this.presence = presence;
            this.role = role;
            this.status = status;
        }
    }

    /** DTO for TopologySnapshot. */
    public static final class TopologySnapshot {
        public final List<TopologyBoundary> boundaries;
        public final List<TopologyCluster> clusters;
        public final List<TopologyConnection> connections;
        public final Long generated_at_unix_ms;
        public final List<TopologyNode> nodes;
        public final Long revision;
        public final Boolean truncated;
        public final String viewer;

        public TopologySnapshot(List<TopologyBoundary> boundaries, List<TopologyCluster> clusters, List<TopologyConnection> connections, Long generated_at_unix_ms, List<TopologyNode> nodes, Long revision, Boolean truncated, String viewer) {
            this.boundaries = boundaries;
            this.clusters = clusters;
            this.connections = connections;
            this.generated_at_unix_ms = generated_at_unix_ms;
            this.nodes = nodes;
            this.revision = revision;
            this.truncated = truncated;
            this.viewer = viewer;
        }
    }

    /** DTO for TrafficDefaultPolicy. */
    public static final class TrafficDefaultPolicy {
        public final TrafficAction action;
        public final Long confirmed_at_unix_ms;
        public final TrafficDefaultConfirmedBy confirmed_by;

        public TrafficDefaultPolicy(TrafficAction action, Long confirmed_at_unix_ms, TrafficDefaultConfirmedBy confirmed_by) {
            this.action = action;
            this.confirmed_at_unix_ms = confirmed_at_unix_ms;
            this.confirmed_by = confirmed_by;
        }
    }

    /** DTO for TrafficFailureDecision. */
    public static final class TrafficFailureDecision {
        public final String consequence_key;
        public final ConfirmedTrafficDirectFallback direct_fallback;
        public final String failure;
        public final TrafficFailureOutcome outcome;
        public final TrafficFailureDecisionReason reason;
        public final TrafficFailureRecoveryAction recovery_action;

        public TrafficFailureDecision(String consequence_key, ConfirmedTrafficDirectFallback direct_fallback, String failure, TrafficFailureOutcome outcome, TrafficFailureDecisionReason reason, TrafficFailureRecoveryAction recovery_action) {
            this.consequence_key = consequence_key;
            this.direct_fallback = direct_fallback;
            this.failure = failure;
            this.outcome = outcome;
            this.reason = reason;
            this.recovery_action = recovery_action;
        }
    }

    /** DTO for TrafficFailurePolicy. */
    public static final class TrafficFailurePolicy {
        public final ConfirmedTrafficDirectFallback direct_fallback;

        public TrafficFailurePolicy(ConfirmedTrafficDirectFallback direct_fallback) {
            this.direct_fallback = direct_fallback;
        }
    }

    /** DTO for TrafficFlow. */
    public static final class TrafficFlow {
        public final ApplicationIdentity application;
        public final String destination_ip;
        public final Integer destination_port;
        public final String domain;
        public final TrafficProtocol protocol;

        public TrafficFlow(ApplicationIdentity application, String destination_ip, Integer destination_port, String domain, TrafficProtocol protocol) {
            this.application = application;
            this.destination_ip = destination_ip;
            this.destination_port = destination_port;
            this.domain = domain;
            this.protocol = protocol;
        }
    }

    /** DTO for TrafficMatch. */
    public static final class TrafficMatch {
        public final List<ApplicationIdentity> applications;
        public final List<String> destination_cidrs;
        public final List<PortRange> destination_ports;
        public final List<String> domain_suffixes;
        public final List<String> exact_domains;
        public final List<TrafficProtocol> protocols;

        public TrafficMatch(List<ApplicationIdentity> applications, List<String> destination_cidrs, List<PortRange> destination_ports, List<String> domain_suffixes, List<String> exact_domains, List<TrafficProtocol> protocols) {
            this.applications = applications;
            this.destination_cidrs = destination_cidrs;
            this.destination_ports = destination_ports;
            this.domain_suffixes = domain_suffixes;
            this.exact_domains = exact_domains;
            this.protocols = protocols;
        }
    }

    /** DTO for TrafficPolicy. */
    public static final class TrafficPolicy {
        public final TrafficDefaultPolicy default_policy;
        public final TrafficFailurePolicy failure_policy;
        public final String node_id;
        public final Long revision;
        public final List<TrafficRule> rules;

        public TrafficPolicy(TrafficDefaultPolicy default_policy, TrafficFailurePolicy failure_policy, String node_id, Long revision, List<TrafficRule> rules) {
            this.default_policy = default_policy;
            this.failure_policy = failure_policy;
            this.node_id = node_id;
            this.revision = revision;
            this.rules = rules;
        }
    }

    /** DTO for TrafficPolicyAffectedObject. */
    public static final class TrafficPolicyAffectedObject {
        public final TrafficPolicyObjectKind kind;
        public final String object_id;

        public TrafficPolicyAffectedObject(TrafficPolicyObjectKind kind, String object_id) {
            this.kind = kind;
            this.object_id = object_id;
        }
    }

    /** DTO for TrafficPolicyApplyResult. */
    public static final class TrafficPolicyApplyResult {
        public final List<TrafficPolicyAffectedObject> affected_objects;
        public final String content_hash;
        public final List<TrafficPolicyDiffEntry> diffs;
        public final TrafficPolicyHistoryEntry history;
        public final Boolean no_op;
        public final TrafficPolicy policy;
        public final Long previous_revision;
        public final Long revision;

        public TrafficPolicyApplyResult(List<TrafficPolicyAffectedObject> affected_objects, String content_hash, List<TrafficPolicyDiffEntry> diffs, TrafficPolicyHistoryEntry history, Boolean no_op, TrafficPolicy policy, Long previous_revision, Long revision) {
            this.affected_objects = affected_objects;
            this.content_hash = content_hash;
            this.diffs = diffs;
            this.history = history;
            this.no_op = no_op;
            this.policy = policy;
            this.previous_revision = previous_revision;
            this.revision = revision;
        }
    }

    /** DTO for TrafficPolicyCurrent. */
    public static final class TrafficPolicyCurrent {
        public final String content_hash;
        public final TrafficPolicy policy;
        public final Long revision;

        public TrafficPolicyCurrent(String content_hash, TrafficPolicy policy, Long revision) {
            this.content_hash = content_hash;
            this.policy = policy;
            this.revision = revision;
        }
    }

    /** DTO for TrafficPolicyDiffEntry. */
    public static final class TrafficPolicyDiffEntry {
        public final Object after;
        public final Object before;
        public final TrafficPolicyChangeKind change;
        public final String path;

        public TrafficPolicyDiffEntry(Object after, Object before, TrafficPolicyChangeKind change, String path) {
            this.after = after;
            this.before = before;
            this.change = change;
            this.path = path;
        }
    }

    /** DTO for TrafficPolicyDraft. */
    public static final class TrafficPolicyDraft {
        public final TrafficDefaultPolicy default_policy;
        public final TrafficFailurePolicy failure_policy;
        public final String node_id;
        public final List<TrafficRule> rules;

        public TrafficPolicyDraft(TrafficDefaultPolicy default_policy, TrafficFailurePolicy failure_policy, String node_id, List<TrafficRule> rules) {
            this.default_policy = default_policy;
            this.failure_policy = failure_policy;
            this.node_id = node_id;
            this.rules = rules;
        }
    }

    /** DTO for TrafficPolicyHistoryEntry. */
    public static final class TrafficPolicyHistoryEntry {
        public final TrafficPolicyChangeAction action;
        public final String actor;
        public final List<TrafficPolicyAffectedObject> affected_objects;
        public final Long applied_revision;
        public final Long candidate_revision;
        public final String content_hash;
        public final List<TrafficPolicyDiffEntry> diffs;
        public final String occurred_at;
        public final TrafficPolicyHistoryOutcome outcome;
        public final Long previous_revision;
        public final String reason;
        public final String reason_code;
        public final String source;
        public final Long target_revision;
        public final String transaction_id;

        public TrafficPolicyHistoryEntry(TrafficPolicyChangeAction action, String actor, List<TrafficPolicyAffectedObject> affected_objects, Long applied_revision, Long candidate_revision, String content_hash, List<TrafficPolicyDiffEntry> diffs, String occurred_at, TrafficPolicyHistoryOutcome outcome, Long previous_revision, String reason, String reason_code, String source, Long target_revision, String transaction_id) {
            this.action = action;
            this.actor = actor;
            this.affected_objects = affected_objects;
            this.applied_revision = applied_revision;
            this.candidate_revision = candidate_revision;
            this.content_hash = content_hash;
            this.diffs = diffs;
            this.occurred_at = occurred_at;
            this.outcome = outcome;
            this.previous_revision = previous_revision;
            this.reason = reason;
            this.reason_code = reason_code;
            this.source = source;
            this.target_revision = target_revision;
            this.transaction_id = transaction_id;
        }
    }

    /** DTO for TrafficPolicyHistorySnapshot. */
    public static final class TrafficPolicyHistorySnapshot {
        public final Long current_revision;
        public final List<TrafficPolicyHistoryEntry> entries;

        public TrafficPolicyHistorySnapshot(Long current_revision, List<TrafficPolicyHistoryEntry> entries) {
            this.current_revision = current_revision;
            this.entries = entries;
        }
    }

    /** DTO for TrafficPolicyPreview. */
    public static final class TrafficPolicyPreview {
        public final List<TrafficPolicyAffectedObject> affected_objects;
        public final Boolean can_apply;
        public final TrafficPolicy candidate;
        public final Long candidate_revision;
        public final TrafficPolicy current;
        public final Long current_revision;
        public final List<TrafficPolicyDiffEntry> diffs;
        public final Long expected_revision;
        public final Boolean has_changes;
        public final Boolean revision_conflict;
        public final List<TrafficRuleRisk> risks;
        public final Long rollback_target_revision;

        public TrafficPolicyPreview(List<TrafficPolicyAffectedObject> affected_objects, Boolean can_apply, TrafficPolicy candidate, Long candidate_revision, TrafficPolicy current, Long current_revision, List<TrafficPolicyDiffEntry> diffs, Long expected_revision, Boolean has_changes, Boolean revision_conflict, List<TrafficRuleRisk> risks, Long rollback_target_revision) {
            this.affected_objects = affected_objects;
            this.can_apply = can_apply;
            this.candidate = candidate;
            this.candidate_revision = candidate_revision;
            this.current = current;
            this.current_revision = current_revision;
            this.diffs = diffs;
            this.expected_revision = expected_revision;
            this.has_changes = has_changes;
            this.revision_conflict = revision_conflict;
            this.risks = risks;
            this.rollback_target_revision = rollback_target_revision;
        }
    }

    /** DTO for TrafficPolicyRollbackResult. */
    public static final class TrafficPolicyRollbackResult {
        public final List<TrafficPolicyAffectedObject> affected_objects;
        public final String content_hash;
        public final List<TrafficPolicyDiffEntry> diffs;
        public final TrafficPolicyHistoryEntry history;
        public final TrafficPolicy policy;
        public final Long previous_revision;
        public final Long revision;
        public final Long target_revision;

        public TrafficPolicyRollbackResult(List<TrafficPolicyAffectedObject> affected_objects, String content_hash, List<TrafficPolicyDiffEntry> diffs, TrafficPolicyHistoryEntry history, TrafficPolicy policy, Long previous_revision, Long revision, Long target_revision) {
            this.affected_objects = affected_objects;
            this.content_hash = content_hash;
            this.diffs = diffs;
            this.history = history;
            this.policy = policy;
            this.previous_revision = previous_revision;
            this.revision = revision;
            this.target_revision = target_revision;
        }
    }

    /** DTO for TrafficPolicyTestComparison. */
    public static final class TrafficPolicyTestComparison {
        public final TrafficPolicyTestDecision after;
        public final TrafficPolicyTestDecision before;
        public final TrafficPolicyTestDelta delta;
        public final String network_id;
        public final TrafficPolicyTestContextSource source;

        public TrafficPolicyTestComparison(TrafficPolicyTestDecision after, TrafficPolicyTestDecision before, TrafficPolicyTestDelta delta, String network_id, TrafficPolicyTestContextSource source) {
            this.after = after;
            this.before = before;
            this.delta = delta;
            this.network_id = network_id;
            this.source = source;
        }
    }

    /** DTO for TrafficPolicyTestDelta. */
    public static final class TrafficPolicyTestDelta {
        public final Boolean changed;
        public final Boolean failure_outcomes_changed;
        public final Boolean matched_rule_changed;
        public final Boolean route_changed;

        public TrafficPolicyTestDelta(Boolean changed, Boolean failure_outcomes_changed, Boolean matched_rule_changed, Boolean route_changed) {
            this.changed = changed;
            this.failure_outcomes_changed = failure_outcomes_changed;
            this.matched_rule_changed = matched_rule_changed;
            this.route_changed = route_changed;
        }
    }

    /** DTO for TrafficPolicyTestInput. */
    public static final class TrafficPolicyTestInput {
        public final String fixed_exit;
        public final String fixed_network;
        public final TrafficFlow flow;
        public final String network_id;
        public final TrafficPolicyTestContextSource source;

        public TrafficPolicyTestInput(String fixed_exit, String fixed_network, TrafficFlow flow, String network_id, TrafficPolicyTestContextSource source) {
            this.fixed_exit = fixed_exit;
            this.fixed_network = fixed_network;
            this.flow = flow;
            this.network_id = network_id;
            this.source = source;
        }
    }

    /** DTO for TrafficRoutingDefaultPolicyView. */
    public static final class TrafficRoutingDefaultPolicyView {
        public final TrafficAction action;
        public final Long confirmed_at_unix_ms;
        public final TrafficDefaultConfirmedBy confirmed_by;
        public final TrafficRoutingTargetRef target;

        public TrafficRoutingDefaultPolicyView(TrafficAction action, Long confirmed_at_unix_ms, TrafficDefaultConfirmedBy confirmed_by, TrafficRoutingTargetRef target) {
            this.action = action;
            this.confirmed_at_unix_ms = confirmed_at_unix_ms;
            this.confirmed_by = confirmed_by;
            this.target = target;
        }
    }

    /** DTO for TrafficRoutingHardConstraints. */
    public static final class TrafficRoutingHardConstraints {
        public final String fixed_exit;
        public final String fixed_network;

        public TrafficRoutingHardConstraints(String fixed_exit, String fixed_network) {
            this.fixed_exit = fixed_exit;
            this.fixed_network = fixed_network;
        }
    }

    /** DTO for TrafficRoutingHitSample. */
    public static final class TrafficRoutingHitSample {
        public final String activity_id;
        public final TrafficAction after_action;
        public final TrafficDecisionReason after_reason;
        public final String after_rule_id;
        public final TrafficAction before_action;
        public final String diagnostic_id;
        public final TrafficFlow flow;
        public final String sample_id;

        public TrafficRoutingHitSample(String activity_id, TrafficAction after_action, TrafficDecisionReason after_reason, String after_rule_id, TrafficAction before_action, String diagnostic_id, TrafficFlow flow, String sample_id) {
            this.activity_id = activity_id;
            this.after_action = after_action;
            this.after_reason = after_reason;
            this.after_rule_id = after_rule_id;
            this.before_action = before_action;
            this.diagnostic_id = diagnostic_id;
            this.flow = flow;
            this.sample_id = sample_id;
        }
    }

    /** DTO for TrafficRoutingMoveAction. */
    public static final class TrafficRoutingMoveAction {
        public final String action_id;
        public final TrafficRoutingRuleDirection direction;
        public final Long from_index;
        public final String keyboard_shortcut;
        public final String rule_id;
        public final Long target_index;

        public TrafficRoutingMoveAction(String action_id, TrafficRoutingRuleDirection direction, Long from_index, String keyboard_shortcut, String rule_id, Long target_index) {
            this.action_id = action_id;
            this.direction = direction;
            this.from_index = from_index;
            this.keyboard_shortcut = keyboard_shortcut;
            this.rule_id = rule_id;
            this.target_index = target_index;
        }
    }

    /** DTO for TrafficRoutingNavigation. */
    public static final class TrafficRoutingNavigation {
        public final String network_name;
        public final String object_id;
        public final String page_id;

        public TrafficRoutingNavigation(String network_name, String object_id, String page_id) {
            this.network_name = network_name;
            this.object_id = object_id;
            this.page_id = page_id;
        }
    }

    /** DTO for TrafficRoutingObservedHit. */
    public static final class TrafficRoutingObservedHit {
        public final String activity_id;
        public final String diagnostic_id;
        public final TrafficFlow flow;
        public final String sample_id;

        public TrafficRoutingObservedHit(String activity_id, String diagnostic_id, TrafficFlow flow, String sample_id) {
            this.activity_id = activity_id;
            this.diagnostic_id = diagnostic_id;
            this.flow = flow;
            this.sample_id = sample_id;
        }
    }

    /** DTO for TrafficRoutingPageModel. */
    public static final class TrafficRoutingPageModel {
        public final Long authority_revision;
        public final Boolean can_edit;
        public final TrafficRoutingDefaultPolicyView default_policy;
        public final TrafficFailurePolicy failure_policy;
        public final TrafficRoutingTargetRef hard_constraint_target;
        public final TrafficRoutingHardConstraints hard_constraints;
        public final String node_id;
        public final TrafficRoutingObservation observation;
        public final List<TrafficRoutingRuleView> rules;
        public final List<TrafficRoutingTarget> targets;
        public final TrafficRoutingWorkflowState workflow;

        public TrafficRoutingPageModel(Long authority_revision, Boolean can_edit, TrafficRoutingDefaultPolicyView default_policy, TrafficFailurePolicy failure_policy, TrafficRoutingTargetRef hard_constraint_target, TrafficRoutingHardConstraints hard_constraints, String node_id, TrafficRoutingObservation observation, List<TrafficRoutingRuleView> rules, List<TrafficRoutingTarget> targets, TrafficRoutingWorkflowState workflow) {
            this.authority_revision = authority_revision;
            this.can_edit = can_edit;
            this.default_policy = default_policy;
            this.failure_policy = failure_policy;
            this.hard_constraint_target = hard_constraint_target;
            this.hard_constraints = hard_constraints;
            this.node_id = node_id;
            this.observation = observation;
            this.rules = rules;
            this.targets = targets;
            this.workflow = workflow;
        }
    }

    /** DTO for TrafficRoutingRuleImpact. */
    public static final class TrafficRoutingRuleImpact {
        public final TrafficRoutingRuleActivityEffect activity_effect;
        public final List<String> activity_ids;
        public final TrafficRoutingRuleChange change;
        public final List<String> diagnostic_ids;
        public final List<TrafficRoutingHitSample> hit_samples;
        public final TrafficAction previous_action;
        public final String rule_id;

        public TrafficRoutingRuleImpact(TrafficRoutingRuleActivityEffect activity_effect, List<String> activity_ids, TrafficRoutingRuleChange change, List<String> diagnostic_ids, List<TrafficRoutingHitSample> hit_samples, TrafficAction previous_action, String rule_id) {
            this.activity_effect = activity_effect;
            this.activity_ids = activity_ids;
            this.change = change;
            this.diagnostic_ids = diagnostic_ids;
            this.hit_samples = hit_samples;
            this.previous_action = previous_action;
            this.rule_id = rule_id;
        }
    }

    /** DTO for TrafficRoutingRuleView. */
    public static final class TrafficRoutingRuleView {
        public final TrafficAction action;
        public final TrafficRoutingRuleImpactView delete_impact;
        public final String description;
        public final TrafficRoutingRuleImpactView disable_impact;
        public final Boolean enabled;
        public final TrafficMatch matcher;
        public final TrafficRoutingMoveAction move_down;
        public final TrafficRoutingMoveAction move_up;
        public final Long priority;
        public final List<TrafficMatchRisk> risks;
        public final String rule_id;
        public final TrafficRoutingTargetRef target;

        public TrafficRoutingRuleView(TrafficAction action, TrafficRoutingRuleImpactView delete_impact, String description, TrafficRoutingRuleImpactView disable_impact, Boolean enabled, TrafficMatch matcher, TrafficRoutingMoveAction move_down, TrafficRoutingMoveAction move_up, Long priority, List<TrafficMatchRisk> risks, String rule_id, TrafficRoutingTargetRef target) {
            this.action = action;
            this.delete_impact = delete_impact;
            this.description = description;
            this.disable_impact = disable_impact;
            this.enabled = enabled;
            this.matcher = matcher;
            this.move_down = move_down;
            this.move_up = move_up;
            this.priority = priority;
            this.risks = risks;
            this.rule_id = rule_id;
            this.target = target;
        }
    }

    /** DTO for TrafficRoutingTarget. */
    public static final class TrafficRoutingTarget {
        public final String id;
        public final TrafficRoutingTargetKind kind;
        public final String label;
        public final TrafficRoutingNavigation navigation;
        public final List<String> search_terms;

        public TrafficRoutingTarget(String id, TrafficRoutingTargetKind kind, String label, TrafficRoutingNavigation navigation, List<String> search_terms) {
            this.id = id;
            this.kind = kind;
            this.label = label;
            this.navigation = navigation;
            this.search_terms = search_terms;
        }
    }

    /** DTO for TrafficRoutingTargetRef. */
    public static final class TrafficRoutingTargetRef {
        public final String id;
        public final TrafficRoutingTargetKind kind;
        public final Boolean resolved;

        public TrafficRoutingTargetRef(String id, TrafficRoutingTargetKind kind, Boolean resolved) {
            this.id = id;
            this.kind = kind;
            this.resolved = resolved;
        }
    }

    /** DTO for TrafficRule. */
    public static final class TrafficRule {
        public final TrafficAction action;
        public final String description;
        public final Boolean enabled;
        public final TrafficMatch matcher;
        public final Long priority;
        public final String rule_id;

        public TrafficRule(TrafficAction action, String description, Boolean enabled, TrafficMatch matcher, Long priority, String rule_id) {
            this.action = action;
            this.description = description;
            this.enabled = enabled;
            this.matcher = matcher;
            this.priority = priority;
            this.rule_id = rule_id;
        }
    }

    /** DTO for TrafficRuleRisk. */
    public static final class TrafficRuleRisk {
        public final Boolean enabled;
        public final Long priority;
        public final List<TrafficMatchRisk> risks;
        public final String rule_id;

        public TrafficRuleRisk(Boolean enabled, Long priority, List<TrafficMatchRisk> risks, String rule_id) {
            this.enabled = enabled;
            this.priority = priority;
            this.risks = risks;
            this.rule_id = rule_id;
        }
    }

    /** DTO for TrafficSessionEvent. */
    public static final class TrafficSessionEvent {
        public final String failure;
        public final TrafficSessionEventKind kind;
        public final Long occurred_at_unix_ms;
        public final String reason_code;
        public final String state;

        public TrafficSessionEvent(String failure, TrafficSessionEventKind kind, Long occurred_at_unix_ms, String reason_code, String state) {
            this.failure = failure;
            this.kind = kind;
            this.occurred_at_unix_ms = occurred_at_unix_ms;
            this.reason_code = reason_code;
            this.state = state;
        }
    }

    /** DTO for TrafficSessionSnapshot. */
    public static final class TrafficSessionSnapshot {
        public final Long changed_at_unix_ms;
        public final List<TrafficSessionEvent> events;
        public final String failure;
        public final String reason_code;
        public final String state;
        public final TrafficSessionValidation validation;

        public TrafficSessionSnapshot(Long changed_at_unix_ms, List<TrafficSessionEvent> events, String failure, String reason_code, String state, TrafficSessionValidation validation) {
            this.changed_at_unix_ms = changed_at_unix_ms;
            this.events = events;
            this.failure = failure;
            this.reason_code = reason_code;
            this.state = state;
            this.validation = validation;
        }
    }

    /** DTO for TrafficSessionValidation. */
    public static final class TrafficSessionValidation {
        public final Boolean dns_validated;
        public final Long observed_at_unix_ms;
        public final Boolean reachability_validated;
        public final Boolean routes_validated;
        public final Boolean tun_validated;

        public TrafficSessionValidation(Boolean dns_validated, Long observed_at_unix_ms, Boolean reachability_validated, Boolean routes_validated, Boolean tun_validated) {
            this.dns_validated = dns_validated;
            this.observed_at_unix_ms = observed_at_unix_ms;
            this.reachability_validated = reachability_validated;
            this.routes_validated = routes_validated;
            this.tun_validated = tun_validated;
        }
    }

    /** DTO for TunCapabilities. */
    public static final class TunCapabilities {
        public final Boolean can_rebuild;
        public final TunPlatform platform;
        public final List<TunCapabilityReason> reasons;
        public final Integer schema_version;
        public final Boolean supported;

        public TunCapabilities(Boolean can_rebuild, TunPlatform platform, List<TunCapabilityReason> reasons, Integer schema_version, Boolean supported) {
            this.can_rebuild = can_rebuild;
            this.platform = platform;
            this.reasons = reasons;
            this.schema_version = schema_version;
            this.supported = supported;
        }
    }

    /** DTO for UiModeResolution. */
    public static final class UiModeResolution {
        public final DisplayEnvironment display;
        public final String effective;
        public final String requested;

        public UiModeResolution(DisplayEnvironment display, String effective, String requested) {
            this.display = display;
            this.effective = effective;
            this.requested = requested;
        }
    }

    /** Tagged union DTO for ApplicationIdentity. */
    public abstract static class ApplicationIdentity {
        public final String kind;

        private ApplicationIdentity(String kind) {
            this.kind = kind;
        }

        public static final class ExecutablePath extends ApplicationIdentity {
            public final String value;

            public ExecutablePath(String value) {
                super("executable_path");
                this.value = value;
            }
        }

        public static final class PackageId extends ApplicationIdentity {
            public final String value;

            public PackageId(String value) {
                super("package_id");
                this.value = value;
            }
        }

        public static final class Unknown extends ApplicationIdentity {
            public Unknown() {
                super("unknown");
            }
        }
    }

    /** Tagged union DTO for ExitContributionMemberScope. */
    public abstract static class ExitContributionMemberScope {
        public final String kind;

        private ExitContributionMemberScope(String kind) {
            this.kind = kind;
        }

        public static final class AllMembers extends ExitContributionMemberScope {
            public AllMembers() {
                super("all_members");
            }
        }

        public static final class Selected extends ExitContributionMemberScope {
            public final List<String> groups;
            public final List<String> nodes;
            public final List<MembershipRole> roles;

            public Selected(List<String> groups, List<String> nodes, List<MembershipRole> roles) {
                super("selected");
                this.groups = groups;
                this.nodes = nodes;
                this.roles = roles;
            }
        }
    }

    /** Tagged union DTO for ExitHealthTarget. */
    public abstract static class ExitHealthTarget {
        public final String kind;

        private ExitHealthTarget(String kind) {
            this.kind = kind;
        }

        public static final class DnsResolver extends ExitHealthTarget {
            public DnsResolver() {
                super("dns_resolver");
            }
        }

        public static final class Ipv4Internet extends ExitHealthTarget {
            public Ipv4Internet() {
                super("ipv4_internet");
            }
        }

        public static final class Ipv6Internet extends ExitHealthTarget {
            public Ipv6Internet() {
                super("ipv6_internet");
            }
        }

        public static final class TcpInternet extends ExitHealthTarget {
            public TcpInternet() {
                super("tcp_internet");
            }
        }

        public static final class UdpInternet extends ExitHealthTarget {
            public UdpInternet() {
                super("udp_internet");
            }
        }

        public static final class QuicInternet extends ExitHealthTarget {
            public QuicInternet() {
                super("quic_internet");
            }
        }

        public static final class Controlled extends ExitHealthTarget {
            public final String id;

            public Controlled(String id) {
                super("controlled");
                this.id = id;
            }
        }
    }

    /** Tagged union DTO for ExitSelectionMode. */
    public abstract static class ExitSelectionMode {
        public final String mode;

        private ExitSelectionMode(String mode) {
            this.mode = mode;
        }

        public static final class MemberChoice extends ExitSelectionMode {
            public MemberChoice() {
                super("member_choice");
            }
        }

        public static final class Fixed extends ExitSelectionMode {
            public final String exit;

            public Fixed(String exit) {
                super("fixed");
                this.exit = exit;
            }
        }
    }

    /** Tagged union DTO for ExitSelectionSource. */
    public abstract static class ExitSelectionSource {
        public final String scope;

        private ExitSelectionSource(String scope) {
            this.scope = scope;
        }

        public static final class Network extends ExitSelectionSource {
            public Network() {
                super("network");
            }
        }

        public static final class Group extends ExitSelectionSource {
            public final String group_id;

            public Group(String group_id) {
                super("group");
                this.group_id = group_id;
            }
        }

        public static final class Member extends ExitSelectionSource {
            public Member() {
                super("member");
            }
        }

        public static final class SelectionMode extends ExitSelectionSource {
            public SelectionMode() {
                super("selection_mode");
            }
        }

        public static final class Availability extends ExitSelectionSource {
            public Availability() {
                super("availability");
            }
        }
    }

    /** Tagged union DTO for GroupDefinition. */
    public abstract static class GroupDefinition {
        public final String kind;

        private GroupDefinition(String kind) {
            this.kind = kind;
        }

        public static final class Manual extends GroupDefinition {
            public final ManualData data;

            public Manual(ManualData data) {
                super("manual");
                this.data = data;
            }
            /** DTO for ManualData. */
            public static final class ManualData {
                public final List<String> members;

                public ManualData(List<String> members) {
                    this.members = members;
                }
            }
        }

        public static final class Dynamic extends GroupDefinition {
            public final DynamicData data;

            public Dynamic(DynamicData data) {
                super("dynamic");
                this.data = data;
            }
            /** DTO for DynamicData. */
            public static final class DynamicData {
                public final DynamicGroupSelector selector;

                public DynamicData(DynamicGroupSelector selector) {
                    this.selector = selector;
                }
            }
        }

        public static final class Nested extends GroupDefinition {
            public final NestedData data;

            public Nested(NestedData data) {
                super("nested");
                this.data = data;
            }
            /** DTO for NestedData. */
            public static final class NestedData {
                public final List<String> members;

                public NestedData(List<String> members) {
                    this.members = members;
                }
            }
        }
    }

    /** Tagged union DTO for GroupReferenceSource. */
    public abstract static class GroupReferenceSource {
        public final String kind;

        private GroupReferenceSource(String kind) {
            this.kind = kind;
        }

        public static final class NestedGroup extends GroupReferenceSource {
            public final NestedGroupNestedGroup nested_group;

            public NestedGroup(NestedGroupNestedGroup nested_group) {
                super("nested_group");
                this.nested_group = nested_group;
            }
            /** DTO for NestedGroupNestedGroup. */
            public static final class NestedGroupNestedGroup {
                public final String group_id;

                public NestedGroupNestedGroup(String group_id) {
                    this.group_id = group_id;
                }
            }
        }

        public static final class PermissionRule extends GroupReferenceSource {
            public final PermissionRulePermissionRule permission_rule;

            public PermissionRule(PermissionRulePermissionRule permission_rule) {
                super("permission_rule");
                this.permission_rule = permission_rule;
            }
            /** DTO for PermissionRulePermissionRule. */
            public static final class PermissionRulePermissionRule {
                public final String rule_id;

                public PermissionRulePermissionRule(String rule_id) {
                    this.rule_id = rule_id;
                }
            }
        }
    }

    /** Tagged union DTO for NetworkGroupEdit. */
    public abstract static class NetworkGroupEdit {
        public final String kind;

        private NetworkGroupEdit(String kind) {
            this.kind = kind;
        }

        public static final class Change extends NetworkGroupEdit {
            public final List<GroupDelete> deletes;
            public final List<NetworkGroup> upserts;

            public Change(List<GroupDelete> deletes, List<NetworkGroup> upserts) {
                super("change");
                this.deletes = deletes;
                this.upserts = upserts;
            }
        }

        public static final class Rollback extends NetworkGroupEdit {
            public Rollback() {
                super("rollback");
            }
        }
    }

    /** Tagged union DTO for NodeApiEvent. */
    public abstract static class NodeApiEvent {
        public final String type;

        private NodeApiEvent(String type) {
            this.type = type;
        }

        public static final class Snapshot extends NodeApiEvent {
            public final NodeEventCursor cursor;
            public final Long request_id;
            public final Integer schema_version;
            public final String server_time;
            public final ProjectedNodeSnapshot snapshot;

            public Snapshot(NodeEventCursor cursor, Long request_id, Integer schema_version, String server_time, ProjectedNodeSnapshot snapshot) {
                super("snapshot");
                this.cursor = cursor;
                this.request_id = request_id;
                this.schema_version = schema_version;
                this.server_time = server_time;
                this.snapshot = snapshot;
            }
        }

        public static final class Event extends NodeApiEvent {
            public final ProjectedNodeEvent event;
            public final Long request_id;
            public final Integer schema_version;
            public final String server_time;

            public Event(ProjectedNodeEvent event, Long request_id, Integer schema_version, String server_time) {
                super("event");
                this.event = event;
                this.request_id = request_id;
                this.schema_version = schema_version;
                this.server_time = server_time;
            }
        }

        public static final class ResyncRequired extends NodeApiEvent {
            public final NodeEventCursor latest_cursor;
            public final NodeEventReplayReason reason;
            public final Long request_id;
            public final NodeEventCursor requested_cursor;
            public final Integer schema_version;
            public final String server_time;

            public ResyncRequired(NodeEventCursor latest_cursor, NodeEventReplayReason reason, Long request_id, NodeEventCursor requested_cursor, Integer schema_version, String server_time) {
                super("resync_required");
                this.latest_cursor = latest_cursor;
                this.reason = reason;
                this.request_id = request_id;
                this.requested_cursor = requested_cursor;
                this.schema_version = schema_version;
                this.server_time = server_time;
            }
        }
    }

    /** Tagged union DTO for NodeApiObject. */
    public abstract static class NodeApiObject {
        public final String kind;

        private NodeApiObject(String kind) {
            this.kind = kind;
        }

        public static final class Node extends NodeApiObject {
            public final String id;
            public final ProjectedNodeIdentitySnapshot identity;

            public Node(String id, ProjectedNodeIdentitySnapshot identity) {
                super("node");
                this.id = id;
                this.identity = identity;
            }
        }

        public static final class Network extends NodeApiObject {
            public final String id;
            public final ProjectedNodeNetworkSnapshot network;

            public Network(String id, ProjectedNodeNetworkSnapshot network) {
                super("network");
                this.id = id;
                this.network = network;
            }
        }

        public static final class Peer extends NodeApiObject {
            public final String id;
            public final ProjectedNodePeerSnapshot peer;

            public Peer(String id, ProjectedNodePeerSnapshot peer) {
                super("peer");
                this.id = id;
                this.peer = peer;
            }
        }

        public static final class EmbeddedService extends NodeApiObject {
            public final String id;
            public final ProjectedNodeEmbeddedServiceSnapshot service;

            public EmbeddedService(String id, ProjectedNodeEmbeddedServiceSnapshot service) {
                super("embedded_service");
                this.id = id;
                this.service = service;
            }
        }

        public static final class NetworkConfiguration extends NodeApiObject {
            public final NodeNetworkConfigSnapshot configuration;
            public final String id;

            public NetworkConfiguration(NodeNetworkConfigSnapshot configuration, String id) {
                super("network_configuration");
                this.configuration = configuration;
                this.id = id;
            }
        }
    }

    /** Tagged union DTO for NodeCommand. */
    public abstract static class NodeCommand {
        public final NodeCommandKind command;

        private NodeCommand(NodeCommandKind command) {
            this.command = command;
        }

        public static final class GetSnapshot extends NodeCommand {
            public GetSnapshot() {
                super(NodeCommandKind.GET_SNAPSHOT);
            }
        }

        public static final class GetUiManifest extends NodeCommand {
            public GetUiManifest() {
                super(NodeCommandKind.GET_UI_MANIFEST);
            }
        }

        public static final class GetNodeDiagnostics extends NodeCommand {
            public GetNodeDiagnostics() {
                super(NodeCommandKind.GET_NODE_DIAGNOSTICS);
            }
        }

        public static final class StartNetworks extends NodeCommand {
            public final StartNetworksPayload payload;

            public StartNetworks(StartNetworksPayload payload) {
                super(NodeCommandKind.START_NETWORKS);
                this.payload = payload;
            }
            /** DTO for StartNetworksPayload. */
            public static final class StartNetworksPayload {
                public final NodeNetworkSelection selection;

                public StartNetworksPayload(NodeNetworkSelection selection) {
                    this.selection = selection;
                }
            }
        }

        public static final class StopNetworks extends NodeCommand {
            public final StopNetworksPayload payload;

            public StopNetworks(StopNetworksPayload payload) {
                super(NodeCommandKind.STOP_NETWORKS);
                this.payload = payload;
            }
            /** DTO for StopNetworksPayload. */
            public static final class StopNetworksPayload {
                public final Boolean all;
                public final List<String> networks;

                public StopNetworksPayload(Boolean all, List<String> networks) {
                    this.all = all;
                    this.networks = networks;
                }
            }
        }

        public static final class RestartNetworks extends NodeCommand {
            public final RestartNetworksPayload payload;

            public RestartNetworks(RestartNetworksPayload payload) {
                super(NodeCommandKind.RESTART_NETWORKS);
                this.payload = payload;
            }
            /** DTO for RestartNetworksPayload. */
            public static final class RestartNetworksPayload {
                public final Boolean all;
                public final List<String> networks;

                public RestartNetworksPayload(Boolean all, List<String> networks) {
                    this.all = all;
                    this.networks = networks;
                }
            }
        }

        public static final class RebuildTun extends NodeCommand {
            public final RebuildTunPayload payload;

            public RebuildTun(RebuildTunPayload payload) {
                super(NodeCommandKind.REBUILD_TUN);
                this.payload = payload;
            }
            /** DTO for RebuildTunPayload. */
            public static final class RebuildTunPayload {
                public final String network_name;

                public RebuildTunPayload(String network_name) {
                    this.network_name = network_name;
                }
            }
        }

        public static final class CreateNetwork extends NodeCommand {
            public final NodeCreateNetworkCommand payload;

            public CreateNetwork(NodeCreateNetworkCommand payload) {
                super(NodeCommandKind.CREATE_NETWORK);
                this.payload = payload;
            }
        }

        public static final class PreviewNetworkProfile extends NodeCommand {
            public final NodeNetworkProfileCommand payload;

            public PreviewNetworkProfile(NodeNetworkProfileCommand payload) {
                super(NodeCommandKind.PREVIEW_NETWORK_PROFILE);
                this.payload = payload;
            }
        }

        public static final class UpdateNetworkProfile extends NodeCommand {
            public final NodeNetworkProfileCommand payload;

            public UpdateNetworkProfile(NodeNetworkProfileCommand payload) {
                super(NodeCommandKind.UPDATE_NETWORK_PROFILE);
                this.payload = payload;
            }
        }

        public static final class PublishNetworkDiscovery extends NodeCommand {
            public final NodeNetworkDiscoveryCommand payload;

            public PublishNetworkDiscovery(NodeNetworkDiscoveryCommand payload) {
                super(NodeCommandKind.PUBLISH_NETWORK_DISCOVERY);
                this.payload = payload;
            }
        }

        public static final class UpdateNetworkDiscovery extends NodeCommand {
            public final NodeNetworkDiscoveryCommand payload;

            public UpdateNetworkDiscovery(NodeNetworkDiscoveryCommand payload) {
                super(NodeCommandKind.UPDATE_NETWORK_DISCOVERY);
                this.payload = payload;
            }
        }

        public static final class UnpublishNetworkDiscovery extends NodeCommand {
            public final NodeNetworkDiscoveryCommand payload;

            public UnpublishNetworkDiscovery(NodeNetworkDiscoveryCommand payload) {
                super(NodeCommandKind.UNPUBLISH_NETWORK_DISCOVERY);
                this.payload = payload;
            }
        }

        public static final class RefreshDiscoveryIndex extends NodeCommand {
            public final RefreshDiscoveryIndexPayload payload;

            public RefreshDiscoveryIndex(RefreshDiscoveryIndexPayload payload) {
                super(NodeCommandKind.REFRESH_DISCOVERY_INDEX);
                this.payload = payload;
            }
            /** DTO for RefreshDiscoveryIndexPayload. */
            public static final class RefreshDiscoveryIndexPayload {
                public final String index_url;

                public RefreshDiscoveryIndexPayload(String index_url) {
                    this.index_url = index_url;
                }
            }
        }

        public static final class RetryDiscoveryIndex extends NodeCommand {
            public RetryDiscoveryIndex() {
                super(NodeCommandKind.RETRY_DISCOVERY_INDEX);
            }
        }

        public static final class PreviewJoinNetwork extends NodeCommand {
            public final NodePreviewJoinNetworkCommand payload;

            public PreviewJoinNetwork(NodePreviewJoinNetworkCommand payload) {
                super(NodeCommandKind.PREVIEW_JOIN_NETWORK);
                this.payload = payload;
            }
        }

        public static final class JoinNetwork extends NodeCommand {
            public final NodeJoinNetworkCommand payload;

            public JoinNetwork(NodeJoinNetworkCommand payload) {
                super(NodeCommandKind.JOIN_NETWORK);
                this.payload = payload;
            }
        }

        public static final class SubmitJoinRequest extends NodeCommand {
            public final NodeSubmitJoinRequestCommand payload;

            public SubmitJoinRequest(NodeSubmitJoinRequestCommand payload) {
                super(NodeCommandKind.SUBMIT_JOIN_REQUEST);
                this.payload = payload;
            }
        }

        public static final class ListJoinRequests extends NodeCommand {
            public final NodeListJoinRequestsCommand payload;

            public ListJoinRequests(NodeListJoinRequestsCommand payload) {
                super(NodeCommandKind.LIST_JOIN_REQUESTS);
                this.payload = payload;
            }
        }

        public static final class ListNetworkMembers extends NodeCommand {
            public final NodeNetworkMembersCommand payload;

            public ListNetworkMembers(NodeNetworkMembersCommand payload) {
                super(NodeCommandKind.LIST_NETWORK_MEMBERS);
                this.payload = payload;
            }
        }

        public static final class ListNetworkGroups extends NodeCommand {
            public final ListNetworkGroupsPayload payload;

            public ListNetworkGroups(ListNetworkGroupsPayload payload) {
                super(NodeCommandKind.LIST_NETWORK_GROUPS);
                this.payload = payload;
            }
            /** DTO for ListNetworkGroupsPayload. */
            public static final class ListNetworkGroupsPayload {
                public final String network_id;

                public ListNetworkGroupsPayload(String network_id) {
                    this.network_id = network_id;
                }
            }
        }

        public static final class PreviewNetworkGroups extends NodeCommand {
            public final NetworkGroupChange payload;

            public PreviewNetworkGroups(NetworkGroupChange payload) {
                super(NodeCommandKind.PREVIEW_NETWORK_GROUPS);
                this.payload = payload;
            }
        }

        public static final class ApplyNetworkGroups extends NodeCommand {
            public final NetworkGroupChange payload;

            public ApplyNetworkGroups(NetworkGroupChange payload) {
                super(NodeCommandKind.APPLY_NETWORK_GROUPS);
                this.payload = payload;
            }
        }

        public static final class PreviewMemberRemoval extends NodeCommand {
            public final NodeMemberRemovalPreviewCommand payload;

            public PreviewMemberRemoval(NodeMemberRemovalPreviewCommand payload) {
                super(NodeCommandKind.PREVIEW_MEMBER_REMOVAL);
                this.payload = payload;
            }
        }

        public static final class ChangeMemberLifecycle extends NodeCommand {
            public final NodeChangeMemberLifecycleCommand payload;

            public ChangeMemberLifecycle(NodeChangeMemberLifecycleCommand payload) {
                super(NodeCommandKind.CHANGE_MEMBER_LIFECYCLE);
                this.payload = payload;
            }
        }

        public static final class ChangeMemberLifecycleBatch extends NodeCommand {
            public final NodeChangeMemberLifecycleBatchCommand payload;

            public ChangeMemberLifecycleBatch(NodeChangeMemberLifecycleBatchCommand payload) {
                super(NodeCommandKind.CHANGE_MEMBER_LIFECYCLE_BATCH);
                this.payload = payload;
            }
        }

        public static final class ReviewJoinRequest extends NodeCommand {
            public final NodeReviewJoinRequestCommand payload;

            public ReviewJoinRequest(NodeReviewJoinRequestCommand payload) {
                super(NodeCommandKind.REVIEW_JOIN_REQUEST);
                this.payload = payload;
            }
        }

        public static final class BatchReviewJoinRequests extends NodeCommand {
            public final NodeBatchReviewJoinRequestsCommand payload;

            public BatchReviewJoinRequests(NodeBatchReviewJoinRequestsCommand payload) {
                super(NodeCommandKind.BATCH_REVIEW_JOIN_REQUESTS);
                this.payload = payload;
            }
        }

        public static final class WithdrawJoinRequest extends NodeCommand {
            public final NodeWithdrawJoinRequestCommand payload;

            public WithdrawJoinRequest(NodeWithdrawJoinRequestCommand payload) {
                super(NodeCommandKind.WITHDRAW_JOIN_REQUEST);
                this.payload = payload;
            }
        }

        public static final class ResubmitJoinRequest extends NodeCommand {
            public final NodeResubmitJoinRequestCommand payload;

            public ResubmitJoinRequest(NodeResubmitJoinRequestCommand payload) {
                super(NodeCommandKind.RESUBMIT_JOIN_REQUEST);
                this.payload = payload;
            }
        }

        public static final class CreateInvitation extends NodeCommand {
            public final NodeCreateInvitationCommand payload;

            public CreateInvitation(NodeCreateInvitationCommand payload) {
                super(NodeCommandKind.CREATE_INVITATION);
                this.payload = payload;
            }
        }

        public static final class ListInvitations extends NodeCommand {
            public final NodeListInvitationsCommand payload;

            public ListInvitations(NodeListInvitationsCommand payload) {
                super(NodeCommandKind.LIST_INVITATIONS);
                this.payload = payload;
            }
        }

        public static final class GetInvitationStatus extends NodeCommand {
            public final NodeGetInvitationStatusCommand payload;

            public GetInvitationStatus(NodeGetInvitationStatusCommand payload) {
                super(NodeCommandKind.GET_INVITATION_STATUS);
                this.payload = payload;
            }
        }

        public static final class RevokeInvitation extends NodeCommand {
            public final NodeRevokeInvitationCommand payload;

            public RevokeInvitation(NodeRevokeInvitationCommand payload) {
                super(NodeCommandKind.REVOKE_INVITATION);
                this.payload = payload;
            }
        }

        public static final class PreviewInvitation extends NodeCommand {
            public final NodePreviewInvitationCommand payload;

            public PreviewInvitation(NodePreviewInvitationCommand payload) {
                super(NodeCommandKind.PREVIEW_INVITATION);
                this.payload = payload;
            }
        }

        public static final class RedeemInvitation extends NodeCommand {
            public final NodeRedeemInvitationCommand payload;

            public RedeemInvitation(NodeRedeemInvitationCommand payload) {
                super(NodeCommandKind.REDEEM_INVITATION);
                this.payload = payload;
            }
        }

        public static final class LeaveNetwork extends NodeCommand {
            public final NodeLeaveNetworkCommand payload;

            public LeaveNetwork(NodeLeaveNetworkCommand payload) {
                super(NodeCommandKind.LEAVE_NETWORK);
                this.payload = payload;
            }
        }

        public static final class AcknowledgeMembershipPolicy extends NodeCommand {
            public final NodeAcknowledgeMembershipPolicyCommand payload;

            public AcknowledgeMembershipPolicy(NodeAcknowledgeMembershipPolicyCommand payload) {
                super(NodeCommandKind.ACKNOWLEDGE_MEMBERSHIP_POLICY);
                this.payload = payload;
            }
        }

        public static final class UpdateRouting extends NodeCommand {
            public final NodeUpdateRoutingCommand payload;

            public UpdateRouting(NodeUpdateRoutingCommand payload) {
                super(NodeCommandKind.UPDATE_ROUTING);
                this.payload = payload;
            }
        }

        public static final class SetNetworkRole extends NodeCommand {
            public final NodeSetNetworkRoleCommand payload;

            public SetNetworkRole(NodeSetNetworkRoleCommand payload) {
                super(NodeCommandKind.SET_NETWORK_ROLE);
                this.payload = payload;
            }
        }

        public static final class SetLocalExitCapability extends NodeCommand {
            public final NodeSetLocalExitCapabilityCommand payload;

            public SetLocalExitCapability(NodeSetLocalExitCapabilityCommand payload) {
                super(NodeCommandKind.SET_LOCAL_EXIT_CAPABILITY);
                this.payload = payload;
            }
        }

        public static final class SetNodeDisplayName extends NodeCommand {
            public final NodeSetNodeDisplayNameCommand payload;

            public SetNodeDisplayName(NodeSetNodeDisplayNameCommand payload) {
                super(NodeCommandKind.SET_NODE_DISPLAY_NAME);
                this.payload = payload;
            }
        }

        public static final class RotateNodeIdentity extends NodeCommand {
            public final NodeRotateNodeIdentityCommand payload;

            public RotateNodeIdentity(NodeRotateNodeIdentityCommand payload) {
                super(NodeCommandKind.ROTATE_NODE_IDENTITY);
                this.payload = payload;
            }
        }

        public static final class GetBlacklist extends NodeCommand {
            public final GetBlacklistPayload payload;

            public GetBlacklist(GetBlacklistPayload payload) {
                super(NodeCommandKind.GET_BLACKLIST);
                this.payload = payload;
            }
            /** DTO for GetBlacklistPayload. */
            public static final class GetBlacklistPayload {
                public final String network_name;

                public GetBlacklistPayload(String network_name) {
                    this.network_name = network_name;
                }
            }
        }

        public static final class BanClient extends NodeCommand {
            public final NodeClientBlacklistCommand payload;

            public BanClient(NodeClientBlacklistCommand payload) {
                super(NodeCommandKind.BAN_CLIENT);
                this.payload = payload;
            }
        }

        public static final class UnbanClient extends NodeCommand {
            public final NodeClientBlacklistCommand payload;

            public UnbanClient(NodeClientBlacklistCommand payload) {
                super(NodeCommandKind.UNBAN_CLIENT);
                this.payload = payload;
            }
        }

        public static final class GetNetworkAllocation extends NodeCommand {
            public final GetNetworkAllocationPayload payload;

            public GetNetworkAllocation(GetNetworkAllocationPayload payload) {
                super(NodeCommandKind.GET_NETWORK_ALLOCATION);
                this.payload = payload;
            }
            /** DTO for GetNetworkAllocationPayload. */
            public static final class GetNetworkAllocationPayload {
                public final String network_name;

                public GetNetworkAllocationPayload(String network_name) {
                    this.network_name = network_name;
                }
            }
        }

        public static final class UpdateNetworkAllocation extends NodeCommand {
            public final NodeUpdateNetworkAllocationCommand payload;

            public UpdateNetworkAllocation(NodeUpdateNetworkAllocationCommand payload) {
                super(NodeCommandKind.UPDATE_NETWORK_ALLOCATION);
                this.payload = payload;
            }
        }

        public static final class ProbePeer extends NodeCommand {
            public final NodeProbePeerCommand payload;

            public ProbePeer(NodeProbePeerCommand payload) {
                super(NodeCommandKind.PROBE_PEER);
                this.payload = payload;
            }
        }

        public static final class StartNode extends NodeCommand {
            public StartNode() {
                super(NodeCommandKind.START_NODE);
            }
        }

        public static final class StopNode extends NodeCommand {
            public StopNode() {
                super(NodeCommandKind.STOP_NODE);
            }
        }

        public static final class RestartNode extends NodeCommand {
            public RestartNode() {
                super(NodeCommandKind.RESTART_NODE);
            }
        }

        public static final class CleanupNodeResiduals extends NodeCommand {
            public final CleanupNodeResidualsPayload payload;

            public CleanupNodeResiduals(CleanupNodeResidualsPayload payload) {
                super(NodeCommandKind.CLEANUP_NODE_RESIDUALS);
                this.payload = payload;
            }
            /** DTO for CleanupNodeResidualsPayload. */
            public static final class CleanupNodeResidualsPayload {
                public final Boolean all;
                public final List<String> networks;

                public CleanupNodeResidualsPayload(Boolean all, List<String> networks) {
                    this.all = all;
                    this.networks = networks;
                }
            }
        }

        public static final class Shutdown extends NodeCommand {
            public Shutdown() {
                super(NodeCommandKind.SHUTDOWN);
            }
        }

        public static final class GetConfiguration extends NodeCommand {
            public GetConfiguration() {
                super(NodeCommandKind.GET_CONFIGURATION);
            }
        }

        public static final class PreviewConfiguration extends NodeCommand {
            public final NodePreviewConfigurationCommand payload;

            public PreviewConfiguration(NodePreviewConfigurationCommand payload) {
                super(NodeCommandKind.PREVIEW_CONFIGURATION);
                this.payload = payload;
            }
        }

        public static final class ApplyConfiguration extends NodeCommand {
            public final NodeApplyConfigurationCommand payload;

            public ApplyConfiguration(NodeApplyConfigurationCommand payload) {
                super(NodeCommandKind.APPLY_CONFIGURATION);
                this.payload = payload;
            }
        }

        public static final class RollbackConfiguration extends NodeCommand {
            public final NodeRollbackConfigurationCommand payload;

            public RollbackConfiguration(NodeRollbackConfigurationCommand payload) {
                super(NodeCommandKind.ROLLBACK_CONFIGURATION);
                this.payload = payload;
            }
        }

        public static final class GetConfigurationHistory extends NodeCommand {
            public GetConfigurationHistory() {
                super(NodeCommandKind.GET_CONFIGURATION_HISTORY);
            }
        }

        public static final class GetPolicy extends NodeCommand {
            public GetPolicy() {
                super(NodeCommandKind.GET_POLICY);
            }
        }

        public static final class PreviewPolicy extends NodeCommand {
            public final NodePreviewPolicyCommand payload;

            public PreviewPolicy(NodePreviewPolicyCommand payload) {
                super(NodeCommandKind.PREVIEW_POLICY);
                this.payload = payload;
            }
        }

        public static final class PreviewPolicyRollback extends NodeCommand {
            public final NodePreviewPolicyRollbackCommand payload;

            public PreviewPolicyRollback(NodePreviewPolicyRollbackCommand payload) {
                super(NodeCommandKind.PREVIEW_POLICY_ROLLBACK);
                this.payload = payload;
            }
        }

        public static final class ApplyPolicy extends NodeCommand {
            public final NodeApplyPolicyCommand payload;

            public ApplyPolicy(NodeApplyPolicyCommand payload) {
                super(NodeCommandKind.APPLY_POLICY);
                this.payload = payload;
            }
        }

        public static final class RollbackPolicy extends NodeCommand {
            public final NodeRollbackPolicyCommand payload;

            public RollbackPolicy(NodeRollbackPolicyCommand payload) {
                super(NodeCommandKind.ROLLBACK_POLICY);
                this.payload = payload;
            }
        }

        public static final class GetPolicyHistory extends NodeCommand {
            public GetPolicyHistory() {
                super(NodeCommandKind.GET_POLICY_HISTORY);
            }
        }

        public static final class TestPolicy extends NodeCommand {
            public final PolicyTestInput payload;

            public TestPolicy(PolicyTestInput payload) {
                super(NodeCommandKind.TEST_POLICY);
                this.payload = payload;
            }
        }

        public static final class GetTrafficPolicy extends NodeCommand {
            public GetTrafficPolicy() {
                super(NodeCommandKind.GET_TRAFFIC_POLICY);
            }
        }

        public static final class PreviewTrafficPolicy extends NodeCommand {
            public final NodePreviewTrafficPolicyCommand payload;

            public PreviewTrafficPolicy(NodePreviewTrafficPolicyCommand payload) {
                super(NodeCommandKind.PREVIEW_TRAFFIC_POLICY);
                this.payload = payload;
            }
        }

        public static final class PreviewTrafficPolicyRollback extends NodeCommand {
            public final NodePreviewTrafficPolicyRollbackCommand payload;

            public PreviewTrafficPolicyRollback(NodePreviewTrafficPolicyRollbackCommand payload) {
                super(NodeCommandKind.PREVIEW_TRAFFIC_POLICY_ROLLBACK);
                this.payload = payload;
            }
        }

        public static final class ApplyTrafficPolicy extends NodeCommand {
            public final NodeApplyTrafficPolicyCommand payload;

            public ApplyTrafficPolicy(NodeApplyTrafficPolicyCommand payload) {
                super(NodeCommandKind.APPLY_TRAFFIC_POLICY);
                this.payload = payload;
            }
        }

        public static final class RollbackTrafficPolicy extends NodeCommand {
            public final NodeRollbackTrafficPolicyCommand payload;

            public RollbackTrafficPolicy(NodeRollbackTrafficPolicyCommand payload) {
                super(NodeCommandKind.ROLLBACK_TRAFFIC_POLICY);
                this.payload = payload;
            }
        }

        public static final class GetTrafficPolicyHistory extends NodeCommand {
            public GetTrafficPolicyHistory() {
                super(NodeCommandKind.GET_TRAFFIC_POLICY_HISTORY);
            }
        }

        public static final class TestTrafficPolicy extends NodeCommand {
            public final NodeTestTrafficPolicyCommand payload;

            public TestTrafficPolicy(NodeTestTrafficPolicyCommand payload) {
                super(NodeCommandKind.TEST_TRAFFIC_POLICY);
                this.payload = payload;
            }
        }

        public static final class GetCoordinatorCandidates extends NodeCommand {
            public final NodeCoordinatorCandidateStatusCommand payload;

            public GetCoordinatorCandidates(NodeCoordinatorCandidateStatusCommand payload) {
                super(NodeCommandKind.GET_COORDINATOR_CANDIDATES);
                this.payload = payload;
            }
        }

        public static final class UpdateCoordinatorCandidates extends NodeCommand {
            public final NodeUpdateCoordinatorCandidatesCommand payload;

            public UpdateCoordinatorCandidates(NodeUpdateCoordinatorCandidatesCommand payload) {
                super(NodeCommandKind.UPDATE_COORDINATOR_CANDIDATES);
                this.payload = payload;
            }
        }

        public static final class PublishCoordinatorCandidateDeclaration extends NodeCommand {
            public final NodePublishCoordinatorCandidateDeclarationCommand payload;

            public PublishCoordinatorCandidateDeclaration(NodePublishCoordinatorCandidateDeclarationCommand payload) {
                super(NodeCommandKind.PUBLISH_COORDINATOR_CANDIDATE_DECLARATION);
                this.payload = payload;
            }
        }

        public static final class SubmitAdminRecovery extends NodeCommand {
            public final NodeSubmitAdminRecoveryCommand payload;

            public SubmitAdminRecovery(NodeSubmitAdminRecoveryCommand payload) {
                super(NodeCommandKind.SUBMIT_ADMIN_RECOVERY);
                this.payload = payload;
            }
        }

        public static final class GetAdminRecoveryStatus extends NodeCommand {
            public final NodeAdminRecoveryStatusCommand payload;

            public GetAdminRecoveryStatus(NodeAdminRecoveryStatusCommand payload) {
                super(NodeCommandKind.GET_ADMIN_RECOVERY_STATUS);
                this.payload = payload;
            }
        }

        public static final class ListAdminRecoveries extends NodeCommand {
            public final NodeAdminRecoveryListCommand payload;

            public ListAdminRecoveries(NodeAdminRecoveryListCommand payload) {
                super(NodeCommandKind.LIST_ADMIN_RECOVERIES);
                this.payload = payload;
            }
        }

        public static final class RevokeAdminRecovery extends NodeCommand {
            public final NodeRevokeAdminRecoveryCommand payload;

            public RevokeAdminRecovery(NodeRevokeAdminRecoveryCommand payload) {
                super(NodeCommandKind.REVOKE_ADMIN_RECOVERY);
                this.payload = payload;
            }
        }

        public static final class ExecuteAdminRecovery extends NodeCommand {
            public final NodeExecuteAdminRecoveryCommand payload;

            public ExecuteAdminRecovery(NodeExecuteAdminRecoveryCommand payload) {
                super(NodeCommandKind.EXECUTE_ADMIN_RECOVERY);
                this.payload = payload;
            }
        }
    }

    /** Tagged union DTO for NodeCommandOutcome. */
    public abstract static class NodeCommandOutcome {
        public final String status;

        private NodeCommandOutcome(String status) {
            this.status = status;
        }

        public static final class Snapshot extends NodeCommandOutcome {
            public final NodeSnapshot data;

            public Snapshot(NodeSnapshot data) {
                super("snapshot");
                this.data = data;
            }
        }

        public static final class UiManifest extends NodeCommandOutcome {
            public final NodeUiManifest data;

            public UiManifest(NodeUiManifest data) {
                super("ui_manifest");
                this.data = data;
            }
        }

        public static final class Diagnostics extends NodeCommandOutcome {
            public final NodeDiagnosticsSnapshot data;

            public Diagnostics(NodeDiagnosticsSnapshot data) {
                super("diagnostics");
                this.data = data;
            }
        }

        public static final class Cleanup extends NodeCommandOutcome {
            public final NodeResidualCleanupResult data;

            public Cleanup(NodeResidualCleanupResult data) {
                super("cleanup");
                this.data = data;
            }
        }

        public static final class Blacklist extends NodeCommandOutcome {
            public final NodeBlacklistSnapshot data;

            public Blacklist(NodeBlacklistSnapshot data) {
                super("blacklist");
                this.data = data;
            }
        }

        public static final class NetworkAllocation extends NodeCommandOutcome {
            public final NodeNetworkAllocationSnapshot data;

            public NetworkAllocation(NodeNetworkAllocationSnapshot data) {
                super("network_allocation");
                this.data = data;
            }
        }

        public static final class Probe extends NodeCommandOutcome {
            public final NodePeerProbeSnapshot data;

            public Probe(NodePeerProbeSnapshot data) {
                super("probe");
                this.data = data;
            }
        }

        public static final class NetworkCreated extends NodeCommandOutcome {
            public final NodeCreatedNetwork data;

            public NetworkCreated(NodeCreatedNetwork data) {
                super("network_created");
                this.data = data;
            }
        }

        public static final class NetworkProfilePreview extends NodeCommandOutcome {
            public final NetworkProfilePreview data;

            public NetworkProfilePreview(NetworkProfilePreview data) {
                super("network_profile_preview");
                this.data = data;
            }
        }

        public static final class NetworkProfileUpdated extends NodeCommandOutcome {
            public final NetworkProfileApplyResult data;

            public NetworkProfileUpdated(NetworkProfileApplyResult data) {
                super("network_profile_updated");
                this.data = data;
            }
        }

        public static final class NetworkJoinPreview extends NodeCommandOutcome {
            public final NodeNetworkJoinPreview data;

            public NetworkJoinPreview(NodeNetworkJoinPreview data) {
                super("network_join_preview");
                this.data = data;
            }
        }

        public static final class NetworkJoined extends NodeCommandOutcome {
            public final NodeNetworkJoinResult data;

            public NetworkJoined(NodeNetworkJoinResult data) {
                super("network_joined");
                this.data = data;
            }
        }

        public static final class JoinRequestSubmitted extends NodeCommandOutcome {
            public final JoinRequest data;

            public JoinRequestSubmitted(JoinRequest data) {
                super("join_request_submitted");
                this.data = data;
            }
        }

        public static final class JoinRequests extends NodeCommandOutcome {
            public final NodeJoinRequestListResult data;

            public JoinRequests(NodeJoinRequestListResult data) {
                super("join_requests");
                this.data = data;
            }
        }

        public static final class NetworkMembers extends NodeCommandOutcome {
            public final NetworkMemberDirectory data;

            public NetworkMembers(NetworkMemberDirectory data) {
                super("network_members");
                this.data = data;
            }
        }

        public static final class NetworkGroups extends NodeCommandOutcome {
            public final NetworkGroupState data;

            public NetworkGroups(NetworkGroupState data) {
                super("network_groups");
                this.data = data;
            }
        }

        public static final class NetworkGroupPreview extends NodeCommandOutcome {
            public final NetworkGroupPreview data;

            public NetworkGroupPreview(NetworkGroupPreview data) {
                super("network_group_preview");
                this.data = data;
            }
        }

        public static final class MemberRemovalPreview extends NodeCommandOutcome {
            public final MemberRemovalPreview data;

            public MemberRemovalPreview(MemberRemovalPreview data) {
                super("member_removal_preview");
                this.data = data;
            }
        }

        public static final class MemberLifecycleChanged extends NodeCommandOutcome {
            public final MemberLifecycleChange data;

            public MemberLifecycleChanged(MemberLifecycleChange data) {
                super("member_lifecycle_changed");
                this.data = data;
            }
        }

        public static final class MemberLifecycleBatch extends NodeCommandOutcome {
            public final NodeMemberLifecycleBatchResult data;

            public MemberLifecycleBatch(NodeMemberLifecycleBatchResult data) {
                super("member_lifecycle_batch");
                this.data = data;
            }
        }

        public static final class JoinRequestsReviewed extends NodeCommandOutcome {
            public final NodeJoinRequestReviewAck data;

            public JoinRequestsReviewed(NodeJoinRequestReviewAck data) {
                super("join_requests_reviewed");
                this.data = data;
            }
        }

        public static final class JoinRequestUpdated extends NodeCommandOutcome {
            public final JoinRequest data;

            public JoinRequestUpdated(JoinRequest data) {
                super("join_request_updated");
                this.data = data;
            }
        }

        public static final class InvitationCreated extends NodeCommandOutcome {
            public final IssuedInvitation data;

            public InvitationCreated(IssuedInvitation data) {
                super("invitation_created");
                this.data = data;
            }
        }

        public static final class Invitations extends NodeCommandOutcome {
            public final List<InvitationStatusView> data;

            public Invitations(List<InvitationStatusView> data) {
                super("invitations");
                this.data = data;
            }
        }

        public static final class InvitationStatus extends NodeCommandOutcome {
            public final InvitationStatusView data;

            public InvitationStatus(InvitationStatusView data) {
                super("invitation_status");
                this.data = data;
            }
        }

        public static final class InvitationRevoked extends NodeCommandOutcome {
            public final InvitationStatusView data;

            public InvitationRevoked(InvitationStatusView data) {
                super("invitation_revoked");
                this.data = data;
            }
        }

        public static final class InvitationPreview extends NodeCommandOutcome {
            public final InvitationPreview data;

            public InvitationPreview(InvitationPreview data) {
                super("invitation_preview");
                this.data = data;
            }
        }

        public static final class InvitationRedeemed extends NodeCommandOutcome {
            public final InvitationRedemption data;

            public InvitationRedeemed(InvitationRedemption data) {
                super("invitation_redeemed");
                this.data = data;
            }
        }

        public static final class NetworkLeft extends NodeCommandOutcome {
            public final NodeNetworkLeaveResult data;

            public NetworkLeft(NodeNetworkLeaveResult data) {
                super("network_left");
                this.data = data;
            }
        }

        public static final class MembershipPolicyAcknowledged extends NodeCommandOutcome {
            public final NodeNetworkMembershipSnapshot data;

            public MembershipPolicyAcknowledged(NodeNetworkMembershipSnapshot data) {
                super("membership_policy_acknowledged");
                this.data = data;
            }
        }

        public static final class LocalExitCapability extends NodeCommandOutcome {
            public final LocalExitCapabilitySnapshot data;

            public LocalExitCapability(LocalExitCapabilitySnapshot data) {
                super("local_exit_capability");
                this.data = data;
            }
        }

        public static final class IdentityRotated extends NodeCommandOutcome {
            public final NodeIdentityRotationSnapshot data;

            public IdentityRotated(NodeIdentityRotationSnapshot data) {
                super("identity_rotated");
                this.data = data;
            }
        }

        public static final class Configuration extends NodeCommandOutcome {
            public final ConfigurationDocument data;

            public Configuration(ConfigurationDocument data) {
                super("configuration");
                this.data = data;
            }
        }

        public static final class ConfigurationPreview extends NodeCommandOutcome {
            public final ConfigurationPreview data;

            public ConfigurationPreview(ConfigurationPreview data) {
                super("configuration_preview");
                this.data = data;
            }
        }

        public static final class ConfigurationApplied extends NodeCommandOutcome {
            public final ConfigurationApplyResult data;

            public ConfigurationApplied(ConfigurationApplyResult data) {
                super("configuration_applied");
                this.data = data;
            }
        }

        public static final class ConfigurationHistory extends NodeCommandOutcome {
            public final List<ConfigurationHistoryEntry> data;

            public ConfigurationHistory(List<ConfigurationHistoryEntry> data) {
                super("configuration_history");
                this.data = data;
            }
        }

        public static final class Policy extends NodeCommandOutcome {
            public final PolicyCurrent data;

            public Policy(PolicyCurrent data) {
                super("policy");
                this.data = data;
            }
        }

        public static final class PolicyPreview extends NodeCommandOutcome {
            public final PolicyPreview data;

            public PolicyPreview(PolicyPreview data) {
                super("policy_preview");
                this.data = data;
            }
        }

        public static final class PolicyApplied extends NodeCommandOutcome {
            public final PolicyApplyResult data;

            public PolicyApplied(PolicyApplyResult data) {
                super("policy_applied");
                this.data = data;
            }
        }

        public static final class PolicyHistory extends NodeCommandOutcome {
            public final PolicyHistorySnapshot data;

            public PolicyHistory(PolicyHistorySnapshot data) {
                super("policy_history");
                this.data = data;
            }
        }

        public static final class PolicyRolledBack extends NodeCommandOutcome {
            public final PolicyRollbackResult data;

            public PolicyRolledBack(PolicyRollbackResult data) {
                super("policy_rolled_back");
                this.data = data;
            }
        }

        public static final class PolicyTest extends NodeCommandOutcome {
            public final PolicyTestResult data;

            public PolicyTest(PolicyTestResult data) {
                super("policy_test");
                this.data = data;
            }
        }

        public static final class TrafficPolicy extends NodeCommandOutcome {
            public final TrafficPolicyCurrent data;

            public TrafficPolicy(TrafficPolicyCurrent data) {
                super("traffic_policy");
                this.data = data;
            }
        }

        public static final class TrafficPolicyPreview extends NodeCommandOutcome {
            public final TrafficPolicyPreview data;

            public TrafficPolicyPreview(TrafficPolicyPreview data) {
                super("traffic_policy_preview");
                this.data = data;
            }
        }

        public static final class TrafficPolicyApplied extends NodeCommandOutcome {
            public final TrafficPolicyApplyResult data;

            public TrafficPolicyApplied(TrafficPolicyApplyResult data) {
                super("traffic_policy_applied");
                this.data = data;
            }
        }

        public static final class TrafficPolicyHistory extends NodeCommandOutcome {
            public final TrafficPolicyHistorySnapshot data;

            public TrafficPolicyHistory(TrafficPolicyHistorySnapshot data) {
                super("traffic_policy_history");
                this.data = data;
            }
        }

        public static final class TrafficPolicyRolledBack extends NodeCommandOutcome {
            public final TrafficPolicyRollbackResult data;

            public TrafficPolicyRolledBack(TrafficPolicyRollbackResult data) {
                super("traffic_policy_rolled_back");
                this.data = data;
            }
        }

        public static final class TrafficPolicyTest extends NodeCommandOutcome {
            public final TrafficPolicyTestComparison data;

            public TrafficPolicyTest(TrafficPolicyTestComparison data) {
                super("traffic_policy_test");
                this.data = data;
            }
        }

        public static final class CoordinatorCandidates extends NodeCommandOutcome {
            public final CoordinatorCandidateStatus data;

            public CoordinatorCandidates(CoordinatorCandidateStatus data) {
                super("coordinator_candidates");
                this.data = data;
            }
        }

        public static final class AdminRecoveryStatus extends NodeCommandOutcome {
            public final AdminRecoveryStatusView data;

            public AdminRecoveryStatus(AdminRecoveryStatusView data) {
                super("admin_recovery_status");
                this.data = data;
            }
        }

        public static final class AdminRecoveries extends NodeCommandOutcome {
            public final List<AdminRecoveryStatusView> data;

            public AdminRecoveries(List<AdminRecoveryStatusView> data) {
                super("admin_recoveries");
                this.data = data;
            }
        }

        public static final class Accepted extends NodeCommandOutcome {
            public final AcceptedData data;

            public Accepted(AcceptedData data) {
                super("accepted");
                this.data = data;
            }
            /** DTO for AcceptedData. */
            public static final class AcceptedData {
                public final String operation_id;

                public AcceptedData(String operation_id) {
                    this.operation_id = operation_id;
                }
            }
        }

        public static final class Completed extends NodeCommandOutcome {
            public final CompletedData data;

            public Completed(CompletedData data) {
                super("completed");
                this.data = data;
            }
            /** DTO for CompletedData. */
            public static final class CompletedData {
                public final String message;

                public CompletedData(String message) {
                    this.message = message;
                }
            }
        }

        public static final class Rejected extends NodeCommandOutcome {
            public final NodeProblem data;

            public Rejected(NodeProblem data) {
                super("rejected");
                this.data = data;
            }
        }
    }

    /** Tagged union DTO for NodeEventKind. */
    public abstract static class NodeEventKind {
        public final String type;

        private NodeEventKind(String type) {
            this.type = type;
        }

        public static final class StateChanged extends NodeEventKind {
            public final StateChangedData data;

            public StateChanged(StateChangedData data) {
                super("state_changed");
                this.data = data;
            }
            /** DTO for StateChangedData. */
            public static final class StateChangedData {
                public final Long revision;

                public StateChangedData(Long revision) {
                    this.revision = revision;
                }
            }
        }

        public static final class NetworkChanged extends NodeEventKind {
            public final NetworkChangedData data;

            public NetworkChanged(NetworkChangedData data) {
                super("network_changed");
                this.data = data;
            }
            /** DTO for NetworkChangedData. */
            public static final class NetworkChangedData {
                public final String network_name;
                public final NodeNetworkStatus status;

                public NetworkChangedData(String network_name, NodeNetworkStatus status) {
                    this.network_name = network_name;
                    this.status = status;
                }
            }
        }

        public static final class EmbeddedServiceChanged extends NodeEventKind {
            public final EmbeddedServiceChangedData data;

            public EmbeddedServiceChanged(EmbeddedServiceChangedData data) {
                super("embedded_service_changed");
                this.data = data;
            }
            /** DTO for EmbeddedServiceChangedData. */
            public static final class EmbeddedServiceChangedData {
                public final String network_name;
                public final NodeEmbeddedServiceStatus status;

                public EmbeddedServiceChangedData(String network_name, NodeEmbeddedServiceStatus status) {
                    this.network_name = network_name;
                    this.status = status;
                }
            }
        }

        public static final class RelayChanged extends NodeEventKind {
            public final RelayChangedData data;

            public RelayChanged(RelayChangedData data) {
                super("relay_changed");
                this.data = data;
            }
            /** DTO for RelayChangedData. */
            public static final class RelayChangedData {
                public final String network_name;
                public final NodeEmbeddedServiceStatus status;

                public RelayChangedData(String network_name, NodeEmbeddedServiceStatus status) {
                    this.network_name = network_name;
                    this.status = status;
                }
            }
        }

        public static final class LogAppended extends NodeEventKind {
            public final LogAppendedData data;

            public LogAppended(LogAppendedData data) {
                super("log_appended");
                this.data = data;
            }
            /** DTO for LogAppendedData. */
            public static final class LogAppendedData {
                public final NodeLogLevel level;
                public final String message;

                public LogAppendedData(NodeLogLevel level, String message) {
                    this.level = level;
                    this.message = message;
                }
            }
        }

        public static final class RoutingChanged extends NodeEventKind {
            public final RoutingChangedData data;

            public RoutingChanged(RoutingChangedData data) {
                super("routing_changed");
                this.data = data;
            }
            /** DTO for RoutingChangedData. */
            public static final class RoutingChangedData {
                public final String exit_node;
                public final Boolean is_exit_node;
                public final NodeRoutingMode mode;
                public final String network_name;

                public RoutingChangedData(String exit_node, Boolean is_exit_node, NodeRoutingMode mode, String network_name) {
                    this.exit_node = exit_node;
                    this.is_exit_node = is_exit_node;
                    this.mode = mode;
                    this.network_name = network_name;
                }
            }
        }

        public static final class RoleChanged extends NodeEventKind {
            public final RoleChangedData data;

            public RoleChanged(RoleChangedData data) {
                super("role_changed");
                this.data = data;
            }
            /** DTO for RoleChangedData. */
            public static final class RoleChangedData {
                public final Boolean enabled;
                public final String network_name;
                public final NodeNetworkRole role;
                public final List<NodeNetworkRole> roles;

                public RoleChangedData(Boolean enabled, String network_name, NodeNetworkRole role, List<NodeNetworkRole> roles) {
                    this.enabled = enabled;
                    this.network_name = network_name;
                    this.role = role;
                    this.roles = roles;
                }
            }
        }

        public static final class CommandCompleted extends NodeEventKind {
            public final CommandCompletedData data;

            public CommandCompleted(CommandCompletedData data) {
                super("command_completed");
                this.data = data;
            }
            /** DTO for CommandCompletedData. */
            public static final class CommandCompletedData {
                public final Long request_id;
                public final Boolean success;

                public CommandCompletedData(Long request_id, Boolean success) {
                    this.request_id = request_id;
                    this.success = success;
                }
            }
        }

        public static final class OperationChanged extends NodeEventKind {
            public final OperationChangedData data;

            public OperationChanged(OperationChangedData data) {
                super("operation_changed");
                this.data = data;
            }
            /** DTO for OperationChangedData. */
            public static final class OperationChangedData {
                public final String operation_id;
                public final String stage;
                public final OperationState state;

                public OperationChangedData(String operation_id, String stage, OperationState state) {
                    this.operation_id = operation_id;
                    this.stage = stage;
                    this.state = state;
                }
            }
        }
    }

    /** Tagged union DTO for NodeMemberLifecycleBatchOutcome. */
    public abstract static class NodeMemberLifecycleBatchOutcome {
        public final String status;

        private NodeMemberLifecycleBatchOutcome(String status) {
            this.status = status;
        }

        public static final class Changed extends NodeMemberLifecycleBatchOutcome {
            public final MemberLifecycleChange data;

            public Changed(MemberLifecycleChange data) {
                super("changed");
                this.data = data;
            }
        }

        public static final class Skipped extends NodeMemberLifecycleBatchOutcome {
            public final SkippedData data;

            public Skipped(SkippedData data) {
                super("skipped");
                this.data = data;
            }
            /** DTO for SkippedData. */
            public static final class SkippedData {
                public final String reason_key;

                public SkippedData(String reason_key) {
                    this.reason_key = reason_key;
                }
            }
        }

        public static final class Failed extends NodeMemberLifecycleBatchOutcome {
            public final NodeProblem data;

            public Failed(NodeProblem data) {
                super("failed");
                this.data = data;
            }
        }
    }

    /** Tagged union DTO for NodeNetworkScope. */
    public abstract static class NodeNetworkScope {
        public final String kind;

        private NodeNetworkScope(String kind) {
            this.kind = kind;
        }

        public static final class All extends NodeNetworkScope {
            public All() {
                super("all");
            }
        }

        public static final class Only extends NodeNetworkScope {
            public final List<String> network_ids;

            public Only(List<String> network_ids) {
                super("only");
                this.network_ids = network_ids;
            }
        }
    }

    /** Tagged union DTO for NodeNetworkSelection. */
    public abstract static class NodeNetworkSelection {
        public final String kind;

        private NodeNetworkSelection(String kind) {
            this.kind = kind;
        }

        public static final class Default extends NodeNetworkSelection {
            public Default() {
                super("default");
            }
        }

        public static final class All extends NodeNetworkSelection {
            public All() {
                super("all");
            }
        }

        public static final class None extends NodeNetworkSelection {
            public None() {
                super("none");
            }
        }

        public static final class Named extends NodeNetworkSelection {
            public final List<String> named;

            public Named(List<String> named) {
                super("named");
                this.named = named;
            }
        }
    }

    /** Tagged union DTO for NodeRoutingDefaultAction. */
    public abstract static class NodeRoutingDefaultAction {
        public final String kind;

        private NodeRoutingDefaultAction(String kind) {
            this.kind = kind;
        }

        public static final class Direct extends NodeRoutingDefaultAction {
            public Direct() {
                super("direct");
            }
        }

        public static final class Network extends NodeRoutingDefaultAction {
            public Network() {
                super("network");
            }
        }

        public static final class Exit extends NodeRoutingDefaultAction {
            public final String value;

            public Exit(String value) {
                super("exit");
                this.value = value;
            }
        }

        public static final class Reject extends NodeRoutingDefaultAction {
            public Reject() {
                super("reject");
            }
        }
    }

    /** Tagged union DTO for NodeRoutingTargetSnapshot. */
    public abstract static class NodeRoutingTargetSnapshot {
        public final String kind;

        private NodeRoutingTargetSnapshot(String kind) {
            this.kind = kind;
        }

        public static final class Network extends NodeRoutingTargetSnapshot {
            public final String network_name;

            public Network(String network_name) {
                super("network");
                this.network_name = network_name;
            }
        }

        public static final class Exit extends NodeRoutingTargetSnapshot {
            public final String node_id;

            public Exit(String node_id) {
                super("exit");
                this.node_id = node_id;
            }
        }
    }

    /** Tagged union DTO for NodeWsMessage. */
    public abstract static class NodeWsMessage {
        public final String type;

        private NodeWsMessage(String type) {
            this.type = type;
        }

        public static final class Snapshot extends NodeWsMessage {
            public final Integer schema_version;
            public final ProjectedNodeSnapshot snapshot;

            public Snapshot(Integer schema_version, ProjectedNodeSnapshot snapshot) {
                super("snapshot");
                this.schema_version = schema_version;
                this.snapshot = snapshot;
            }
        }

        public static final class Event extends NodeWsMessage {
            public final ProjectedNodeEvent event;
            public final Integer schema_version;

            public Event(ProjectedNodeEvent event, Integer schema_version) {
                super("event");
                this.event = event;
                this.schema_version = schema_version;
            }
        }

        public static final class Resync extends NodeWsMessage {
            public final String reason;
            public final Integer schema_version;
            public final ProjectedNodeSnapshot snapshot;

            public Resync(String reason, Integer schema_version, ProjectedNodeSnapshot snapshot) {
                super("resync");
                this.reason = reason;
                this.schema_version = schema_version;
                this.snapshot = snapshot;
            }
        }

        public static final class Error extends NodeWsMessage {
            public final NodeErrorCategory category;
            public final NodeHttpErrorCode code;
            public final String message;
            public final String message_key;
            public final DomainObjectRef object;
            public final Map<String, Object> params;
            public final OperationRecovery recovery;
            public final Boolean retryable;
            public final Integer schema_version;

            public Error(NodeErrorCategory category, NodeHttpErrorCode code, String message, String message_key, DomainObjectRef object, Map<String, Object> params, OperationRecovery recovery, Boolean retryable, Integer schema_version) {
                super("error");
                this.category = category;
                this.code = code;
                this.message = message;
                this.message_key = message_key;
                this.object = object;
                this.params = params;
                this.recovery = recovery;
                this.retryable = retryable;
                this.schema_version = schema_version;
            }
        }
    }

    /** Tagged union DTO for PermissionCondition. */
    public abstract static class PermissionCondition {
        public final String kind;

        private PermissionCondition(String kind) {
            this.kind = kind;
        }

        public static final class MembershipActive extends PermissionCondition {
            public MembershipActive() {
                super("membership_active");
            }
        }

        public static final class RecentReauthentication extends PermissionCondition {
            public RecentReauthentication() {
                super("recent_reauthentication");
            }
        }

        public static final class ResourceInNetwork extends PermissionCondition {
            public final String value;

            public ResourceInNetwork(String value) {
                super("resource_in_network");
                this.value = value;
            }
        }

        public static final class NonEmergencyCoordinator extends PermissionCondition {
            public NonEmergencyCoordinator() {
                super("non_emergency_coordinator");
            }
        }
    }

    /** Tagged union DTO for ProjectedNodeCommandOutcome. */
    public abstract static class ProjectedNodeCommandOutcome {
        public final String status;

        private ProjectedNodeCommandOutcome(String status) {
            this.status = status;
        }

        public static final class Snapshot extends ProjectedNodeCommandOutcome {
            public final ProjectedNodeSnapshot data;

            public Snapshot(ProjectedNodeSnapshot data) {
                super("snapshot");
                this.data = data;
            }
        }

        public static final class UiManifest extends ProjectedNodeCommandOutcome {
            public final NodeUiManifest data;

            public UiManifest(NodeUiManifest data) {
                super("ui_manifest");
                this.data = data;
            }
        }

        public static final class Diagnostics extends ProjectedNodeCommandOutcome {
            public final NodeDiagnosticsSnapshot data;

            public Diagnostics(NodeDiagnosticsSnapshot data) {
                super("diagnostics");
                this.data = data;
            }
        }

        public static final class Cleanup extends ProjectedNodeCommandOutcome {
            public final NodeResidualCleanupResult data;

            public Cleanup(NodeResidualCleanupResult data) {
                super("cleanup");
                this.data = data;
            }
        }

        public static final class Blacklist extends ProjectedNodeCommandOutcome {
            public final NodeBlacklistSnapshot data;

            public Blacklist(NodeBlacklistSnapshot data) {
                super("blacklist");
                this.data = data;
            }
        }

        public static final class NetworkAllocation extends ProjectedNodeCommandOutcome {
            public final NodeNetworkAllocationSnapshot data;

            public NetworkAllocation(NodeNetworkAllocationSnapshot data) {
                super("network_allocation");
                this.data = data;
            }
        }

        public static final class Probe extends ProjectedNodeCommandOutcome {
            public final NodePeerProbeSnapshot data;

            public Probe(NodePeerProbeSnapshot data) {
                super("probe");
                this.data = data;
            }
        }

        public static final class NetworkCreated extends ProjectedNodeCommandOutcome {
            public final NodeCreatedNetwork data;

            public NetworkCreated(NodeCreatedNetwork data) {
                super("network_created");
                this.data = data;
            }
        }

        public static final class NetworkProfilePreview extends ProjectedNodeCommandOutcome {
            public final NetworkProfilePreview data;

            public NetworkProfilePreview(NetworkProfilePreview data) {
                super("network_profile_preview");
                this.data = data;
            }
        }

        public static final class NetworkProfileUpdated extends ProjectedNodeCommandOutcome {
            public final NetworkProfileApplyResult data;

            public NetworkProfileUpdated(NetworkProfileApplyResult data) {
                super("network_profile_updated");
                this.data = data;
            }
        }

        public static final class NetworkJoinPreview extends ProjectedNodeCommandOutcome {
            public final NodeNetworkJoinPreview data;

            public NetworkJoinPreview(NodeNetworkJoinPreview data) {
                super("network_join_preview");
                this.data = data;
            }
        }

        public static final class NetworkJoined extends ProjectedNodeCommandOutcome {
            public final ProjectedNodeNetworkJoinResult data;

            public NetworkJoined(ProjectedNodeNetworkJoinResult data) {
                super("network_joined");
                this.data = data;
            }
        }

        public static final class JoinRequestSubmitted extends ProjectedNodeCommandOutcome {
            public final JoinRequest data;

            public JoinRequestSubmitted(JoinRequest data) {
                super("join_request_submitted");
                this.data = data;
            }
        }

        public static final class JoinRequests extends ProjectedNodeCommandOutcome {
            public final NodeJoinRequestListResult data;

            public JoinRequests(NodeJoinRequestListResult data) {
                super("join_requests");
                this.data = data;
            }
        }

        public static final class NetworkMembers extends ProjectedNodeCommandOutcome {
            public final NetworkMemberDirectory data;

            public NetworkMembers(NetworkMemberDirectory data) {
                super("network_members");
                this.data = data;
            }
        }

        public static final class NetworkGroups extends ProjectedNodeCommandOutcome {
            public final NetworkGroupState data;

            public NetworkGroups(NetworkGroupState data) {
                super("network_groups");
                this.data = data;
            }
        }

        public static final class NetworkGroupPreview extends ProjectedNodeCommandOutcome {
            public final NetworkGroupPreview data;

            public NetworkGroupPreview(NetworkGroupPreview data) {
                super("network_group_preview");
                this.data = data;
            }
        }

        public static final class MemberRemovalPreview extends ProjectedNodeCommandOutcome {
            public final MemberRemovalPreview data;

            public MemberRemovalPreview(MemberRemovalPreview data) {
                super("member_removal_preview");
                this.data = data;
            }
        }

        public static final class MemberLifecycleChanged extends ProjectedNodeCommandOutcome {
            public final MemberLifecycleChange data;

            public MemberLifecycleChanged(MemberLifecycleChange data) {
                super("member_lifecycle_changed");
                this.data = data;
            }
        }

        public static final class MemberLifecycleBatch extends ProjectedNodeCommandOutcome {
            public final NodeMemberLifecycleBatchResult data;

            public MemberLifecycleBatch(NodeMemberLifecycleBatchResult data) {
                super("member_lifecycle_batch");
                this.data = data;
            }
        }

        public static final class JoinRequestsReviewed extends ProjectedNodeCommandOutcome {
            public final NodeJoinRequestReviewAck data;

            public JoinRequestsReviewed(NodeJoinRequestReviewAck data) {
                super("join_requests_reviewed");
                this.data = data;
            }
        }

        public static final class JoinRequestUpdated extends ProjectedNodeCommandOutcome {
            public final JoinRequest data;

            public JoinRequestUpdated(JoinRequest data) {
                super("join_request_updated");
                this.data = data;
            }
        }

        public static final class InvitationCreated extends ProjectedNodeCommandOutcome {
            public final IssuedInvitation data;

            public InvitationCreated(IssuedInvitation data) {
                super("invitation_created");
                this.data = data;
            }
        }

        public static final class Invitations extends ProjectedNodeCommandOutcome {
            public final List<InvitationStatusView> data;

            public Invitations(List<InvitationStatusView> data) {
                super("invitations");
                this.data = data;
            }
        }

        public static final class InvitationStatus extends ProjectedNodeCommandOutcome {
            public final InvitationStatusView data;

            public InvitationStatus(InvitationStatusView data) {
                super("invitation_status");
                this.data = data;
            }
        }

        public static final class InvitationRevoked extends ProjectedNodeCommandOutcome {
            public final InvitationStatusView data;

            public InvitationRevoked(InvitationStatusView data) {
                super("invitation_revoked");
                this.data = data;
            }
        }

        public static final class InvitationPreview extends ProjectedNodeCommandOutcome {
            public final InvitationPreview data;

            public InvitationPreview(InvitationPreview data) {
                super("invitation_preview");
                this.data = data;
            }
        }

        public static final class InvitationRedeemed extends ProjectedNodeCommandOutcome {
            public final InvitationRedemption data;

            public InvitationRedeemed(InvitationRedemption data) {
                super("invitation_redeemed");
                this.data = data;
            }
        }

        public static final class NetworkLeft extends ProjectedNodeCommandOutcome {
            public final ProjectedNodeNetworkLeaveResult data;

            public NetworkLeft(ProjectedNodeNetworkLeaveResult data) {
                super("network_left");
                this.data = data;
            }
        }

        public static final class MembershipPolicyAcknowledged extends ProjectedNodeCommandOutcome {
            public final NodeNetworkMembershipSnapshot data;

            public MembershipPolicyAcknowledged(NodeNetworkMembershipSnapshot data) {
                super("membership_policy_acknowledged");
                this.data = data;
            }
        }

        public static final class LocalExitCapability extends ProjectedNodeCommandOutcome {
            public final LocalExitCapabilitySnapshot data;

            public LocalExitCapability(LocalExitCapabilitySnapshot data) {
                super("local_exit_capability");
                this.data = data;
            }
        }

        public static final class IdentityRotated extends ProjectedNodeCommandOutcome {
            public final NodeIdentityRotationSnapshot data;

            public IdentityRotated(NodeIdentityRotationSnapshot data) {
                super("identity_rotated");
                this.data = data;
            }
        }

        public static final class Configuration extends ProjectedNodeCommandOutcome {
            public final ConfigurationDocument data;

            public Configuration(ConfigurationDocument data) {
                super("configuration");
                this.data = data;
            }
        }

        public static final class ConfigurationPreview extends ProjectedNodeCommandOutcome {
            public final ConfigurationPreview data;

            public ConfigurationPreview(ConfigurationPreview data) {
                super("configuration_preview");
                this.data = data;
            }
        }

        public static final class ConfigurationApplied extends ProjectedNodeCommandOutcome {
            public final ConfigurationApplyResult data;

            public ConfigurationApplied(ConfigurationApplyResult data) {
                super("configuration_applied");
                this.data = data;
            }
        }

        public static final class ConfigurationHistory extends ProjectedNodeCommandOutcome {
            public final List<ConfigurationHistoryEntry> data;

            public ConfigurationHistory(List<ConfigurationHistoryEntry> data) {
                super("configuration_history");
                this.data = data;
            }
        }

        public static final class Policy extends ProjectedNodeCommandOutcome {
            public final PolicyCurrent data;

            public Policy(PolicyCurrent data) {
                super("policy");
                this.data = data;
            }
        }

        public static final class PolicyPreview extends ProjectedNodeCommandOutcome {
            public final PolicyPreview data;

            public PolicyPreview(PolicyPreview data) {
                super("policy_preview");
                this.data = data;
            }
        }

        public static final class PolicyApplied extends ProjectedNodeCommandOutcome {
            public final PolicyApplyResult data;

            public PolicyApplied(PolicyApplyResult data) {
                super("policy_applied");
                this.data = data;
            }
        }

        public static final class PolicyHistory extends ProjectedNodeCommandOutcome {
            public final PolicyHistorySnapshot data;

            public PolicyHistory(PolicyHistorySnapshot data) {
                super("policy_history");
                this.data = data;
            }
        }

        public static final class PolicyRolledBack extends ProjectedNodeCommandOutcome {
            public final PolicyRollbackResult data;

            public PolicyRolledBack(PolicyRollbackResult data) {
                super("policy_rolled_back");
                this.data = data;
            }
        }

        public static final class PolicyTest extends ProjectedNodeCommandOutcome {
            public final PolicyTestResult data;

            public PolicyTest(PolicyTestResult data) {
                super("policy_test");
                this.data = data;
            }
        }

        public static final class TrafficPolicy extends ProjectedNodeCommandOutcome {
            public final TrafficPolicyCurrent data;

            public TrafficPolicy(TrafficPolicyCurrent data) {
                super("traffic_policy");
                this.data = data;
            }
        }

        public static final class TrafficPolicyPreview extends ProjectedNodeCommandOutcome {
            public final TrafficPolicyPreview data;

            public TrafficPolicyPreview(TrafficPolicyPreview data) {
                super("traffic_policy_preview");
                this.data = data;
            }
        }

        public static final class TrafficPolicyApplied extends ProjectedNodeCommandOutcome {
            public final TrafficPolicyApplyResult data;

            public TrafficPolicyApplied(TrafficPolicyApplyResult data) {
                super("traffic_policy_applied");
                this.data = data;
            }
        }

        public static final class TrafficPolicyHistory extends ProjectedNodeCommandOutcome {
            public final TrafficPolicyHistorySnapshot data;

            public TrafficPolicyHistory(TrafficPolicyHistorySnapshot data) {
                super("traffic_policy_history");
                this.data = data;
            }
        }

        public static final class TrafficPolicyRolledBack extends ProjectedNodeCommandOutcome {
            public final TrafficPolicyRollbackResult data;

            public TrafficPolicyRolledBack(TrafficPolicyRollbackResult data) {
                super("traffic_policy_rolled_back");
                this.data = data;
            }
        }

        public static final class TrafficPolicyTest extends ProjectedNodeCommandOutcome {
            public final TrafficPolicyTestComparison data;

            public TrafficPolicyTest(TrafficPolicyTestComparison data) {
                super("traffic_policy_test");
                this.data = data;
            }
        }

        public static final class CoordinatorCandidates extends ProjectedNodeCommandOutcome {
            public final CoordinatorCandidateStatus data;

            public CoordinatorCandidates(CoordinatorCandidateStatus data) {
                super("coordinator_candidates");
                this.data = data;
            }
        }

        public static final class AdminRecoveryStatus extends ProjectedNodeCommandOutcome {
            public final AdminRecoveryStatusView data;

            public AdminRecoveryStatus(AdminRecoveryStatusView data) {
                super("admin_recovery_status");
                this.data = data;
            }
        }

        public static final class AdminRecoveries extends ProjectedNodeCommandOutcome {
            public final List<AdminRecoveryStatusView> data;

            public AdminRecoveries(List<AdminRecoveryStatusView> data) {
                super("admin_recoveries");
                this.data = data;
            }
        }

        public static final class Accepted extends ProjectedNodeCommandOutcome {
            public final AcceptedData data;

            public Accepted(AcceptedData data) {
                super("accepted");
                this.data = data;
            }
            /** DTO for AcceptedData. */
            public static final class AcceptedData {
                public final String operation_id;

                public AcceptedData(String operation_id) {
                    this.operation_id = operation_id;
                }
            }
        }

        public static final class Completed extends ProjectedNodeCommandOutcome {
            public final CompletedData data;

            public Completed(CompletedData data) {
                super("completed");
                this.data = data;
            }
            /** DTO for CompletedData. */
            public static final class CompletedData {
                public final String message;

                public CompletedData(String message) {
                    this.message = message;
                }
            }
        }

        public static final class Rejected extends ProjectedNodeCommandOutcome {
            public final NodeProblem data;

            public Rejected(NodeProblem data) {
                super("rejected");
                this.data = data;
            }
        }
    }

    /** Tagged union DTO for ProjectedNodeEventKind. */
    public abstract static class ProjectedNodeEventKind {
        public final String type;

        private ProjectedNodeEventKind(String type) {
            this.type = type;
        }

        public static final class StateChanged extends ProjectedNodeEventKind {
            public final StateChangedData data;

            public StateChanged(StateChangedData data) {
                super("state_changed");
                this.data = data;
            }
            /** DTO for StateChangedData. */
            public static final class StateChangedData {
                public final Long revision;

                public StateChangedData(Long revision) {
                    this.revision = revision;
                }
            }
        }

        public static final class NetworkChanged extends ProjectedNodeEventKind {
            public final NetworkChangedData data;

            public NetworkChanged(NetworkChangedData data) {
                super("network_changed");
                this.data = data;
            }
            /** DTO for NetworkChangedData. */
            public static final class NetworkChangedData {
                public final String network_name;
                public final NodeNetworkStatus status;

                public NetworkChangedData(String network_name, NodeNetworkStatus status) {
                    this.network_name = network_name;
                    this.status = status;
                }
            }
        }

        public static final class EmbeddedServiceChanged extends ProjectedNodeEventKind {
            public final EmbeddedServiceChangedData data;

            public EmbeddedServiceChanged(EmbeddedServiceChangedData data) {
                super("embedded_service_changed");
                this.data = data;
            }
            /** DTO for EmbeddedServiceChangedData. */
            public static final class EmbeddedServiceChangedData {
                public final String network_name;
                public final NodeEmbeddedServiceStatus status;

                public EmbeddedServiceChangedData(String network_name, NodeEmbeddedServiceStatus status) {
                    this.network_name = network_name;
                    this.status = status;
                }
            }
        }

        public static final class RelayChanged extends ProjectedNodeEventKind {
            public final RelayChangedData data;

            public RelayChanged(RelayChangedData data) {
                super("relay_changed");
                this.data = data;
            }
            /** DTO for RelayChangedData. */
            public static final class RelayChangedData {
                public final String network_name;
                public final NodeEmbeddedServiceStatus status;

                public RelayChangedData(String network_name, NodeEmbeddedServiceStatus status) {
                    this.network_name = network_name;
                    this.status = status;
                }
            }
        }

        public static final class LogAppended extends ProjectedNodeEventKind {
            public final LogAppendedData data;

            public LogAppended(LogAppendedData data) {
                super("log_appended");
                this.data = data;
            }
            /** DTO for LogAppendedData. */
            public static final class LogAppendedData {
                public final NodeLogLevel level;
                public final String message;

                public LogAppendedData(NodeLogLevel level, String message) {
                    this.level = level;
                    this.message = message;
                }
            }
        }

        public static final class RoutingChanged extends ProjectedNodeEventKind {
            public final RoutingChangedData data;

            public RoutingChanged(RoutingChangedData data) {
                super("routing_changed");
                this.data = data;
            }
            /** DTO for RoutingChangedData. */
            public static final class RoutingChangedData {
                public final String exit_node;
                public final Boolean is_exit_node;
                public final NodeRoutingMode mode;
                public final String network_name;

                public RoutingChangedData(String exit_node, Boolean is_exit_node, NodeRoutingMode mode, String network_name) {
                    this.exit_node = exit_node;
                    this.is_exit_node = is_exit_node;
                    this.mode = mode;
                    this.network_name = network_name;
                }
            }
        }

        public static final class RoleChanged extends ProjectedNodeEventKind {
            public final RoleChangedData data;

            public RoleChanged(RoleChangedData data) {
                super("role_changed");
                this.data = data;
            }
            /** DTO for RoleChangedData. */
            public static final class RoleChangedData {
                public final Boolean enabled;
                public final String network_name;
                public final NodeNetworkRole role;
                public final List<NodeNetworkRole> roles;

                public RoleChangedData(Boolean enabled, String network_name, NodeNetworkRole role, List<NodeNetworkRole> roles) {
                    this.enabled = enabled;
                    this.network_name = network_name;
                    this.role = role;
                    this.roles = roles;
                }
            }
        }

        public static final class CommandCompleted extends ProjectedNodeEventKind {
            public final CommandCompletedData data;

            public CommandCompleted(CommandCompletedData data) {
                super("command_completed");
                this.data = data;
            }
            /** DTO for CommandCompletedData. */
            public static final class CommandCompletedData {
                public final Long request_id;
                public final Boolean success;

                public CommandCompletedData(Long request_id, Boolean success) {
                    this.request_id = request_id;
                    this.success = success;
                }
            }
        }

        public static final class OperationChanged extends ProjectedNodeEventKind {
            public final OperationChangedData data;

            public OperationChanged(OperationChangedData data) {
                super("operation_changed");
                this.data = data;
            }
            /** DTO for OperationChangedData. */
            public static final class OperationChangedData {
                public final String operation_id;
                public final String stage;
                public final OperationState state;

                public OperationChangedData(String operation_id, String stage, OperationState state) {
                    this.operation_id = operation_id;
                    this.stage = stage;
                    this.state = state;
                }
            }
        }
    }

    /** Tagged union DTO for SubjectSelector. */
    public abstract static class SubjectSelector {
        public final String kind;

        private SubjectSelector(String kind) {
            this.kind = kind;
        }

        public static final class AnyMember extends SubjectSelector {
            public AnyMember() {
                super("any_member");
            }
        }

        public static final class Role extends SubjectSelector {
            public final NetworkRole value;

            public Role(NetworkRole value) {
                super("role");
                this.value = value;
            }
        }

        public static final class Node extends SubjectSelector {
            public final String value;

            public Node(String value) {
                super("node");
                this.value = value;
            }
        }

        public static final class Group extends SubjectSelector {
            public final String value;

            public Group(String value) {
                super("group");
                this.value = value;
            }
        }
    }

    /** Tagged union DTO for TrafficAction. */
    public abstract static class TrafficAction {
        public final String kind;

        private TrafficAction(String kind) {
            this.kind = kind;
        }

        public static final class Direct extends TrafficAction {
            public Direct() {
                super("direct");
            }
        }

        public static final class Network extends TrafficAction {
            public final String value;

            public Network(String value) {
                super("network");
                this.value = value;
            }
        }

        public static final class Exit extends TrafficAction {
            public final String value;

            public Exit(String value) {
                super("exit");
                this.value = value;
            }
        }

        public static final class Reject extends TrafficAction {
            public Reject() {
                super("reject");
            }
        }
    }

    /** Tagged union DTO for TrafficMatchRisk. */
    public abstract static class TrafficMatchRisk {
        public final String kind;

        private TrafficMatchRisk(String kind) {
            this.kind = kind;
        }

        public static final class AlwaysMatches extends TrafficMatchRisk {
            public AlwaysMatches() {
                super("always_matches");
            }
        }

        public static final class AnyDestination extends TrafficMatchRisk {
            public AnyDestination() {
                super("any_destination");
            }
        }

        public static final class AnyPort extends TrafficMatchRisk {
            public AnyPort() {
                super("any_port");
            }
        }

        public static final class AnyProtocol extends TrafficMatchRisk {
            public AnyProtocol() {
                super("any_protocol");
            }
        }

        public static final class AnyApplication extends TrafficMatchRisk {
            public AnyApplication() {
                super("any_application");
            }
        }

        public static final class BroadCidr extends TrafficMatchRisk {
            public final String cidr;
            public final Integer prefix_len;

            public BroadCidr(String cidr, Integer prefix_len) {
                super("broad_cidr");
                this.cidr = cidr;
                this.prefix_len = prefix_len;
            }
        }

        public static final class FullPortRange extends TrafficMatchRisk {
            public final Integer end;
            public final Integer start;

            public FullPortRange(Integer end, Integer start) {
                super("full_port_range");
                this.end = end;
                this.start = start;
            }
        }
    }

    /** Tagged union DTO for TrafficPolicyTestContextSource. */
    public abstract static class TrafficPolicyTestContextSource {
        public final String kind;

        private TrafficPolicyTestContextSource(String kind) {
            this.kind = kind;
        }

        public static final class Manual extends TrafficPolicyTestContextSource {
            public Manual() {
                super("manual");
            }
        }

        public static final class Activity extends TrafficPolicyTestContextSource {
            public final String activity_id;

            public Activity(String activity_id) {
                super("activity");
                this.activity_id = activity_id;
            }
        }

        public static final class Diagnostic extends TrafficPolicyTestContextSource {
            public final String diagnostic_id;

            public Diagnostic(String diagnostic_id) {
                super("diagnostic");
                this.diagnostic_id = diagnostic_id;
            }
        }
    }

    /** Tagged union DTO for TrafficPolicyTestDecision. */
    public abstract static class TrafficPolicyTestDecision {
        public final String visibility;

        private TrafficPolicyTestDecision(String visibility) {
            this.visibility = visibility;
        }

        public static final class Full extends TrafficPolicyTestDecision {
            public final TrafficAction action;
            public final List<TrafficFailureDecision> failure_decisions;
            public final String matched_rule;
            public final TrafficDecisionReason reason;

            public Full(TrafficAction action, List<TrafficFailureDecision> failure_decisions, String matched_rule, TrafficDecisionReason reason) {
                super("full");
                this.action = action;
                this.failure_decisions = failure_decisions;
                this.matched_rule = matched_rule;
                this.reason = reason;
            }
        }

        public static final class RouteSummary extends TrafficPolicyTestDecision {
            public final TrafficAction action;

            public RouteSummary(TrafficAction action) {
                super("route_summary");
                this.action = action;
            }
        }
    }

    /** Tagged union DTO for TrafficRoutingObservation. */
    public abstract static class TrafficRoutingObservation {
        public final String status;

        private TrafficRoutingObservation(String status) {
            this.status = status;
        }

        public static final class Available extends TrafficRoutingObservation {
            public final List<TrafficRoutingObservedHit> hits;
            public final Long observed_flow_count;
            public final Long window_end_unix_ms;
            public final Long window_start_unix_ms;

            public Available(List<TrafficRoutingObservedHit> hits, Long observed_flow_count, Long window_end_unix_ms, Long window_start_unix_ms) {
                super("available");
                this.hits = hits;
                this.observed_flow_count = observed_flow_count;
                this.window_end_unix_ms = window_end_unix_ms;
                this.window_start_unix_ms = window_start_unix_ms;
            }
        }

        public static final class Unavailable extends TrafficRoutingObservation {
            public final String reason_code;

            public Unavailable(String reason_code) {
                super("unavailable");
                this.reason_code = reason_code;
            }
        }
    }

    /** Tagged union DTO for TrafficRoutingRuleActivityEffect. */
    public abstract static class TrafficRoutingRuleActivityEffect {
        public final String kind;

        private TrafficRoutingRuleActivityEffect(String kind) {
            this.kind = kind;
        }

        public static final class ObservedTrafficReassigned extends TrafficRoutingRuleActivityEffect {
            public final Long sample_count;

            public ObservedTrafficReassigned(Long sample_count) {
                super("observed_traffic_reassigned");
                this.sample_count = sample_count;
            }
        }

        public static final class NoObservedTraffic extends TrafficRoutingRuleActivityEffect {
            public NoObservedTraffic() {
                super("no_observed_traffic");
            }
        }
    }

    /** Tagged union DTO for TrafficRoutingRuleImpactView. */
    public abstract static class TrafficRoutingRuleImpactView {
        public final String status;

        private TrafficRoutingRuleImpactView(String status) {
            this.status = status;
        }

        public static final class Available extends TrafficRoutingRuleImpactView {
            public final TrafficRoutingRuleImpact impact;

            public Available(TrafficRoutingRuleImpact impact) {
                super("available");
                this.impact = impact;
            }
        }

        public static final class Unavailable extends TrafficRoutingRuleImpactView {
            public final String reason_code;

            public Unavailable(String reason_code) {
                super("unavailable");
                this.reason_code = reason_code;
            }
        }
    }

    /** Tagged union DTO for TrafficRoutingWorkflowState. */
    public abstract static class TrafficRoutingWorkflowState {
        public final String status;

        private TrafficRoutingWorkflowState(String status) {
            this.status = status;
        }

        public static final class Unconfigured extends TrafficRoutingWorkflowState {
            public final String reason_code;

            public Unconfigured(String reason_code) {
                super("unconfigured");
                this.reason_code = reason_code;
            }
        }

        public static final class Draft extends TrafficRoutingWorkflowState {
            public final Long base_revision;

            public Draft(Long base_revision) {
                super("draft");
                this.base_revision = base_revision;
            }
        }

        public static final class Applying extends TrafficRoutingWorkflowState {
            public final Long base_revision;
            public final Long candidate_revision;
            public final String operation_id;

            public Applying(Long base_revision, Long candidate_revision, String operation_id) {
                super("applying");
                this.base_revision = base_revision;
                this.candidate_revision = candidate_revision;
                this.operation_id = operation_id;
            }
        }

        public static final class Applied extends TrafficRoutingWorkflowState {
            public final Long revision;

            public Applied(Long revision) {
                super("applied");
                this.revision = revision;
            }
        }

        public static final class Failed extends TrafficRoutingWorkflowState {
            public final Long base_revision;
            public final Long candidate_revision;
            public final String reason_code;
            public final String stage;

            public Failed(Long base_revision, Long candidate_revision, String reason_code, String stage) {
                super("failed");
                this.base_revision = base_revision;
                this.candidate_revision = candidate_revision;
                this.reason_code = reason_code;
                this.stage = stage;
            }
        }

        public static final class Stale extends TrafficRoutingWorkflowState {
            public final String reason_code;
            public final Long revision;

            public Stale(String reason_code, Long revision) {
                super("stale");
                this.reason_code = reason_code;
                this.revision = revision;
            }
        }
    }

    /** Parsed command identity; payload JSON remains owned by the platform JSON parser. */
    public static final class CommandEnvelope {
        public final long requestId;
        public final NodeCommandKind command;

        private CommandEnvelope(long requestId, NodeCommandKind command) {
            this.requestId = requestId;
            this.command = command;
        }
    }

    private NodeContractV1() {}

    /** Validate the version, request id and canonical command name before dispatch. */
    public static CommandEnvelope commandEnvelope(
            long schemaVersion, long requestId, String commandName) {
        if (schemaVersion != SCHEMA_VERSION) {
            throw new IllegalArgumentException("unsupported node contract version: " + schemaVersion);
        }
        if (requestId < 0) {
            throw new IllegalArgumentException("request id must be non-negative");
        }
        NodeCommandKind command = NodeCommandKind.fromWireName(commandName);
        if (!isManifestAction(command)) {
            throw new IllegalArgumentException("command is not a user-visible manifest action: " + commandName);
        }
        return new CommandEnvelope(requestId, command);
    }

    public static boolean isManifestAction(NodeCommandKind command) {
        return             command == NodeCommandKind.ACKNOWLEDGE_MEMBERSHIP_POLICY ||
            command == NodeCommandKind.APPLY_CONFIGURATION ||
            command == NodeCommandKind.APPLY_NETWORK_GROUPS ||
            command == NodeCommandKind.APPLY_POLICY ||
            command == NodeCommandKind.APPLY_TRAFFIC_POLICY ||
            command == NodeCommandKind.BAN_CLIENT ||
            command == NodeCommandKind.BATCH_REVIEW_JOIN_REQUESTS ||
            command == NodeCommandKind.CHANGE_MEMBER_LIFECYCLE ||
            command == NodeCommandKind.CLEANUP_NODE_RESIDUALS ||
            command == NodeCommandKind.CREATE_INVITATION ||
            command == NodeCommandKind.CREATE_NETWORK ||
            command == NodeCommandKind.EXECUTE_ADMIN_RECOVERY ||
            command == NodeCommandKind.GET_ADMIN_RECOVERY_STATUS ||
            command == NodeCommandKind.GET_BLACKLIST ||
            command == NodeCommandKind.GET_CONFIGURATION ||
            command == NodeCommandKind.GET_CONFIGURATION_HISTORY ||
            command == NodeCommandKind.GET_COORDINATOR_CANDIDATES ||
            command == NodeCommandKind.GET_INVITATION_STATUS ||
            command == NodeCommandKind.GET_NETWORK_ALLOCATION ||
            command == NodeCommandKind.GET_NODE_DIAGNOSTICS ||
            command == NodeCommandKind.GET_POLICY ||
            command == NodeCommandKind.GET_POLICY_HISTORY ||
            command == NodeCommandKind.GET_SNAPSHOT ||
            command == NodeCommandKind.GET_TRAFFIC_POLICY ||
            command == NodeCommandKind.GET_TRAFFIC_POLICY_HISTORY ||
            command == NodeCommandKind.JOIN_NETWORK ||
            command == NodeCommandKind.LEAVE_NETWORK ||
            command == NodeCommandKind.LIST_ADMIN_RECOVERIES ||
            command == NodeCommandKind.LIST_INVITATIONS ||
            command == NodeCommandKind.LIST_JOIN_REQUESTS ||
            command == NodeCommandKind.LIST_NETWORK_GROUPS ||
            command == NodeCommandKind.LIST_NETWORK_MEMBERS ||
            command == NodeCommandKind.PREVIEW_CONFIGURATION ||
            command == NodeCommandKind.PREVIEW_INVITATION ||
            command == NodeCommandKind.PREVIEW_JOIN_NETWORK ||
            command == NodeCommandKind.PREVIEW_MEMBER_REMOVAL ||
            command == NodeCommandKind.PREVIEW_NETWORK_GROUPS ||
            command == NodeCommandKind.PREVIEW_NETWORK_PROFILE ||
            command == NodeCommandKind.PREVIEW_POLICY ||
            command == NodeCommandKind.PREVIEW_POLICY_ROLLBACK ||
            command == NodeCommandKind.PREVIEW_TRAFFIC_POLICY ||
            command == NodeCommandKind.PREVIEW_TRAFFIC_POLICY_ROLLBACK ||
            command == NodeCommandKind.PROBE_PEER ||
            command == NodeCommandKind.PUBLISH_COORDINATOR_CANDIDATE_DECLARATION ||
            command == NodeCommandKind.PUBLISH_NETWORK_DISCOVERY ||
            command == NodeCommandKind.REBUILD_TUN ||
            command == NodeCommandKind.REDEEM_INVITATION ||
            command == NodeCommandKind.REFRESH_DISCOVERY_INDEX ||
            command == NodeCommandKind.RESTART_NETWORKS ||
            command == NodeCommandKind.RESTART_NODE ||
            command == NodeCommandKind.RESUBMIT_JOIN_REQUEST ||
            command == NodeCommandKind.RETRY_DISCOVERY_INDEX ||
            command == NodeCommandKind.REVIEW_JOIN_REQUEST ||
            command == NodeCommandKind.REVOKE_ADMIN_RECOVERY ||
            command == NodeCommandKind.REVOKE_INVITATION ||
            command == NodeCommandKind.ROLLBACK_CONFIGURATION ||
            command == NodeCommandKind.ROLLBACK_POLICY ||
            command == NodeCommandKind.ROLLBACK_TRAFFIC_POLICY ||
            command == NodeCommandKind.ROTATE_NODE_IDENTITY ||
            command == NodeCommandKind.SET_LOCAL_EXIT_CAPABILITY ||
            command == NodeCommandKind.SET_NETWORK_ROLE ||
            command == NodeCommandKind.SET_NODE_DISPLAY_NAME ||
            command == NodeCommandKind.SHUTDOWN ||
            command == NodeCommandKind.START_NETWORKS ||
            command == NodeCommandKind.START_NODE ||
            command == NodeCommandKind.STOP_NETWORKS ||
            command == NodeCommandKind.STOP_NODE ||
            command == NodeCommandKind.SUBMIT_ADMIN_RECOVERY ||
            command == NodeCommandKind.SUBMIT_JOIN_REQUEST ||
            command == NodeCommandKind.TEST_POLICY ||
            command == NodeCommandKind.TEST_TRAFFIC_POLICY ||
            command == NodeCommandKind.UNBAN_CLIENT ||
            command == NodeCommandKind.UNPUBLISH_NETWORK_DISCOVERY ||
            command == NodeCommandKind.UPDATE_COORDINATOR_CANDIDATES ||
            command == NodeCommandKind.UPDATE_NETWORK_ALLOCATION ||
            command == NodeCommandKind.UPDATE_NETWORK_DISCOVERY ||
            command == NodeCommandKind.UPDATE_NETWORK_PROFILE ||
            command == NodeCommandKind.UPDATE_ROUTING ||
            command == NodeCommandKind.WITHDRAW_JOIN_REQUEST;
    }
}
