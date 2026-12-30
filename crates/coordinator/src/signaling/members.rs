use anyhow::{bail, Result};
use fuckipv6_common::domain::{
    authorize_member_lifecycle_action, member_lifecycle_target, CapabilityKind,
    InvitationRedemption, JoinRequest, JoinRequestState, MemberLifecycleAction,
    MemberLifecycleActorRole, MemberLifecycleRecord, MemberLifecycleStatus, MembershipRole,
    NetworkId, NetworkMember, NetworkMemberDirectory, NetworkMemberGroup, NetworkMemberPresence,
    NetworkRecord, NodeId,
};
use std::collections::{BTreeMap, BTreeSet};

use super::exit_availability::ExitAvailabilityObservationRegistry;
use super::invitations::InvitationStore;
use super::join_requests::JoinRequestStore;
use super::member_lifecycle::MemberLifecycleStore;
use super::session::SessionManager;

/// Assemble the only member projection sent to clients. The Coordinator reads
/// authoritative roster/request/redemption data and presence observations; no
/// adapter is allowed to infer status or merge an unfiltered request payload.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_member_directory(
    network_id: &NetworkId,
    actor: &NodeId,
    now_unix_ms: u64,
    join_requests: &JoinRequestStore,
    invitations: Option<&InvitationStore>,
    lifecycle: Option<&MemberLifecycleStore>,
    sessions: &SessionManager,
    exit_availability: &ExitAvailabilityObservationRegistry,
) -> Result<NetworkMemberDirectory> {
    let record = join_requests.member_directory_network(network_id)?;
    let is_member = record.members.contains(actor);
    let is_reviewer = record.owner == *actor || record.administrators.contains(actor);
    if !is_member && !is_reviewer {
        bail!("member_directory.error.permission_denied");
    }
    let requests = join_requests.member_directory_requests(network_id, actor, now_unix_ms)?;
    let redemptions = match invitations {
        Some(store) => store.member_directory_redemptions(network_id, actor)?,
        None => Vec::new(),
    };
    let lifecycle_records = match lifecycle {
        Some(store) => store.records(network_id)?,
        None => Vec::new(),
    };
    let presence = sessions.member_presence(now_unix_ms).await;
    let fingerprints = sessions.member_identity_fingerprints().await;
    let display_names = sessions.member_display_names();
    let avatars = sessions.member_avatars();
    let active_capabilities = sessions.member_active_capabilities(network_id);
    let viewer_role = role_for_viewer(&record, actor);

    Ok(NetworkMemberDirectory {
        network_id: network_id.clone(),
        generated_at_unix_ms: now_unix_ms,
        viewer_role,
        can_manage_members: viewer_role != MembershipRole::Member,
        exit_selection_policy: record.exit_selection_policy.clone(),
        exit_selection_policy_revision: record.policy_revision,
        network_revision: record.revision,
        capability_declarations: record.capability_declarations.clone(),
        members: project_members(
            &record,
            actor,
            &requests,
            &redemptions,
            &lifecycle_records,
            &presence,
            &fingerprints,
            &display_names,
            &avatars,
            &active_capabilities,
            now_unix_ms,
            exit_availability,
        ),
    })
}

#[allow(clippy::too_many_arguments)]
fn project_members(
    record: &NetworkRecord,
    actor: &NodeId,
    requests: &[JoinRequest],
    redemptions: &[InvitationRedemption],
    lifecycle_records: &[MemberLifecycleRecord],
    presence: &BTreeMap<NodeId, NetworkMemberPresence>,
    fingerprints: &BTreeMap<NodeId, String>,
    display_names: &BTreeMap<NodeId, String>,
    avatars: &BTreeMap<NodeId, String>,
    active_capabilities: &BTreeMap<NodeId, Vec<CapabilityKind>>,
    now_unix_ms: u64,
    exit_availability: &ExitAvailabilityObservationRegistry,
) -> Vec<NetworkMember> {
    let approved = requests
        .iter()
        .filter(|request| request.state == JoinRequestState::Approved)
        .fold(BTreeMap::new(), |mut entries, request| {
            insert_latest_request(&mut entries, request);
            entries
        });
    let pending = requests
        .iter()
        .filter(|request| {
            matches!(
                request.state,
                JoinRequestState::Pending | JoinRequestState::NeedsInformation
            )
        })
        .fold(BTreeMap::new(), |mut entries, request| {
            insert_latest_request(&mut entries, request);
            entries
        });
    let expired = requests
        .iter()
        .filter(|request| request.state == JoinRequestState::Expired)
        .fold(BTreeMap::new(), |mut entries, request| {
            insert_latest_request(&mut entries, request);
            entries
        });
    let redemption_by_node = redemptions
        .iter()
        .fold(BTreeMap::new(), |mut entries, redemption| {
            entries
                .entry(redemption.node_id.clone())
                .or_insert_with(|| redemption.clone());
            entries
        });
    let lifecycle_by_node =
        lifecycle_records
            .iter()
            .cloned()
            .fold(BTreeMap::new(), |mut entries, record| {
                entries.insert(record.node_id.clone(), record);
                entries
            });

    let mut node_ids = BTreeSet::new();
    node_ids.extend(record.members.iter().cloned());
    node_ids.extend(approved.keys().cloned());
    node_ids.extend(pending.keys().cloned());
    node_ids.extend(expired.keys().cloned());
    node_ids.extend(redemption_by_node.keys().cloned());
    // A lifecycle ledger may contain tombstones and invitations for nodes that
    // are not in this viewer's roster/request projection. Managers need those
    // tombstones to perform a safe undo, but extending an ordinary member's
    // directory from the ledger would leak unrelated Node IDs.
    if role_for_viewer(record, actor) != MembershipRole::Member {
        node_ids.extend(lifecycle_by_node.keys().cloned());
    }

    let actor_role = role_for_viewer(record, actor).into();
    let retained_administrators = record.administrators.len();
    let mut members = Vec::with_capacity(node_ids.len());
    for node_id in node_ids {
        let approved_request = approved.get(&node_id);
        let pending_request = pending.get(&node_id);
        let expired_request = expired.get(&node_id);
        let redemption = redemption_by_node.get(&node_id);
        let lifecycle = lifecycle_by_node.get(&node_id);
        let role = role_for_member(
            record,
            &node_id,
            lifecycle,
            approved_request,
            pending_request.or(expired_request),
            redemption,
        );
        let lifecycle_state = lifecycle
            .map(|record| record.status)
            .or_else(|| pending_request.map(|_| MemberLifecycleStatus::PendingApproval))
            .or_else(|| expired_request.map(|_| MemberLifecycleStatus::Expired))
            .unwrap_or(MemberLifecycleStatus::Approved);
        let member_presence = if lifecycle_state.grants_network_access() {
            presence
                .get(&node_id)
                .cloned()
                .unwrap_or_else(NetworkMemberPresence::unknown)
        } else {
            NetworkMemberPresence::unknown()
        };
        let capabilities = if lifecycle_state.grants_network_access() {
            if let Some(reported) = active_capabilities.get(&node_id) {
                Some(reported.clone())
            } else {
                let mut inferred = BTreeSet::new();
                if role == MembershipRole::Owner {
                    inferred.insert(CapabilityKind::Coordinator);
                }
                if exit_availability
                    .project(&record.network_id, &node_id, None, now_unix_ms)
                    .state
                    == fuckipv6_common::domain::ExitAvailabilityState::Available
                {
                    inferred.insert(CapabilityKind::Exit);
                }
                (!inferred.is_empty()).then(|| inferred.into_iter().collect())
            }
        } else if lifecycle_state == MemberLifecycleStatus::PendingApproval {
            pending_request.map(|request| request.grant_preview.capabilities.clone())
        } else {
            None
        };
        let revision = lifecycle.map(|record| record.revision).unwrap_or(1);
        let access_epoch = lifecycle.map(|record| record.access_epoch).unwrap_or(1);
        let profile = approved_request.or(pending_request).or(expired_request);
        let declared_exit_available = capabilities
            .as_ref()
            .map(|capabilities| capabilities.contains(&CapabilityKind::Exit));
        let member_exit_availability = if lifecycle_state.grants_network_access() {
            exit_availability.project(
                &record.network_id,
                &node_id,
                declared_exit_available,
                now_unix_ms,
            )
        } else {
            Default::default()
        };
        members.push(NetworkMember {
            node_id: node_id.clone(),
            display_name: display_names
                .get(&node_id)
                .cloned()
                .or_else(|| profile.and_then(|request| request.applicant.display_name.clone())),
            identity_fingerprint: profile
                .map(|request| request.applicant.public_key_fingerprint.clone()),
            role,
            groups: if record.members.contains(&node_id) {
                vec![group_for_role(role)]
            } else {
                Vec::new()
            },
            capabilities,
            status: lifecycle_state.to_member_status(member_presence.clone()),
            lifecycle_state,
            revision,
            access_epoch,
            available_actions: available_lifecycle_actions(
                actor,
                actor_role,
                &node_id,
                role,
                lifecycle_state,
                retained_administrators,
            )
            .into_iter()
            // An expired request is not itself a lifecycle record. Its display
            // revision cannot be used as a lifecycle CAS token.
            .filter(|action| *action != MemberLifecycleAction::Invite || lifecycle.is_some())
            .collect(),
            presence: member_presence,
            exit_availability: member_exit_availability,
            joined_at_unix_ms: approved_request
                .and_then(|request| request.approved_at_unix_ms)
                .or_else(|| redemption.map(|redemption| redemption.joined_at_unix_ms))
                .or_else(|| (role == MembershipRole::Owner).then_some(record.created_at_unix_ms)),
            avatar: avatars.get(&node_id).cloned(),
        });
    }

    // A live session is the fallback identity source when no approval/redemption
    // profile exists. SessionManager exposes only the derived fingerprint.
    for member in &mut members {
        if member.identity_fingerprint.is_none() {
            member.identity_fingerprint = fingerprints.get(&member.node_id).cloned();
        }
    }

    members.sort_by(|left, right| {
        left.node_id
            .cmp(&right.node_id)
            .then_with(|| format!("{:?}", left.status).cmp(&format!("{:?}", right.status)))
    });
    members
}

fn role_for_viewer(record: &NetworkRecord, actor: &NodeId) -> MembershipRole {
    if record.owner == *actor {
        MembershipRole::Owner
    } else if record.administrators.contains(actor) {
        MembershipRole::Administrator
    } else {
        MembershipRole::Member
    }
}

fn role_for_member(
    record: &NetworkRecord,
    node_id: &NodeId,
    lifecycle: Option<&MemberLifecycleRecord>,
    approved: Option<&JoinRequest>,
    pending_or_expired: Option<&JoinRequest>,
    redemption: Option<&InvitationRedemption>,
) -> MembershipRole {
    if *node_id == record.owner {
        MembershipRole::Owner
    } else if record.administrators.contains(node_id) {
        MembershipRole::Administrator
    } else if let Some(record) = lifecycle {
        record.role
    } else if let Some(request) = approved.or(pending_or_expired) {
        request.grant_preview.role
    } else if let Some(redemption) = redemption {
        redemption.role
    } else {
        MembershipRole::Member
    }
}

fn available_lifecycle_actions(
    actor: &NodeId,
    actor_role: MemberLifecycleActorRole,
    target: &NodeId,
    target_role: MembershipRole,
    current: MemberLifecycleStatus,
    administrators: usize,
) -> Vec<MemberLifecycleAction> {
    let retained_administrators = administrators.saturating_sub(usize::from(
        target_role == MembershipRole::Administrator && target != actor,
    ));
    [
        MemberLifecycleAction::Invite,
        MemberLifecycleAction::Approve,
        MemberLifecycleAction::Reject,
        MemberLifecycleAction::Suspend,
        MemberLifecycleAction::Resume,
        MemberLifecycleAction::Exit,
        MemberLifecycleAction::Remove,
        MemberLifecycleAction::UndoRemove,
        MemberLifecycleAction::PromoteAdmin,
        MemberLifecycleAction::DemoteAdmin,
    ]
    .into_iter()
    .filter(|action| match action {
        MemberLifecycleAction::PromoteAdmin => target_role == MembershipRole::Member,
        MemberLifecycleAction::DemoteAdmin => target_role == MembershipRole::Administrator,
        _ => true,
    })
    .filter(|action| member_lifecycle_target(Some(current), *action).is_ok())
    .filter(|action| {
        authorize_member_lifecycle_action(
            actor,
            actor_role,
            target,
            target_role,
            *action,
            retained_administrators,
        )
        .is_ok()
    })
    .collect()
}

fn insert_latest_request(entries: &mut BTreeMap<NodeId, JoinRequest>, request: &JoinRequest) {
    let node_id = request.applicant.node_id.clone();
    let replace = entries
        .get(&node_id)
        .is_none_or(|current| request.updated_at_unix_ms > current.updated_at_unix_ms);
    if replace {
        entries.insert(node_id, request.clone());
    }
}

fn group_for_role(role: MembershipRole) -> NetworkMemberGroup {
    match role {
        MembershipRole::Owner => NetworkMemberGroup::Owner,
        MembershipRole::Administrator => NetworkMemberGroup::Administrator,
        MembershipRole::Member => NetworkMemberGroup::Member,
    }
}
