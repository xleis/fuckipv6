use super::{
    coordinator_candidates::{CoordinatorCandidateStore, GOVERNANCE_FROZEN_ERROR},
    invitations::InvitationStore,
    join_requests::JoinRequestStore,
    member_lifecycle::{
        lock_profile, persist_bytes_atomic, read_network_record, MemberLifecycleStore,
    },
};
use anyhow::{bail, Context, Result};
use fuckipv6_common::domain::{
    evaluate_effective_access, AccessContext, AccessDecisionView, AuditEntry, AuditId, AuditLog,
    AuditOutcome, CapabilityKind, DomainError, GroupCatalog, GroupChange, GroupDelete,
    GroupRosterEntry, InvitationRedemption, JoinRequest, MemberRoster, NetworkAcl,
    NetworkGroupAclImpact, NetworkGroupChange, NetworkGroupEdit, NetworkGroupError,
    NetworkGroupOperation, NetworkGroupPreview, NetworkGroupReply, NetworkGroupState, NetworkId,
    NetworkRecord, NetworkRole, NodeId, PermissionEffect, PermissionIntent, PermissionRequest,
    PermissionRule, PolicyAction, ResolvedNetworkGroups, ResourceRef, RosterMember,
    SubjectSelector, MAX_GROUPS_PER_NETWORK,
};
use fuckipv6_common::MAX_SIGNALING_MESSAGE_SIZE;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupLedger {
    current: GroupCatalog,
    previous: Option<GroupCatalog>,
    audit: AuditLog,
}

/// Read the admission stores before locking the profile. Join review acquires
/// those locks in this order. Lifecycle writes acquire the profile before the
/// lifecycle file, so roster, role, suspension and catalog agree at one point.
#[derive(Clone)]
pub struct GroupRosterSource {
    pub join_requests: std::sync::Arc<JoinRequestStore>,
    pub invitations: Option<std::sync::Arc<InvitationStore>>,
    pub lifecycle: std::sync::Arc<MemberLifecycleStore>,
}

pub(super) fn execute(
    path: &Path,
    network_id: &NetworkId,
    actor: &NodeId,
    operation: NetworkGroupOperation,
    now: u64,
    stores: (
        &JoinRequestStore,
        Option<&InvitationStore>,
        &MemberLifecycleStore,
    ),
    candidates: Option<&CoordinatorCandidateStore>,
) -> NetworkGroupReply {
    let apply = matches!(&operation, NetworkGroupOperation::Apply { .. });
    let execute = || {
        with_roster(
            path,
            network_id,
            apply,
            stores,
            |network, roster, epochs, entries| {
                execute_inner(
                    path, network, roster, epochs, entries, actor, operation, now,
                )
            },
        )
    };
    let result = if let (true, Some(candidates)) = (apply, candidates) {
        candidates.with_governance_allowed(network_id, now, |_| execute())
    } else {
        execute()
    };
    match result {
        Ok(reply) => reply,
        Err(error) if error.to_string() == GOVERNANCE_FROZEN_ERROR => {
            NetworkGroupReply::Rejected(NetworkGroupError::Frozen)
        }
        Err(error) => {
            let error_code = match error.downcast_ref::<DomainError>().map(DomainError::code) {
                Some("group.forbidden") => NetworkGroupError::Forbidden,
                Some("domain.group_stale_revision") => NetworkGroupError::StaleRevision,
                Some("domain.group_change_blocked") => NetworkGroupError::Referenced,
                Some("domain.group_cycle") => NetworkGroupError::Cycle,
                Some("domain.group_depth_exceeded") => NetworkGroupError::DepthLimit,
                Some("domain.group_unknown_reference") => NetworkGroupError::UnknownGroup,
                Some(_) => NetworkGroupError::Invalid,
                None => {
                    tracing::warn!(%error, %network_id, "network group operation failed");
                    NetworkGroupError::Unavailable
                }
            };
            NetworkGroupReply::Rejected(error_code)
        }
    }
}

fn with_roster<T>(
    path: &Path,
    network_id: &NetworkId,
    exclusive: bool,
    (join_requests, invitations, lifecycle): (
        &JoinRequestStore,
        Option<&InvitationStore>,
        &MemberLifecycleStore,
    ),
    read: impl FnOnce(
        &NetworkRecord,
        &MemberRoster,
        &BTreeMap<NodeId, u64>,
        Vec<GroupRosterEntry>,
    ) -> Result<T>,
) -> Result<T> {
    join_requests.with_group_admissions(network_id, |approvals| {
        let project = |redemptions| {
            let _lock = lock_profile(path, exclusive)?;
            let network = read_network_record(path, network_id)?;
            let lifecycle = lifecycle
                .records_under_profile(network_id)?
                .into_iter()
                .map(|record| (record.node_id.clone(), record))
                .collect::<BTreeMap<_, _>>();
            let (roster, entries, epochs) =
                group_roster(&network, approvals, redemptions, &lifecycle)?;
            read(&network, &roster, &epochs, entries)
        };
        match invitations {
            Some(invitations) => invitations.with_group_redemptions(network_id, project),
            None => project(Vec::new()),
        }
    })
}

fn group_roster(
    network: &NetworkRecord,
    approvals: Vec<JoinRequest>,
    mut redemptions: Vec<InvitationRedemption>,
    lifecycle: &BTreeMap<NodeId, fuckipv6_common::domain::MemberLifecycleRecord>,
) -> Result<(MemberRoster, Vec<GroupRosterEntry>, BTreeMap<NodeId, u64>)> {
    let mut approvals = approvals;
    approvals.sort_by_key(|request| {
        (
            request.updated_at_unix_ms,
            std::cmp::Reverse(request.request_id.clone()),
        )
    });
    let approvals = approvals
        .into_iter()
        .map(|request| (request.applicant.node_id.clone(), request))
        .collect::<BTreeMap<_, _>>();
    redemptions.sort_by_key(|redemption| {
        (
            redemption.joined_at_unix_ms,
            std::cmp::Reverse(redemption.invitation_id.clone()),
        )
    });
    let redemptions = redemptions
        .into_iter()
        .map(|redemption| (redemption.node_id.clone(), redemption))
        .collect::<BTreeMap<_, _>>();
    let mut epochs = BTreeMap::new();
    let mut entries = Vec::new();
    let mut members = Vec::new();
    for node_id in &network.members {
        let record = lifecycle.get(node_id);
        if record.is_some_and(|record| !record.status.grants_network_access()) {
            continue;
        }
        let role = if *node_id == network.owner {
            NetworkRole::Owner
        } else if network.administrators.contains(node_id) {
            NetworkRole::Administrator
        } else {
            NetworkRole::Member
        };
        let approval = approvals.get(node_id);
        let capabilities = approval
            .map(|request| request.grant_preview.capabilities.as_slice())
            .or_else(|| {
                redemptions
                    .get(node_id)
                    .map(|redemption| redemption.capabilities.as_slice())
            })
            .unwrap_or_else(|| {
                if role == NetworkRole::Owner {
                    &network.capability_declarations
                } else {
                    &[]
                }
            });
        members.push(
            RosterMember::new(node_id.clone(), role).with_capabilities(
                capabilities
                    .iter()
                    .copied()
                    .filter(|capability| network.capability_declarations.contains(capability)),
            ),
        );
        entries.push(GroupRosterEntry {
            node_id: node_id.clone(),
            display_name: approval.and_then(|request| request.applicant.display_name.clone()),
        });
        epochs.insert(
            node_id.clone(),
            record.map_or(1, |record| record.access_epoch),
        );
    }
    Ok((MemberRoster::new(members)?, entries, epochs))
}

fn ledger_path(path: &Path, network_id: &NetworkId) -> std::path::PathBuf {
    path.with_file_name(format!("groups-{network_id}.json"))
}

fn load_ledger(path: &Path, network_id: &NetworkId) -> Result<GroupLedger> {
    let ledger_path = ledger_path(path, network_id);
    let ledger = match std::fs::read(&ledger_path) {
        Ok(bytes) => serde_json::from_slice::<GroupLedger>(&bytes)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => GroupLedger {
            current: GroupCatalog::new(network_id.clone(), 1, [])?,
            previous: None,
            audit: AuditLog::default(),
        },
        Err(error) => return Err(error.into()),
    };
    if ledger.current.network_id != *network_id
        || ledger.previous.as_ref().is_some_and(|previous| {
            previous.network_id != *network_id || previous.revision >= ledger.current.revision
        })
    {
        bail!("invalid group ledger scope or history");
    }
    ledger.current.validate()?;
    if let Some(previous) = &ledger.previous {
        previous.validate()?;
    }
    Ok(ledger)
}

impl GroupRosterSource {
    /// Used by the embedded Relay, which shares the Coordinator's trusted
    /// stores and needs to recheck group grants without a network round trip.
    pub fn resolve_relay(
        &self,
        path: &Path,
        network_id: &NetworkId,
        provider: &NodeId,
        consumer: &NodeId,
        group_ids: &BTreeSet<fuckipv6_common::domain::GroupId>,
    ) -> Result<(
        (ResolvedNetworkGroups, NetworkRole),
        (ResolvedNetworkGroups, NetworkRole),
    )> {
        with_roster(
            path,
            network_id,
            false,
            (
                &self.join_requests,
                self.invitations.as_deref(),
                &self.lifecycle,
            ),
            |_, roster, epochs, _| {
                let ledger = load_ledger(path, network_id)?;
                let resolve = |subject| -> Result<_> {
                    let evidence =
                        resolve_groups(&ledger.current, roster, epochs, subject, group_ids)?;
                    let role = roster
                        .get(subject)
                        .context("Relay group subject is no longer active")?
                        .role;
                    Ok((evidence, role))
                };
                Ok((resolve(provider)?, resolve(consumer)?))
            },
        )
    }
}

fn resolve_groups(
    catalog: &GroupCatalog,
    roster: &MemberRoster,
    epochs: &BTreeMap<NodeId, u64>,
    subject: &NodeId,
    group_ids: &BTreeSet<fuckipv6_common::domain::GroupId>,
) -> Result<ResolvedNetworkGroups> {
    let access_epoch = epochs
        .get(subject)
        .copied()
        .ok_or_else(|| DomainError::new("group.forbidden", "active group subject required"))?;
    if group_ids.is_empty() || group_ids.len() > MAX_GROUPS_PER_NETWORK {
        return Err(DomainError::invalid_value("invalid group resolution size").into());
    }
    let memberships = group_ids
        .iter()
        .map(|id| {
            let evaluation = catalog.evaluate(id, roster)?;
            Ok::<_, DomainError>((id.clone(), evaluation.resolved_members.contains(subject)))
        })
        .collect::<Result<_, _>>()?;
    Ok(ResolvedNetworkGroups {
        network_id: catalog.network_id.clone(),
        subject: subject.clone(),
        revision: catalog.revision,
        access_epoch,
        memberships,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_inner(
    path: &Path,
    network: &NetworkRecord,
    roster: &MemberRoster,
    epochs: &BTreeMap<NodeId, u64>,
    members: Vec<GroupRosterEntry>,
    actor: &NodeId,
    operation: NetworkGroupOperation,
    now: u64,
) -> Result<NetworkGroupReply> {
    let network_id = &network.network_id;
    let actor_member = roster
        .get(actor)
        .ok_or_else(|| DomainError::new("group.forbidden", "active membership required"))?;
    let is_manager = matches!(
        actor_member.role,
        NetworkRole::Owner | NetworkRole::Administrator
    );
    if let NetworkGroupOperation::Resolve { subject, group_ids } = operation {
        let serves_group_authorized_requests =
            actor_member.capabilities.contains(&CapabilityKind::File)
                || actor_member.capabilities.contains(&CapabilityKind::Exit);
        if actor != &subject && !is_manager && !serves_group_authorized_requests {
            return Err(DomainError::new(
                "group.forbidden",
                "cross-subject resolution requires a network manager or a granted File or Exit capability",
            )
            .into());
        }
        let ledger = load_ledger(path, network_id)?;
        return Ok(NetworkGroupReply::Resolved(resolve_groups(
            &ledger.current,
            roster,
            epochs,
            &subject,
            &group_ids,
        )?));
    }
    if !is_manager {
        return Err(DomainError::new("group.forbidden", "network manager required").into());
    }
    let mut ledger = load_ledger(path, network_id)?;
    let apply = matches!(&operation, NetworkGroupOperation::Apply { .. });
    let (change, acl, local_rules) = match operation {
        NetworkGroupOperation::Read => return state(&ledger, roster, members),
        NetworkGroupOperation::Preview {
            change,
            acl,
            local_rules,
        }
        | NetworkGroupOperation::Apply {
            change,
            acl,
            local_rules,
        } => (change, acl, local_rules),
        NetworkGroupOperation::Resolve { .. } => unreachable!(),
    };
    change.validate()?;
    if change.network_id != *network_id
        || acl
            .as_ref()
            .is_some_and(|acl| acl.network_id != *network_id)
    {
        return Err(
            DomainError::invariant("group operation references a different network").into(),
        );
    }
    let rollback = matches!(change.edit, NetworkGroupEdit::Rollback);
    let change = to_catalog_change(change, &ledger)?;
    let protected_rules = reference_rules(acl.as_deref(), local_rules);
    let preview = ledger
        .current
        .preview_membership(&change, &protected_rules, roster)?;
    let affected_groups: BTreeSet<_> = preview
        .member_changes
        .iter()
        .map(|entry| &entry.group_id)
        .collect();
    let affected_rule_ids = protected_rules
        .iter()
        .filter(|rule| {
            rule.subjects.iter().any(
                |subject| matches!(subject, SubjectSelector::Group(id) if affected_groups.contains(id)),
            )
        })
        .map(|rule| rule.rule_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !apply {
        let acl_impact = match (acl.as_deref(), preview.applicable) {
            (Some(acl), true) => preview_acl(
                &ledger.current,
                &ledger.current.candidate(&change)?,
                roster,
                acl,
                &preview,
                now,
            )?,
            _ => Vec::new(),
        };
        return Ok(NetworkGroupReply::Preview(Box::new(NetworkGroupPreview {
            network_id: network_id.clone(),
            changes: preview,
            affected_rule_ids,
            acl_impact,
        })));
    }
    if !preview.applicable {
        return Err(
            DomainError::new("domain.group_change_blocked", "group is still referenced").into(),
        );
    }
    let candidate = ledger.current.candidate(&change)?;
    ledger.audit.append(AuditEntry {
        audit_id: AuditId::from_public_key(
            format!("groups:{network_id}:{}", candidate.revision).as_bytes(),
        ),
        operation_id: None,
        actor: actor.clone(),
        network_id: Some(network_id.clone()),
        action: if rollback {
            "group.rollback"
        } else {
            "group.change"
        }
        .into(),
        resource: format!("network/{network_id}/groups"),
        outcome: AuditOutcome::Succeeded,
        occurred_at_unix_ms: now,
        summary: "network group catalog updated".into(),
        details: [("revision".into(), candidate.revision.to_string())].into(),
        sensitive_keys: BTreeSet::new(),
    })?;
    let previous = std::mem::replace(&mut ledger.current, candidate);
    ledger.previous = (!rollback).then_some(previous);
    let reply = state(&ledger, roster, members)?;
    if serde_json::to_vec(&reply)?.len() > MAX_SIGNALING_MESSAGE_SIZE - 256 {
        bail!("group state exceeds signaling frame size");
    }
    persist_bytes_atomic(
        &ledger_path(path, network_id),
        &serde_json::to_vec(&ledger)?,
    )?;
    Ok(reply)
}

fn to_catalog_change(change: NetworkGroupChange, ledger: &GroupLedger) -> Result<GroupChange> {
    if change.expected_revision != ledger.current.revision {
        return Err(
            DomainError::new("domain.group_stale_revision", "group catalog changed").into(),
        );
    }
    let (upserts, deletes) = match change.edit {
        NetworkGroupEdit::Change { upserts, deletes } => (upserts, deletes),
        NetworkGroupEdit::Rollback => {
            let previous = ledger
                .previous
                .as_ref()
                .ok_or_else(|| DomainError::invalid_value("no revision to restore"))?;
            let deletes = ledger
                .current
                .groups
                .iter()
                .filter(|group| previous.group(&group.group_id).is_none())
                .map(|group| GroupDelete {
                    group_id: group.group_id.clone(),
                    replacement: None,
                })
                .collect();
            (previous.groups.clone(), deletes)
        }
    };
    Ok(GroupChange {
        expected_revision: change.expected_revision,
        upserts,
        deletes,
    })
}

fn state(
    ledger: &GroupLedger,
    roster: &MemberRoster,
    available_members: Vec<GroupRosterEntry>,
) -> Result<NetworkGroupReply> {
    let evaluations = ledger
        .current
        .groups
        .iter()
        .map(|group| ledger.current.evaluate(&group.group_id, roster))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(NetworkGroupReply::State(Box::new(NetworkGroupState {
        catalog: ledger.current.clone(),
        evaluations,
        available_members,
        can_rollback: ledger.previous.is_some(),
    })))
}

fn reference_rules(
    acl: Option<&NetworkAcl>,
    mut local_rules: Vec<PermissionRule>,
) -> Vec<PermissionRule> {
    if let Some(acl) = acl {
        local_rules.extend(acl.rules.iter().cloned());
        // Grants supply reference metadata only. The impact uses the actual
        // ACL so expired, revoked and reauthentication-required grants retain
        // their original meaning.
        local_rules.extend(acl.grants.iter().map(|grant| PermissionRule {
            rule_id: grant.grant_id.clone(),
            effect: PermissionEffect::Allow,
            subjects: grant.subjects.clone(),
            resources: grant.resources.clone(),
            actions: grant.actions.clone(),
            conditions: Vec::new(),
        }));
    }
    local_rules
}

fn preview_acl(
    before: &GroupCatalog,
    after: &GroupCatalog,
    roster: &MemberRoster,
    acl: &NetworkAcl,
    preview: &fuckipv6_common::domain::GroupChangePreview,
    now: u64,
) -> Result<Vec<NetworkGroupAclImpact>> {
    let mut targets = BTreeMap::<NodeId, BTreeSet<_>>::new();
    for change in &preview.member_changes {
        let refers = |subjects: &[SubjectSelector]| {
            subjects.contains(&SubjectSelector::Group(change.group_id.clone()))
        };
        let pairs = acl
            .rules
            .iter()
            .filter(|rule| refers(&rule.subjects))
            .map(|rule| (&rule.resources, &rule.actions))
            .chain(
                acl.grants
                    .iter()
                    .filter(|grant| refers(&grant.subjects))
                    .map(|grant| (&grant.resources, &grant.actions)),
            )
            .flat_map(|(resources, actions)| {
                resources.iter().flat_map(move |resource| {
                    actions.iter().map(move |action| (*resource, *action))
                })
            })
            .collect::<BTreeSet<_>>();
        for node in change.added_nodes.iter().chain(&change.removed_nodes) {
            targets.entry(node.clone()).or_default().extend(&pairs);
        }
    }
    let mut impact = Vec::new();
    for (node_id, targets) in targets {
        let Some(member) = roster.get(&node_id) else {
            continue;
        };
        let context = |catalog: &GroupCatalog| AccessContext {
            network_id: acl.network_id.clone(),
            actor: node_id.clone(),
            role: member.role,
            groups: catalog.access_groups(roster, &node_id),
            membership_active: true,
            recent_reauthentication: false,
            emergency_coordinator: false,
        };
        let prior = context(before);
        let candidate = context(after);
        for (resource, action) in targets {
            let request = PermissionRequest {
                resource: ResourceRef {
                    kind: resource,
                    network_id: acl.network_id.clone(),
                    object_id: None,
                },
                action,
                intent: if action == PolicyAction::Read {
                    PermissionIntent::ReadOnly
                } else {
                    PermissionIntent::Mutating
                },
            };
            let baseline =
                fuckipv6_common::domain::role_baseline_policy(&acl.network_id, member.role);
            let evaluate = |context| {
                let decision = evaluate_effective_access(
                    &baseline,
                    &baseline,
                    Some(acl),
                    None,
                    &request,
                    context,
                    now,
                );
                AccessDecisionView {
                    allowed: decision.allowed,
                    code: decision.code,
                }
            };
            let before = evaluate(&prior);
            let after = evaluate(&candidate);
            if before != after {
                impact.push(NetworkGroupAclImpact {
                    node_id: node_id.clone(),
                    resource,
                    action,
                    before,
                    after,
                });
            }
        }
    }
    Ok(impact)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fuckipv6_common::domain::{
        GroupDefinition, GroupId, InvitationId, MemberLifecycleRecord, MembershipRole,
        NetworkCreateProfile, NetworkGroup, NetworkJoinMode, NetworkVisibility, PublicKey,
    };

    #[test]
    fn catalog_writes_persist_check_revision_and_respect_roles_and_references() -> Result<()> {
        let directory =
            std::env::temp_dir().join(format!("fuckipv6-group-catalog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory)?;
        let path = directory.join("network.json");
        let owner = NodeId::from_public_key(b"group-owner");
        let member = NodeId::from_public_key(b"group-member");
        let provider = NodeId::from_public_key(b"group-provider");
        let mut network = NetworkRecord::create_owned(
            NetworkCreateProfile {
                name: "home".into(),
                purpose: "group test".into(),
                icon: "home".into(),
                language: "en".into(),
                region: "US".into(),
                tags: Vec::new(),
                capability_declarations: vec![CapabilityKind::File, CapabilityKind::Exit],
                visibility: NetworkVisibility::Private,
                join_mode: NetworkJoinMode::ApprovalRequired,
                exit_contribution: Default::default(),
                exit_contribution_scope: Default::default(),
                exit_contribution_mode: Default::default(),
                exit_selection_policy: Default::default(),
            },
            PublicKey::from_bytes([7; 32]),
            owner.clone(),
            100,
        )?;
        network.admit_member(member.clone(), 110)?;
        network.admit_member(provider.clone(), 111)?;
        std::fs::write(&path, serde_json::to_vec(&network)?)?;
        let join = JoinRequestStore::new(
            directory.join("join.json"),
            Some(path.clone()),
            None,
            Vec::new(),
        )?;
        let lifecycle = MemberLifecycleStore::new(directory.join("lifecycle.json"), &path)?;
        let run = |actor: &NodeId, operation| {
            execute(
                &path,
                &network.network_id,
                actor,
                operation,
                200,
                (&join, None, &lifecycle),
                None,
            )
        };
        let group_id = GroupId::from_public_key(b"group-test");
        let change = NetworkGroupChange {
            network_id: network.network_id.clone(),
            expected_revision: 1,
            edit: NetworkGroupEdit::Change {
                upserts: vec![NetworkGroup {
                    network_id: network.network_id.clone(),
                    group_id: group_id.clone(),
                    name: "Operators".into(),
                    definition: GroupDefinition::Manual {
                        members: vec![member.clone()],
                    },
                }],
                deletes: Vec::new(),
            },
        };
        let write = || NetworkGroupOperation::Apply {
            change: change.clone(),
            acl: None,
            local_rules: Vec::new(),
        };
        assert!(matches!(
            run(&member, NetworkGroupOperation::Read),
            NetworkGroupReply::Rejected(NetworkGroupError::Forbidden)
        ));
        assert!(matches!(
            run(&member, write()),
            NetworkGroupReply::Rejected(NetworkGroupError::Forbidden)
        ));
        assert!(matches!(
            run(
                &member,
                NetworkGroupOperation::Resolve {
                    subject: owner.clone(),
                    group_ids: BTreeSet::from([group_id.clone()]),
                },
            ),
            NetworkGroupReply::Rejected(NetworkGroupError::Forbidden)
        ));
        let NetworkGroupReply::Preview(preview) = run(
            &owner,
            NetworkGroupOperation::Preview {
                change: change.clone(),
                acl: None,
                local_rules: Vec::new(),
            },
        ) else {
            panic!("expected preview")
        };
        assert!(preview.changes.applicable);
        assert_eq!(
            preview.changes.member_changes[0].added_nodes,
            std::slice::from_ref(&member)
        );
        let candidates = CoordinatorCandidateStore::new(directory.join("candidates.json"), &path)?;
        assert!(matches!(
            execute(
                &path,
                &network.network_id,
                &owner,
                write(),
                200,
                (&join, None, &lifecycle),
                Some(&candidates),
            ),
            NetworkGroupReply::Rejected(NetworkGroupError::Frozen)
        ));
        assert!(!ledger_path(&path, &network.network_id).exists());
        assert!(
            matches!(run(&owner, write()), NetworkGroupReply::State(state) if state.catalog.revision == 2)
        );
        assert!(matches!(
            run(&owner, write()),
            NetworkGroupReply::Rejected(NetworkGroupError::StaleRevision)
        ));
        assert!(
            matches!(run(&owner, NetworkGroupOperation::Read), NetworkGroupReply::State(state) if state.can_rollback && state.catalog.revision == 2)
        );
        let resolve = || NetworkGroupOperation::Resolve {
            subject: member.clone(),
            group_ids: BTreeSet::from([group_id.clone()]),
        };
        assert!(
            matches!(run(&member, resolve()), NetworkGroupReply::Resolved(proof) if proof.memberships[&group_id] && proof.access_epoch == 1)
        );
        assert!(matches!(
            run(&provider, resolve()),
            NetworkGroupReply::Rejected(NetworkGroupError::Forbidden)
        ));
        for capability in [CapabilityKind::File, CapabilityKind::Exit] {
            let redemption = InvitationRedemption {
                invitation_id: InvitationId::from_public_key(b"group-service-admission"),
                network_id: network.network_id.clone(),
                node_id: provider.clone(),
                role: MembershipRole::Member,
                capabilities: vec![capability],
                invited_by: owner.clone(),
                network_revision: network.revision,
                invitation_revision: 1,
                joined_at_unix_ms: 111,
                already_redeemed: false,
                grants_permanent_membership: false,
            };
            let (roster, entries, epochs) = group_roster(
                &network,
                Vec::new(),
                vec![redemption.clone()],
                &BTreeMap::new(),
            )?;
            assert!(matches!(
                execute_inner(&path, &network, &roster, &epochs, entries, &provider, resolve(), 200)?,
                NetworkGroupReply::Resolved(proof) if proof.memberships[&group_id]
            ));
            let inactive = MemberLifecycleRecord::new(network.network_id.clone(), provider.clone());
            let (roster, entries, epochs) = group_roster(
                &network,
                Vec::new(),
                vec![redemption],
                &BTreeMap::from([(provider.clone(), inactive)]),
            )?;
            let error = execute_inner(
                &path,
                &network,
                &roster,
                &epochs,
                entries,
                &provider,
                resolve(),
                200,
            )
            .unwrap_err();
            assert_eq!(
                error.downcast_ref::<DomainError>().map(DomainError::code),
                Some("group.forbidden")
            );
        }
        let rollback = |local_rules| NetworkGroupOperation::Apply {
            change: NetworkGroupChange {
                network_id: network.network_id.clone(),
                expected_revision: 2,
                edit: NetworkGroupEdit::Rollback,
            },
            acl: None,
            local_rules,
        };
        assert!(matches!(
            run(
                &owner,
                rollback(vec![PermissionRule {
                    rule_id: fuckipv6_common::domain::SecurityRuleId::from_public_key(
                        b"existing-reference"
                    ),
                    effect: PermissionEffect::Deny,
                    subjects: vec![SubjectSelector::Group(group_id.clone())],
                    resources: vec![fuckipv6_common::domain::ResourceKind::Relay],
                    actions: vec![PolicyAction::Use],
                    conditions: Vec::new(),
                }])
            ),
            NetworkGroupReply::Rejected(NetworkGroupError::Referenced)
        ));
        assert!(
            matches!(run(&owner, rollback(Vec::new())), NetworkGroupReply::State(state) if state.catalog.revision == 3 && !state.can_rollback && state.catalog.groups.is_empty())
        );
        assert!(matches!(
            run(&member, resolve()),
            NetworkGroupReply::Rejected(NetworkGroupError::UnknownGroup)
        ));
        assert_eq!(load_ledger(&path, &network.network_id)?.current.revision, 3);
        std::fs::remove_dir_all(directory)?;
        Ok(())
    }
}
