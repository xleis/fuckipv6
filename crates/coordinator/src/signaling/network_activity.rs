//! Mirror of the activity rows member nodes publish about their own actions.
//!
//! The coordinator replay built from the lifecycle, recovery, exit-contribution
//! and candidate stores only contains actions that were executed *through* the
//! coordinator. Operations a member performs on its own node (file-share
//! grants, local routing decisions, owner settings changes) never appear there,
//! so the network activity view of a real network looked empty to everybody but
//! the actor. Members now mirror those rows here and the replay merges them with
//! the coordinator-side audit entries.
//!
//! The mirror is intentionally in-memory: it is a convenience feed, not an
//! authoritative record. The authoritative per-member history stays in the
//! publishing node's own durable audit log, so a coordinator restart simply
//! re-collects the newest rows as members keep refreshing.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;

use fuckipv6_common::domain::{ActivityEntry, AuditEntry, AuditId, NetworkId, NodeId};

/// Rows kept per network. The client replay asks for far fewer rows, so keeping
/// more only bounds memory while leaving room for the coordinator's own entries.
pub(crate) const NETWORK_ACTIVITY_MIRROR_LIMIT: usize = 200;
/// Rows accepted from one node per network, so a single member cannot evict the
/// rest of the network's history with a flood of frames.
pub(crate) const NETWORK_ACTIVITY_PER_ACTOR_LIMIT: usize = 60;
/// Rows accepted from one frame. Larger frames are truncated, not rejected.
pub(crate) const NETWORK_ACTIVITY_PUBLISH_BATCH_LIMIT: usize = 64;
/// Detail key carrying the human-readable actor name. It is the only detail a
/// published row contributes, because free-form maps from a peer are not trusted
/// and are withheld from plain members in the reply path anyway.
pub(crate) const ACTOR_DISPLAY_NAME_DETAIL: &str = "actor_display_name";
/// Upper bound of a mirrored actor name; longer values are dropped.
const ACTOR_DISPLAY_NAME_MAX_CHARS: usize = 80;

/// Per-network window of member-published activity rows.
#[derive(Default)]
pub(crate) struct NetworkActivityMirror {
    networks: Mutex<BTreeMap<NetworkId, NetworkWindow>>,
}

#[derive(Default)]
struct NetworkWindow {
    /// Newest first, matching the replay ordering.
    entries: VecDeque<AuditEntry>,
    seen: BTreeSet<AuditId>,
    per_actor: BTreeMap<NodeId, usize>,
}

impl NetworkActivityMirror {
    /// Record the rows one member mirrored about itself. Rows whose actor is not
    /// the authenticated publisher, whose network does not match the frame, or
    /// that fail domain validation are dropped: the publisher is a peer, not a
    /// trusted store. Returns how many rows entered the window.
    pub(crate) fn observe(&self, publisher: &NodeId, entries: Vec<ActivityEntry>) -> usize {
        let mut accepted = 0usize;
        let Ok(mut networks) = self.networks.lock() else {
            return accepted;
        };
        for activity in entries.into_iter().take(NETWORK_ACTIVITY_PUBLISH_BATCH_LIMIT) {
            if &activity.actor != publisher {
                continue;
            }
            let Some(network_id) = activity.network_id.clone() else {
                continue;
            };
            let Some(entry) = mirrored_audit_entry(publisher, &activity) else {
                continue;
            };
            let window = networks.entry(network_id).or_default();
            if window.seen.contains(&entry.audit_id) {
                continue;
            }
            let counted = window.per_actor.get(publisher).copied().unwrap_or(0);
            if counted >= NETWORK_ACTIVITY_PER_ACTOR_LIMIT {
                continue;
            }
            window.seen.insert(entry.audit_id.clone());
            window.per_actor.insert(publisher.clone(), counted + 1);
            window.entries.push_front(entry);
            accepted += 1;
            window.trim();
        }
        accepted
    }

    /// Snapshot one network's mirrored rows, newest first.
    pub(crate) fn entries_for(&self, network_id: &NetworkId) -> Vec<AuditEntry> {
        let Ok(networks) = self.networks.lock() else {
            return Vec::new();
        };
        networks
            .get(network_id)
            .map(|window| window.entries.iter().cloned().collect())
            .unwrap_or_default()
    }
}

impl NetworkWindow {
    fn trim(&mut self) {
        while self.entries.len() > NETWORK_ACTIVITY_MIRROR_LIMIT {
            let Some(evicted) = self.entries.pop_back() else {
                break;
            };
            self.seen.remove(&evicted.audit_id);
            if let Some(count) = self.per_actor.get_mut(&evicted.actor) {
                *count = count.saturating_sub(1);
            }
        }
        self.per_actor.retain(|_, count| *count > 0);
    }
}

/// Convert a published activity row into the audit shape the replay answers
/// with. The row's own detail map is deliberately not carried over; only the
/// validated actor name survives, and the publisher's node id is recorded so an
/// operator can tell a mirrored row from a coordinator-observed one.
fn mirrored_audit_entry(publisher: &NodeId, activity: &ActivityEntry) -> Option<AuditEntry> {
    let mut details = BTreeMap::new();
    if let Some(name) = activity
        .actor_display_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty() && name.chars().count() <= ACTOR_DISPLAY_NAME_MAX_CHARS)
    {
        details.insert(ACTOR_DISPLAY_NAME_DETAIL.to_string(), name.to_string());
    }
    let resource = if activity.resource.trim().is_empty() {
        activity.object_kind.clone()
    } else {
        activity.resource.clone()
    };
    let entry = AuditEntry {
        audit_id: activity.audit_id.clone(),
        operation_id: activity.operation_id.clone(),
        actor: activity.actor.clone(),
        network_id: activity.network_id.clone(),
        action: activity.action.clone(),
        resource,
        outcome: activity.outcome,
        occurred_at_unix_ms: activity.occurred_at_unix_ms,
        summary: activity.summary.clone(),
        details,
        sensitive_keys: BTreeSet::new(),
    };
    if entry.validate().is_err() || &entry.actor != publisher {
        return None;
    }
    Some(entry)
}
