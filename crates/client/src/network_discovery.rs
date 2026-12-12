//! Local-only discovery browsing projection.
//!
//! Search text is never sent to the node or persisted. The projection consumes
//! already verified index records and re-checks their signature and validity at
//! render time so a stale snapshot cannot make an expired or revoked record
//! look joinable.

use fuckipv6_common::domain::{CapabilityKind, NetworkId, NetworkJoinMode, NetworkVisibility};

use crate::discovery_index::{
    NodeDiscoveryIndexErrorCategory, NodeDiscoveryIndexMetrics, NodeDiscoveryIndexSource,
    NodeDiscoveryIndexState,
};
use crate::node::NodeSnapshot;

/// Cached records older than this are still shown when signature-valid, but
/// every card and the result list carry an explicit stale marker.
pub const DISCOVERY_RESULT_STALE_AFTER_MS: u64 = 10 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryVisibilityFilter {
    Public,
    Private,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveryFilters {
    pub visibility: Option<DiscoveryVisibilityFilter>,
    pub join_mode: Option<NetworkJoinMode>,
    pub language: Option<String>,
    pub region: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryResult {
    pub network_id: NetworkId,
    pub title: String,
    pub purpose: String,
    pub language: String,
    pub region: String,
    pub tags: Vec<String>,
    pub capabilities: Vec<CapabilityKind>,
    pub visibility: NetworkVisibility,
    pub join_mode: NetworkJoinMode,
    pub verified_at_unix_ms: u64,
    pub stale: bool,
}

impl DiscoveryResult {
    pub fn join_action_id(&self) -> &'static str {
        "join_network"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryProjectionState {
    Idle,
    Pending,
    Ready,
    Empty,
    NoMatches,
    Degraded,
    Failed,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryProjection {
    pub state: DiscoveryProjectionState,
    pub results: Vec<DiscoveryResult>,
    /// Number of signature-valid, unexpired, non-revoked records before local
    /// search and filters were applied.
    pub valid_record_count: usize,
    /// Number of index records rejected during the last refresh.
    pub rejected_record_count: usize,
    /// True when an error or rejected record reduced the available result set.
    pub partial: bool,
    /// The snapshot contains the complete index response, so a non-empty
    /// result list with this flag set must say that no more results exist.
    pub no_more_results: bool,
    pub last_success_unix_ms: Option<u64>,
    pub last_attempt_unix_ms: Option<u64>,
    pub source: NodeDiscoveryIndexSource,
    pub metrics: NodeDiscoveryIndexMetrics,
    pub error_category: Option<NodeDiscoveryIndexErrorCategory>,
}

impl DiscoveryProjection {
    pub fn has_stale_results(&self) -> bool {
        self.results.iter().any(|result| result.stale)
    }
}

/// Project verified discovery records into a deterministic, local result set.
///
/// Empty index data, a query with no matches, an index failure, partial data
/// and stale cached data are intentionally separate states so the UI does not
/// misreport one condition as another.
pub fn project_discovery(
    snapshot: &NodeSnapshot,
    query: &str,
    filters: &DiscoveryFilters,
    now_unix_ms: u64,
) -> DiscoveryProjection {
    let index = &snapshot.discovery_index;
    let normalized_query = query.trim().to_lowercase();
    let mut verified = Vec::new();

    for record in &index.records {
        if !record.discoverable
            || record.record.document.revoked_at_unix_ms.is_some()
            || record.record.validate_at(now_unix_ms).is_err()
        {
            continue;
        }
        let document = &record.record.document;
        if !matches_filters(document, filters) {
            continue;
        }
        if let Some(rank) = match_rank(document, &normalized_query) {
            verified.push((
                rank,
                document.name.clone(),
                document.network_id.as_str().to_string(),
                record,
            ));
        }
    }

    verified.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.cmp(&right.1))
            .then_with(|| left.2.cmp(&right.2))
    });

    let valid_record_count = index
        .records
        .iter()
        .filter(|record| {
            record.discoverable
                && record.record.document.revoked_at_unix_ms.is_none()
                && record.record.validate_at(now_unix_ms).is_ok()
        })
        .count();
    let degraded = index.state == NodeDiscoveryIndexState::Degraded;
    let results = verified
        .into_iter()
        .map(|(_, _, _, record)| DiscoveryResult {
            network_id: record.record.document.network_id.clone(),
            title: record.record.document.name.clone(),
            purpose: record.record.document.purpose.clone(),
            language: record.record.document.language.clone(),
            region: record.record.document.region.clone(),
            tags: record.record.document.tags.clone(),
            capabilities: record.record.document.capability_summary.clone(),
            visibility: record.record.document.visibility,
            join_mode: record.record.document.join_mode,
            verified_at_unix_ms: record.accepted_at_unix_ms,
            stale: degraded
                || now_unix_ms.saturating_sub(record.accepted_at_unix_ms)
                    > DISCOVERY_RESULT_STALE_AFTER_MS,
        })
        .collect::<Vec<_>>();

    let error_category = index.last_error.as_ref().map(|error| error.category);
    let partial = degraded || index.rejected_record_count > 0;
    let state = match index.state {
        NodeDiscoveryIndexState::Idle => DiscoveryProjectionState::Idle,
        NodeDiscoveryIndexState::Pending => DiscoveryProjectionState::Pending,
        NodeDiscoveryIndexState::Failed => DiscoveryProjectionState::Failed,
        NodeDiscoveryIndexState::Unsupported => DiscoveryProjectionState::Unsupported,
        // A partial response remains degraded even when the current query has
        // no matches. Reporting `empty` or `no_matches` would incorrectly claim
        // that the complete index was searched.
        NodeDiscoveryIndexState::Degraded => DiscoveryProjectionState::Degraded,
        NodeDiscoveryIndexState::Ready if partial => DiscoveryProjectionState::Degraded,
        NodeDiscoveryIndexState::Ready if valid_record_count == 0 => {
            DiscoveryProjectionState::Empty
        }
        NodeDiscoveryIndexState::Ready if results.is_empty() => DiscoveryProjectionState::NoMatches,
        NodeDiscoveryIndexState::Ready => DiscoveryProjectionState::Ready,
    };

    DiscoveryProjection {
        state,
        // Only a complete, partial-free response can truthfully claim that all
        // results are shown.
        no_more_results: state == DiscoveryProjectionState::Ready && !results.is_empty(),
        results,
        valid_record_count,
        rejected_record_count: index.rejected_record_count,
        partial,
        last_success_unix_ms: index.last_success_unix_ms,
        last_attempt_unix_ms: index.last_attempt_unix_ms,
        source: index.source,
        metrics: index.metrics.clone(),
        error_category,
    }
}

fn matches_filters(
    document: &fuckipv6_common::domain::NetworkDiscoveryDocument,
    filters: &DiscoveryFilters,
) -> bool {
    if let Some(visibility) = filters.visibility {
        let matches = match visibility {
            DiscoveryVisibilityFilter::Public => document.visibility == NetworkVisibility::Public,
            DiscoveryVisibilityFilter::Private => document.visibility != NetworkVisibility::Public,
        };
        if !matches {
            return false;
        }
    }
    if filters
        .join_mode
        .is_some_and(|join_mode| document.join_mode != join_mode)
    {
        return false;
    }
    if filters
        .language
        .as_deref()
        .is_some_and(|language| !document.language.eq_ignore_ascii_case(language.trim()))
    {
        return false;
    }
    if filters
        .region
        .as_deref()
        .is_some_and(|region| !document.region.eq_ignore_ascii_case(region.trim()))
    {
        return false;
    }
    true
}

fn match_rank(
    document: &fuckipv6_common::domain::NetworkDiscoveryDocument,
    query: &str,
) -> Option<u8> {
    if query.is_empty() {
        return Some(3);
    }
    let title = document.name.to_lowercase();
    if title == query {
        return Some(0);
    }
    if title.starts_with(query) {
        return Some(1);
    }
    if title
        .split(|character: char| !character.is_alphanumeric())
        .any(|word| word.starts_with(query))
    {
        return Some(2);
    }
    let capabilities = document
        .capability_summary
        .iter()
        .map(|capability| capability.wire_name())
        .collect::<Vec<_>>()
        .join(" ");
    let haystack = format!(
        "{} {} {} {} {} {} {}",
        document.name,
        document.purpose,
        document.tags.join(" "),
        capabilities,
        join_mode_search_terms(document.join_mode),
        document.language,
        document.region,
    )
    .to_lowercase();
    haystack.contains(query).then_some(3)
}

fn join_mode_search_terms(join_mode: NetworkJoinMode) -> &'static str {
    match join_mode {
        NetworkJoinMode::Open => "open",
        NetworkJoinMode::ApprovalRequired => "approval_required approval request",
        NetworkJoinMode::InviteOnly => "invite_only invite invitation",
    }
}
