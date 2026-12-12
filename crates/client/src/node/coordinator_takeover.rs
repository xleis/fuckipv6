use std::time::Duration;

use fuckipv6_common::domain::{
    CoordinatorCandidateConfigState, CoordinatorCandidateStatus, CoordinatorElectionProposal,
    CoordinatorElectionStage, CoordinatorElectionVote, CoordinatorEmergencyLeaderStatus,
    CoordinatorEmergencyState, CoordinatorEmergencyWriteCredential, DomainError, DomainResult,
    NodeId,
};
use fuckipv6_common::Identity;

/// Candidate status is polled independently of data-plane signaling events so
/// takeover still converges if a notification is delayed, dropped or replayed.
pub(super) const COORDINATOR_TAKEOVER_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Failed authority reads back off exponentially up to this bound. The cap
/// keeps a recovered Coordinator observable even when the previous outage was
/// long-lived, while still avoiding a fixed-rate retry storm.
pub(super) const COORDINATOR_TAKEOVER_MAX_POLL_INTERVAL: Duration = Duration::from_secs(60);

const COORDINATOR_TAKEOVER_MAX_BACKOFF_EXPONENT: u32 = 4;
const COORDINATOR_TAKEOVER_JITTER_DIVISOR: u128 = 10;

/// Deterministic, bounded exponential backoff for authoritative Coordinator
/// status polls. Jitter is derived from the local node identity, network and
/// failure count so clients spread out without making retries non-reproducible
/// in tests or incident analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CoordinatorTakeoverPollBackoff {
    failures: u32,
    seed: u64,
}

impl CoordinatorTakeoverPollBackoff {
    pub(super) const fn new(seed: u64) -> Self {
        Self { failures: 0, seed }
    }

    pub(super) fn delay(&self) -> Duration {
        let exponent = self.failures.min(COORDINATOR_TAKEOVER_MAX_BACKOFF_EXPONENT);
        let nominal = COORDINATOR_TAKEOVER_POLL_INTERVAL
            .saturating_mul(1_u32 << exponent)
            .min(COORDINATOR_TAKEOVER_MAX_POLL_INTERVAL);
        let jitter_span = nominal.as_millis() / COORDINATOR_TAKEOVER_JITTER_DIVISOR;
        if jitter_span == 0 {
            return nominal;
        }
        let span = jitter_span.min(u64::MAX as u128) as u64;
        let mixed = splitmix64(
            self.seed
                .wrapping_add(u64::from(self.failures).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
        );
        let offset = (mixed % (span.saturating_mul(2).saturating_add(1))) as i128 - span as i128;
        let nominal_ms = i128::try_from(nominal.as_millis()).unwrap_or(i128::MAX);
        let jittered_ms = nominal_ms.saturating_add(offset).max(0);
        let jittered_ms = u64::try_from(jittered_ms).unwrap_or(u64::MAX);
        Duration::from_millis(jittered_ms).min(COORDINATOR_TAKEOVER_MAX_POLL_INTERVAL)
    }

    pub(super) fn record_success(&mut self) {
        self.failures = 0;
    }

    pub(super) fn record_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
    }
}

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9E37_79B9_7F4A_7C15);
    value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    value ^ (value >> 31)
}

/// A proposal is intentionally shorter than the protocol maximum. This bounds
/// how long a stalled election can delay the next deterministic candidate.
pub(super) const COORDINATOR_TAKEOVER_PROPOSAL_VALIDITY_MS: u64 = 2 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CoordinatorTakeoverDecision {
    Wait,
    Propose(CoordinatorElectionProposal),
    Vote {
        proposal_id: fuckipv6_common::domain::ContentHash,
        vote: CoordinatorElectionVote,
    },
    Timeout {
        network_id: fuckipv6_common::domain::NetworkId,
        proposal_id: fuckipv6_common::domain::ContentHash,
    },
    IssueEmergency {
        network_id: fuckipv6_common::domain::NetworkId,
    },
    RenewEmergency {
        network_id: fuckipv6_common::domain::NetworkId,
        credential: CoordinatorEmergencyWriteCredential,
    },
}

/// Decide one safe control-plane action from an authoritative candidate status.
///
/// The returned vote or proposal is independently signed only after the status
/// projection proves the active candidate group, expired lease, next term and
/// deterministic preferred candidate. A terminal or stale status always yields
/// `Wait`; malformed active proposals fail closed with a domain error.
pub(super) fn decide_coordinator_takeover(
    status: &CoordinatorCandidateStatus,
    identity: &Identity,
    now_unix_ms: u64,
) -> DomainResult<CoordinatorTakeoverDecision> {
    if status.config_state != CoordinatorCandidateConfigState::Current {
        return Ok(CoordinatorTakeoverDecision::Wait);
    }
    let local_node = NodeId::from_public_key(&identity.public_key());
    if let Some(local_candidate) = status
        .candidates
        .iter()
        .find(|candidate| candidate.node_id == local_node)
    {
        if !local_candidate.eligible_for_election {
            return Ok(CoordinatorTakeoverDecision::Wait);
        }
        return decide_candidate_takeover(status, identity, &local_node, now_unix_ms);
    }

    decide_emergency_takeover(status, &local_node, now_unix_ms)
}

fn decide_candidate_takeover(
    status: &CoordinatorCandidateStatus,
    identity: &Identity,
    local_node: &NodeId,
    now_unix_ms: u64,
) -> DomainResult<CoordinatorTakeoverDecision> {
    if let Some(election) = status.latest_election.as_ref() {
        if matches!(
            election.stage,
            CoordinatorElectionStage::Started | CoordinatorElectionStage::Voting
        ) {
            if now_unix_ms >= election.deadline_unix_ms {
                return Ok(CoordinatorTakeoverDecision::Timeout {
                    network_id: election.proposal.network_id.clone(),
                    proposal_id: election.proposal.proposal_id.clone(),
                });
            }
            if election.stage != CoordinatorElectionStage::Voting {
                return Ok(CoordinatorTakeoverDecision::Wait);
            }

            election
                .proposal
                .validate_for_candidate_status(status, now_unix_ms)?;
            if election.votes.iter().any(|vote| vote.voter == *local_node) {
                return Ok(CoordinatorTakeoverDecision::Wait);
            }
            let vote = CoordinatorElectionVote::signed(
                election.proposal.network_id.clone(),
                election.proposal.candidate_config_revision,
                election.proposal.term,
                election.proposal.leader.clone(),
                election.proposal.candidate_group.clone(),
                now_unix_ms,
                election.proposal.expires_at_unix_ms,
                identity,
            )?;
            vote.validate_for_proposal(&election.proposal)?;
            return Ok(CoordinatorTakeoverDecision::Vote {
                proposal_id: election.proposal.proposal_id.clone(),
                vote,
            });
        }
    }

    if status.lease.is_writable() {
        return Ok(CoordinatorTakeoverDecision::Wait);
    }
    let preferred = status.preferred_election_candidate().ok_or_else(|| {
        DomainError::new(
            "domain.coordinator_election_no_eligible_candidate",
            "coordinator election has no healthy willing candidate",
        )
    })?;
    if preferred.node_id != *local_node {
        return Ok(CoordinatorTakeoverDecision::Wait);
    }
    let config = status
        .config
        .as_ref()
        .ok_or_else(|| DomainError::invariant("current candidate status has no config"))?;
    let term = match status.latest_term.as_ref() {
        Some(term) => term
            .term
            .checked_add(1)
            .ok_or_else(|| DomainError::invariant("coordinator term overflow"))?,
        None => 1,
    };
    let proposed_expiry = now_unix_ms
        .checked_add(COORDINATOR_TAKEOVER_PROPOSAL_VALIDITY_MS)
        .ok_or_else(|| DomainError::invariant("coordinator election proposal expiry overflow"))?
        .min(config.expires_at_unix_ms);
    if proposed_expiry <= now_unix_ms {
        return Ok(CoordinatorTakeoverDecision::Wait);
    }
    let proposal = CoordinatorElectionProposal::signed(
        status.network_id.clone(),
        config.revision,
        term,
        config
            .candidates
            .iter()
            .map(|candidate| candidate.node_id.clone())
            .collect(),
        now_unix_ms,
        proposed_expiry,
        identity,
    )?;
    proposal.validate_for_candidate_status(status, now_unix_ms)?;
    Ok(CoordinatorTakeoverDecision::Propose(proposal))
}

pub(super) fn validated_emergency_lease(
    status: &CoordinatorCandidateStatus,
    now_unix_ms: u64,
) -> DomainResult<Option<CoordinatorEmergencyLeaderStatus>> {
    let Some(lease) = status.emergency_leader.clone() else {
        return Ok(None);
    };
    let mut validated = status.clone();
    validated.attach_emergency_leader(Some(lease), now_unix_ms)?;
    Ok(validated.emergency_leader)
}

pub(super) fn active_local_emergency(
    status: &CoordinatorCandidateStatus,
    local_node: &NodeId,
    now_unix_ms: u64,
) -> DomainResult<Option<CoordinatorEmergencyLeaderStatus>> {
    Ok(validated_emergency_lease(status, now_unix_ms)?
        .filter(|lease| lease.is_active() && lease.leader == *local_node))
}

fn decide_emergency_takeover(
    status: &CoordinatorCandidateStatus,
    local_node: &NodeId,
    now_unix_ms: u64,
) -> DomainResult<CoordinatorTakeoverDecision> {
    if status.lease.is_writable() {
        return Ok(CoordinatorTakeoverDecision::Wait);
    }
    if status.latest_election.as_ref().is_some_and(|election| {
        matches!(
            election.stage,
            CoordinatorElectionStage::Started | CoordinatorElectionStage::Voting
        ) && now_unix_ms < election.deadline_unix_ms
    }) {
        return Ok(CoordinatorTakeoverDecision::Wait);
    }

    if let Some(lease) = validated_emergency_lease(status, now_unix_ms)? {
        if lease.is_active() {
            if lease.leader != *local_node {
                return Ok(CoordinatorTakeoverDecision::Wait);
            }
            return Ok(CoordinatorTakeoverDecision::RenewEmergency {
                network_id: lease.network_id.clone(),
                credential: CoordinatorEmergencyWriteCredential {
                    network_id: lease.network_id.clone(),
                    leader: lease.leader.clone(),
                    emergency_epoch: lease.emergency_epoch,
                    candidate_config_revision: lease.candidate_config_revision,
                },
            });
        }
    }

    let all_candidates_unavailable = status.emergency
        == CoordinatorEmergencyState::AllCandidatesUnavailable
        && !status.candidates.is_empty()
        && status
            .candidates
            .iter()
            .all(|candidate| !candidate.eligible_for_election);
    if all_candidates_unavailable {
        return Ok(CoordinatorTakeoverDecision::IssueEmergency {
            network_id: status.network_id.clone(),
        });
    }
    Ok(CoordinatorTakeoverDecision::Wait)
}
