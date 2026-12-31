use anyhow::{bail, Context, Result};
use fs2::FileExt;
use fuckipv6_common::domain::{
    AuditEntry, AuditId, AuditLog, AuditOutcome, ContentHash, CoordinatorCandidateConfig,
    CoordinatorCandidateDeclaration, CoordinatorCandidateStatus, CoordinatorCandidateWillingness,
    CoordinatorElectionProposal, CoordinatorElectionSession, CoordinatorElectionStage,
    CoordinatorElectionVote, CoordinatorEmergencyLeaderResponse, CoordinatorEmergencyLeaderStatus,
    CoordinatorEmergencyWriteCredential, CoordinatorRecoveryReport, CoordinatorRecoveryResponse,
    CoordinatorRecoveryRole, CoordinatorRecoveryStage, CoordinatorRecoveryStatus, CoordinatorTerm,
    CoordinatorWriteCredential, CoordinatorWriteKind, NetworkId, NetworkMemberOnlineState,
    NetworkMemberPresence, NetworkRecord, NodeId, COORDINATOR_MAX_LEASE_DURATION_MS,
};
use fuckipv6_common::Identity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

const COORDINATOR_CANDIDATE_FILE_SCHEMA_VERSION: u16 = 3;
const COORDINATOR_CANDIDATE_FILE_SCHEMA_VERSION_V2: u16 = 2;
const COORDINATOR_CANDIDATE_FILE_SCHEMA_VERSION_V1: u16 = 1;
const COORDINATOR_RECOVERY_AUDIT_REPLAY_LIMIT: usize = 128;
pub(crate) const GOVERNANCE_FROZEN_ERROR: &str = "coordinator_candidate.error.governance_frozen";
static AUDIT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct ConfigUpdate<'a> {
    actor: &'a NodeId,
    expected_revision: u64,
    config: CoordinatorCandidateConfig,
    credential: Option<&'a CoordinatorWriteCredential>,
    network: &'a NetworkRecord,
    now_unix_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredCoordinatorCandidates {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    config: Option<CoordinatorCandidateConfig>,
    #[serde(default)]
    declarations: BTreeMap<NodeId, CoordinatorCandidateDeclaration>,
    /// Durable high-water mark. It is retained after lease expiry so a restart
    /// can never make an older term appear current again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    latest_term: Option<CoordinatorTerm>,
    /// The most recent election is retained in full so status readers can
    /// verify its proposal, votes and terminal outcome without trusting an
    /// in-memory quorum calculation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    latest_election: Option<CoordinatorElectionSession>,
    /// Durable recovery checkpoint for each node. Replay progress may advance
    /// between checkpoints. Recovery never makes a node writable or installs a term.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    recoveries: BTreeMap<NodeId, CoordinatorRecoveryStatus>,
    /// A bounded emergency lease issued only after the server observed every
    /// configured candidate offline. This is independent from `latest_term`
    /// and can never authorize a governance write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    emergency_leader: Option<CoordinatorEmergencyLeaderStatus>,
    /// Durable emergency epoch high-water mark. It is retained after renewal,
    /// expiry and revocation so a restart can never reuse emergency authority.
    #[serde(default)]
    emergency_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CoordinatorCandidateFile {
    schema_version: u16,
    #[serde(default)]
    networks: BTreeMap<NetworkId, StoredCoordinatorCandidates>,
    #[serde(default)]
    audit_log: AuditLog,
}

impl Default for CoordinatorCandidateFile {
    fn default() -> Self {
        Self {
            schema_version: COORDINATOR_CANDIDATE_FILE_SCHEMA_VERSION,
            networks: BTreeMap::new(),
            audit_log: AuditLog::default(),
        }
    }
}

impl CoordinatorCandidateFile {
    fn validate(&self) -> Result<()> {
        if !matches!(
            self.schema_version,
            COORDINATOR_CANDIDATE_FILE_SCHEMA_VERSION_V1
                | COORDINATOR_CANDIDATE_FILE_SCHEMA_VERSION_V2
                | COORDINATOR_CANDIDATE_FILE_SCHEMA_VERSION
        ) {
            bail!("coordinator_candidate.error.unsupported_schema");
        }
        for (network_id, stored) in &self.networks {
            if let Some(config) = &stored.config {
                config.validate_definition()?;
                if config.network_id != *network_id {
                    bail!("coordinator_candidate.error.network_mismatch");
                }
            }
            if let Some(term) = &stored.latest_term {
                term.validate_definition()?;
                if term.network_id != *network_id {
                    bail!("coordinator_candidate.error.term_network_mismatch");
                }
            }
            if let Some(election) = &stored.latest_election {
                election.validate_definition()?;
                if election.proposal.network_id != *network_id {
                    bail!("coordinator_candidate.error.election_network_mismatch");
                }
                if let Some(term) = &election.result_term {
                    term.validate_definition()?;
                    if term.network_id != *network_id {
                        bail!("coordinator_candidate.error.election_term_network_mismatch");
                    }
                }
            }
            if let Some(emergency) = &stored.emergency_leader {
                emergency.validate_definition()?;
                let config = stored
                    .config
                    .as_ref()
                    .context("coordinator_candidate.error.emergency_config_missing")?;
                if emergency.network_id != *network_id
                    || emergency.candidate_config_revision != config.revision
                    || emergency.emergency_epoch > stored.emergency_epoch
                {
                    bail!("coordinator_candidate.error.emergency_context_mismatch");
                }
                let configured = config
                    .candidates
                    .iter()
                    .map(|candidate| candidate.node_id.clone())
                    .collect::<std::collections::BTreeSet<_>>();
                let unavailable = emergency
                    .unavailable_candidates
                    .iter()
                    .cloned()
                    .collect::<std::collections::BTreeSet<_>>();
                if configured != unavailable || configured.contains(&emergency.leader) {
                    bail!("coordinator_candidate.error.emergency_proof_mismatch");
                }
            }
            if stored.emergency_leader.is_some() && stored.emergency_epoch == 0 {
                bail!("coordinator_candidate.error.emergency_epoch_missing");
            }
            for (node_id, declaration) in &stored.declarations {
                declaration.validate_definition()?;
                if declaration.network_id != *network_id || declaration.node_id != *node_id {
                    bail!("coordinator_candidate.error.declaration_identity_mismatch");
                }
                let config = stored
                    .config
                    .as_ref()
                    .context("coordinator_candidate.error.config_missing")?;
                if declaration.candidate_config_revision != config.revision {
                    bail!("coordinator_candidate.error.declaration_revision_mismatch");
                }
                if !config
                    .candidates
                    .iter()
                    .any(|candidate| candidate.node_id == *node_id)
                {
                    bail!("coordinator_candidate.error.declaration_not_candidate");
                }
            }
            let network_audit_sequence = self
                .audit_log
                .entries()
                .iter()
                .filter(|entry| entry.network_id.as_ref() == Some(network_id))
                .count() as u64;
            for (node_id, recovery) in &stored.recoveries {
                let term = stored
                    .latest_term
                    .as_ref()
                    .context("coordinator_candidate.error.recovery_term_missing")?;
                let config = stored
                    .config
                    .as_ref()
                    .context("coordinator_candidate.error.recovery_config_missing")?;
                let is_candidate = config
                    .candidates
                    .iter()
                    .any(|candidate| candidate.node_id == *node_id);
                recovery.validate_against_authority(network_id, term, config, is_candidate)?;
                if recovery.authoritative_audit_sequence > network_audit_sequence {
                    bail!("coordinator_candidate.error.recovery_audit_cursor_ahead");
                }
            }
        }
        Ok(())
    }
}

/// Durable, revision-checked candidate configuration and declaration ledger.
///
/// The network record is read and validated under the shared profile lock for
/// every mutation. Candidate configuration is accepted only from its verified
/// signer and must advance the current revision by exactly one. Declarations
/// are self-signed, bound to the current configuration revision, and can never
/// mutate candidate membership or appoint a Leader.
pub struct CoordinatorCandidateStore {
    path: PathBuf,
    network_record_path: PathBuf,
    process_lock: Mutex<()>,
    #[cfg(unix)]
    ledger_cache: Mutex<Option<(LedgerStamp, Arc<CoordinatorCandidateFile>)>>,
}

#[cfg(unix)]
#[derive(PartialEq, Eq)]
struct LedgerStamp {
    device: u64,
    inode: u64,
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

#[cfg(unix)]
impl From<std::fs::Metadata> for LedgerStamp {
    fn from(metadata: std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            len: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

/// Proof that the cross-process governance gate is held for one write.
///
/// Nested stores use this permit instead of trying to acquire the same gate
/// again. That keeps compound admission transactions atomic without creating a
/// self-deadlock between the join-request/invitation ledgers and the lifecycle
/// ledger.
pub(crate) struct GovernancePermit<'a> {
    _process_guard: MutexGuard<'a, ()>,
    _gate: File,
}

impl CoordinatorCandidateStore {
    pub fn new(path: impl Into<PathBuf>, network_record_path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let network_record_path = network_record_path.into();
        if path == network_record_path {
            bail!("coordinator candidate and network record paths must differ");
        }
        Ok(Self {
            path,
            network_record_path,
            process_lock: Mutex::new(()),
            #[cfg(unix)]
            ledger_cache: Mutex::new(None),
        })
    }

    /// Admit a new authoritative term. This is the persistence primitive used
    /// by the election/handoff protocol; it validates the term against the
    /// active candidate configuration and advances the durable high-water mark.
    pub fn install_term(
        &self,
        actor: &NodeId,
        term: CoordinatorTerm,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        let network_id = term.network_id.clone();
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let mut file = self.load_unlocked()?;
        let network = read_network_record(&self.network_record_path, &network_id)?;
        let revoked_emergency = file
            .networks
            .get(&network_id)
            .and_then(|stored| stored.emergency_leader.clone());

        let outcome = self.apply_term_install(&mut file, actor, term, &network, now_unix_ms);
        match outcome {
            Ok(status) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.term.install",
                    format!("network/{}/coordinator-term", network.network_id),
                    AuditOutcome::Succeeded,
                    now_unix_ms,
                    "coordinator term admitted",
                    term_audit_details(status.latest_term.as_ref()),
                )?;
                if let Some(lease) = revoked_emergency {
                    append_audit(
                        &mut file.audit_log,
                        actor,
                        &network.network_id,
                        "coordinator.emergency.leader.revoked",
                        format!("network/{}/coordinator-emergency", network.network_id),
                        AuditOutcome::Succeeded,
                        now_unix_ms,
                        "emergency runtime Leader revoked after authoritative term handoff",
                        BTreeMap::from([
                            (
                                "reason_code".into(),
                                "coordinator.emergency.reason.successor_term_installed".into(),
                            ),
                            ("emergency_epoch".into(), lease.emergency_epoch.to_string()),
                            ("leader".into(), lease.leader.to_string()),
                            (
                                "successor_term".into(),
                                status
                                    .latest_term
                                    .as_ref()
                                    .map(|term| term.term.to_string())
                                    .unwrap_or_default(),
                            ),
                            (
                                "successor_leader".into(),
                                status
                                    .latest_term
                                    .as_ref()
                                    .map(|term| term.leader.to_string())
                                    .unwrap_or_default(),
                            ),
                            (
                                "successor_fencing_token".into(),
                                status
                                    .latest_term
                                    .as_ref()
                                    .map(|term| term.fencing_token.0.to_string())
                                    .unwrap_or_default(),
                            ),
                        ]),
                    )?;
                }
                self.persist(file)?;
                Ok(status)
            }
            Err(error) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.term.install.rejected",
                    format!("network/{}/coordinator-term", network.network_id),
                    audit_outcome_for_error(&error),
                    now_unix_ms,
                    "coordinator term rejected",
                    BTreeMap::from([("error".into(), error.to_string())]),
                )?;
                self.persist(file)?;
                Err(error)
            }
        }
    }

    /// Persist a candidate-signed proposal and open its voting window. The
    /// proposal is validated against the current configuration, health
    /// declarations and durable term high-water mark before any vote is
    /// accepted.
    pub fn propose_election(
        &self,
        actor: &NodeId,
        proposal: CoordinatorElectionProposal,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        let network_id = proposal.network_id.clone();
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let mut file = self.load_unlocked()?;
        let network = read_network_record(&self.network_record_path, &network_id)?;

        let outcome =
            self.apply_election_proposal(&mut file, actor, proposal, &network, now_unix_ms);
        match outcome {
            Ok(status) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.election.started",
                    format!("network/{}/coordinator-election", network.network_id),
                    AuditOutcome::Succeeded,
                    now_unix_ms,
                    "coordinator election proposal accepted",
                    election_audit_details(status.latest_election.as_ref()),
                )?;
                self.persist(file)?;
                Ok(status)
            }
            Err(error) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.election.started",
                    format!("network/{}/coordinator-election", network.network_id),
                    audit_outcome_for_error(&error),
                    now_unix_ms,
                    "coordinator election proposal rejected",
                    BTreeMap::from([("error".into(), error.to_string())]),
                )?;
                self.persist(file)?;
                Err(error)
            }
        }
    }

    /// Record one independently signed election vote. When the strict-majority
    /// threshold is reached, the committed term and fencing token are installed
    /// in the same file-locked transaction as the deciding vote.
    pub fn record_election_vote(
        &self,
        actor: &NodeId,
        proposal_id: &ContentHash,
        vote: CoordinatorElectionVote,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        let network_id = vote.network_id.clone();
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let mut file = self.load_unlocked()?;
        let network = read_network_record(&self.network_record_path, &network_id)?;

        let outcome =
            self.apply_election_vote(&mut file, actor, proposal_id, vote, &network, now_unix_ms);
        match outcome {
            Ok((status, committed)) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.election.vote.accepted",
                    format!(
                        "network/{}/coordinator-election/{proposal_id:?}",
                        network.network_id
                    ),
                    AuditOutcome::Succeeded,
                    now_unix_ms,
                    "coordinator election vote accepted",
                    election_audit_details(status.latest_election.as_ref()),
                )?;
                if committed {
                    append_audit(
                        &mut file.audit_log,
                        actor,
                        &network.network_id,
                        "coordinator.election.committed",
                        format!("network/{}/coordinator-term", network.network_id),
                        AuditOutcome::Succeeded,
                        now_unix_ms,
                        "coordinator election reached a strict majority",
                        election_audit_details(status.latest_election.as_ref()),
                    )?;
                }
                self.persist(file)?;
                Ok(status)
            }
            Err(error) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.election.vote.rejected",
                    format!(
                        "network/{}/coordinator-election/{proposal_id:?}",
                        network.network_id
                    ),
                    audit_outcome_for_error(&error),
                    now_unix_ms,
                    "coordinator election vote rejected",
                    BTreeMap::from([("error".into(), error.to_string())]),
                )?;
                self.persist(file)?;
                Err(error)
            }
        }
    }

    /// Mark an expired election as timed out. Any participant may drive the
    /// transition, but ordinary network members cannot mutate election state.
    pub fn timeout_election(
        &self,
        actor: &NodeId,
        network_id: &NetworkId,
        proposal_id: &ContentHash,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let mut file = self.load_unlocked()?;
        let network = read_network_record(&self.network_record_path, network_id)?;

        let outcome =
            self.apply_election_timeout(&mut file, actor, proposal_id, &network, now_unix_ms);
        match outcome {
            Ok((status, newly_timed_out)) => {
                if !newly_timed_out {
                    return Ok(status);
                }
                let details = election_audit_details(status.latest_election.as_ref());
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.election.timed_out",
                    format!(
                        "network/{}/coordinator-election/{proposal_id:?}",
                        network.network_id
                    ),
                    AuditOutcome::Succeeded,
                    now_unix_ms,
                    "coordinator election timed out",
                    details.clone(),
                )?;
                let no_majority = status.latest_election.as_ref().is_some_and(|election| {
                    election.votes.len() < election.proposal.majority_threshold()
                });
                if no_majority {
                    append_audit(
                        &mut file.audit_log,
                        actor,
                        &network.network_id,
                        "coordinator.election.no_majority",
                        format!(
                            "network/{}/coordinator-election/{proposal_id:?}",
                            network.network_id
                        ),
                        AuditOutcome::Succeeded,
                        now_unix_ms,
                        "coordinator election timed out without a strict majority",
                        details,
                    )?;
                }
                self.persist(file)?;
                Ok(status)
            }
            Err(error) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.election.timed_out",
                    format!(
                        "network/{}/coordinator-election/{proposal_id:?}",
                        network.network_id
                    ),
                    audit_outcome_for_error(&error),
                    now_unix_ms,
                    "coordinator election timeout rejected",
                    BTreeMap::from([("error".into(), error.to_string())]),
                )?;
                self.persist(file)?;
                Err(error)
            }
        }
    }

    /// Renew the current Leader lease without changing term or fencing token.
    /// Expired or clock-skewed authority remains read-only and the refusal is
    /// appended to the durable audit chain.
    pub fn renew_term_lease(
        &self,
        actor: &NodeId,
        credential: &CoordinatorWriteCredential,
        new_expires_at_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        let network_id = credential.network_id.clone();
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let mut file = self.load_unlocked()?;
        let network = read_network_record(&self.network_record_path, &network_id)?;

        let outcome = self.apply_term_renewal(
            &mut file,
            actor,
            credential,
            new_expires_at_unix_ms,
            &network,
            now_unix_ms,
        );
        match outcome {
            Ok(status) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.term.lease.renew",
                    format!("network/{}/coordinator-term", network.network_id),
                    AuditOutcome::Succeeded,
                    now_unix_ms,
                    "coordinator term lease renewed",
                    term_audit_details(status.latest_term.as_ref()),
                )?;
                self.persist(file)?;
                Ok(status)
            }
            Err(error) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.term.lease.renew.rejected",
                    format!("network/{}/coordinator-term", network.network_id),
                    audit_outcome_for_error(&error),
                    now_unix_ms,
                    "coordinator term lease renewal rejected",
                    BTreeMap::from([
                        ("error".into(), error.to_string()),
                        ("term".into(), credential.term.to_string()),
                        (
                            "fencing_token".into(),
                            credential.fencing_token.0.to_string(),
                        ),
                    ]),
                )?;
                self.persist(file)?;
                Err(error)
            }
        }
    }

    /// Issue or idempotently observe the bounded emergency runtime authority.
    /// `online_members` must come from the Coordinator's authenticated session
    /// snapshot and is never accepted from a client message.
    pub fn issue_emergency_leader(
        &self,
        actor: &NodeId,
        network_id: &NetworkId,
        online_members: &[NodeId],
        now_unix_ms: u64,
    ) -> Result<CoordinatorEmergencyLeaderResponse> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let mut file = self.load_unlocked()?;
        let network = read_network_record(&self.network_record_path, network_id)?;

        let outcome =
            self.apply_emergency_issue(&mut file, actor, &network, online_members, now_unix_ms);
        match outcome {
            Ok((response, changed)) => {
                if changed {
                    append_audit(
                        &mut file.audit_log,
                        actor,
                        &network.network_id,
                        "coordinator.emergency.leader.issued",
                        format!("network/{}/coordinator-emergency", network.network_id),
                        AuditOutcome::Succeeded,
                        now_unix_ms,
                        "bounded emergency runtime Leader issued",
                        emergency_audit_details(response.status.emergency_leader.as_ref()),
                    )?;
                    self.persist(file)?;
                }
                Ok(response)
            }
            Err(error) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.emergency.leader.issue.rejected",
                    format!("network/{}/coordinator-emergency", network.network_id),
                    audit_outcome_for_error(&error),
                    now_unix_ms,
                    "emergency runtime Leader issuance rejected",
                    BTreeMap::from([("error".into(), error.to_string())]),
                )?;
                self.persist(file)?;
                Err(error)
            }
        }
    }

    /// Renew one live emergency lease. Candidate recovery or Leader disconnect
    /// revokes the lease in the same file-locked transaction as the rejection.
    pub fn renew_emergency_leader(
        &self,
        actor: &NodeId,
        credential: &CoordinatorEmergencyWriteCredential,
        network_id: &NetworkId,
        online_members: &[NodeId],
        now_unix_ms: u64,
    ) -> Result<CoordinatorEmergencyLeaderResponse> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let mut file = self.load_unlocked()?;
        let network = read_network_record(&self.network_record_path, network_id)?;

        let outcome = self.apply_emergency_renew(
            &mut file,
            actor,
            credential,
            &network,
            online_members,
            now_unix_ms,
        );
        match outcome {
            Ok(response) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.emergency.leader.renewed",
                    format!("network/{}/coordinator-emergency", network.network_id),
                    AuditOutcome::Succeeded,
                    now_unix_ms,
                    "bounded emergency runtime Leader renewed",
                    emergency_audit_details(response.status.emergency_leader.as_ref()),
                )?;
                self.persist(file)?;
                Ok(response)
            }
            Err(error) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.emergency.leader.renew.rejected",
                    format!("network/{}/coordinator-emergency", network.network_id),
                    audit_outcome_for_error(&error),
                    now_unix_ms,
                    "emergency runtime Leader renewal rejected",
                    BTreeMap::from([
                        ("error".into(), error.to_string()),
                        (
                            "emergency_epoch".into(),
                            credential.emergency_epoch.to_string(),
                        ),
                        (
                            "candidate_config_revision".into(),
                            credential.candidate_config_revision.to_string(),
                        ),
                    ]),
                )?;
                if file
                    .networks
                    .get(network_id)
                    .is_some_and(|stored| stored.emergency_leader.is_none())
                    && error
                        .to_string()
                        .contains("domain.coordinator_emergency_candidate_online")
                {
                    append_audit(
                        &mut file.audit_log,
                        actor,
                        &network.network_id,
                        "coordinator.emergency.leader.revoked",
                        format!("network/{}/coordinator-emergency", network.network_id),
                        AuditOutcome::Succeeded,
                        now_unix_ms,
                        "emergency runtime Leader revoked after candidate recovery",
                        BTreeMap::from([
                            (
                                "reason_code".into(),
                                "coordinator.emergency.reason.candidate_recovered".into(),
                            ),
                            (
                                "emergency_epoch".into(),
                                credential.emergency_epoch.to_string(),
                            ),
                        ]),
                    )?;
                }
                self.persist(file)?;
                Err(error)
            }
        }
    }

    /// Revoke emergency authority without changing the durable epoch. This is
    /// safe to call from the presence reconciler or an authenticated operator.
    pub fn revoke_emergency_leader(
        &self,
        actor: &NodeId,
        network_id: &NetworkId,
        reason_code: &str,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let mut file = self.load_unlocked()?;
        let network = read_network_record(&self.network_record_path, network_id)?;
        if !network.members.contains(actor) {
            bail!("coordinator_candidate.error.permission_denied");
        }

        let stored = file.networks.get_mut(network_id);
        let lease = stored
            .as_ref()
            .and_then(|stored| stored.emergency_leader.as_ref())
            .cloned();
        if let Some(lease) = lease {
            stored
                .expect("lease requires stored state")
                .emergency_leader = None;
            append_audit(
                &mut file.audit_log,
                actor,
                &network.network_id,
                "coordinator.emergency.leader.revoked",
                format!("network/{}/coordinator-emergency", network.network_id),
                AuditOutcome::Succeeded,
                now_unix_ms,
                "bounded emergency runtime Leader revoked",
                BTreeMap::from([
                    ("reason_code".into(), reason_code.into()),
                    ("emergency_epoch".into(), lease.emergency_epoch.to_string()),
                    ("leader".into(), lease.leader.to_string()),
                ]),
            )?;
            let status = status_from_file(&network, file.networks.get(network_id), now_unix_ms);
            self.persist(file)?;
            return status;
        }
        status_from_file(&network, file.networks.get(network_id), now_unix_ms)
    }

    /// Reject and audit a long-lived governance mutation while an emergency
    /// runtime lease is active. The actor is already authenticated by the
    /// signaling layer; this gate deliberately does not require current
    /// membership because invitation redemption is a governance write by an
    /// invitee who is not yet a member. The caller must invoke this before
    /// touching a governance store; the candidate-store write path applies the
    /// same rule atomically under its own file lock.
    pub fn reject_emergency_governance_write(
        &self,
        actor: &NodeId,
        network_id: &NetworkId,
        action: &str,
        now_unix_ms: u64,
    ) -> Result<bool> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let mut file = self.load_unlocked()?;
        let lease = file
            .networks
            .get_mut(network_id)
            .and_then(|stored| stored.emergency_leader.as_mut());
        let Some(lease) = lease else {
            return Ok(false);
        };
        lease.refresh_at(now_unix_ms)?;
        if !lease.is_active() {
            return Ok(false);
        }

        append_emergency_governance_rejected(
            &mut file.audit_log,
            actor,
            network_id,
            action,
            lease,
            now_unix_ms,
        )?;
        self.persist(file)?;
        Ok(true)
    }

    /// Central write gate for callers that already have a governance payload.
    /// Rejections are durably audited; the caller must not mutate its store when
    /// this method returns an error.
    pub fn authorize_governance_write(
        &self,
        actor: &NodeId,
        credential: &CoordinatorWriteCredential,
        write: CoordinatorWriteKind,
        now_unix_ms: u64,
    ) -> Result<CoordinatorTerm> {
        let network_id = credential.network_id.clone();
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let mut file = self.load_unlocked()?;
        let network = read_network_record(&self.network_record_path, &network_id)?;
        let stored = file.networks.get(&network_id);
        let result = stored
            .and_then(|stored| stored.latest_term.as_ref())
            .context("coordinator_term.error.missing")
            .and_then(|term| {
                term.authorize_write(actor, credential, write, now_unix_ms)?;
                Ok(term.clone())
            });
        if let Err(error) = &result {
            append_audit(
                &mut file.audit_log,
                actor,
                &network.network_id,
                "coordinator.term.write.rejected",
                format!("network/{}/coordinator-term", network.network_id),
                audit_outcome_for_error(error),
                now_unix_ms,
                "coordinator governance write rejected",
                BTreeMap::from([
                    ("error".into(), error.to_string()),
                    ("term".into(), credential.term.to_string()),
                    (
                        "fencing_token".into(),
                        credential.fencing_token.0.to_string(),
                    ),
                    ("write".into(), format!("{write:?}")),
                ]),
            )?;
            self.persist(file)?;
        }
        result
    }

    /// Validate a rejoining node against the current authoritative snapshot and
    /// return a bounded audit replay. A stale term or snapshot is admitted only
    /// into `ReadOnly`; matching cursors produce `Rejoined`, which is still not
    /// a governance credential.
    pub fn recover(
        &self,
        actor: &NodeId,
        report: CoordinatorRecoveryReport,
        now_unix_ms: u64,
    ) -> Result<CoordinatorRecoveryResponse> {
        let network_id = report.network_id.clone();
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let network = read_network_record(&self.network_record_path, &network_id)?;
        let mut file = self.load_cached_unlocked()?;
        let audit_sequence_before = network_audit_sequence(&file, &network_id);

        // A network whose authority has not been installed yet has nothing to
        // validate against. Rejecting recovery here would leave every freshly
        // created network permanently offline because the election handoff that
        // installs the first term is a later step. Report a fail-closed
        // projection instead: governance stays read-only, while health checks
        // and the existing data plane keep working. This mirrors the documented
        // recovery contract and never grants write authority.
        if file
            .networks
            .get(&network_id)
            .and_then(|stored| stored.latest_term.as_ref())
            .is_none()
        {
            report.validate_definition()?;
            if !network.members.contains(actor) {
                bail!("coordinator_candidate.error.permission_denied");
            }
            let recovery = CoordinatorRecoveryStatus {
                network_id: network_id.clone(),
                stage: CoordinatorRecoveryStage::ReadOnly,
                role: CoordinatorRecoveryRole::Member,
                governance_writable: false,
                health_checks_allowed: true,
                data_plane_allowed: true,
                authoritative_term: 0,
                authoritative_fencing_token: fuckipv6_common::domain::FencingToken(0),
                authoritative_leader: network.owner.clone(),
                authoritative_candidate_config_revision: 0,
                authoritative_audit_sequence: audit_sequence_before,
                reason_code: "coordinator.recovery.bootstrap_pending".into(),
            };
            let status = status_from_file(&network, file.networks.get(&network_id), now_unix_ms)?;
            // Bootstrap projections cannot be stored as recovery records: those
            // records require an installed term. Audit the first observation per
            // actor, including across restarts, without rewriting on every poll.
            let already_audited = file.audit_log.entries().iter().rev().any(|entry| {
                entry.action == "coordinator.recovery.bootstrap_pending"
                    && entry.network_id.as_ref() == Some(&network_id)
                    && entry.actor == *actor
            });
            if !already_audited {
                append_audit(
                    &mut Arc::make_mut(&mut file).audit_log,
                    actor,
                    &network_id,
                    "coordinator.recovery.bootstrap_pending",
                    format!("network/{network_id}/recovery/{actor}"),
                    AuditOutcome::Succeeded,
                    now_unix_ms,
                    "network has no authoritative term yet; recovery stays read-only and the data plane is allowed",
                    recovery_audit_details(
                        actor,
                        &report,
                        Some(CoordinatorRecoveryStage::ReadOnly),
                        None,
                    ),
                )?;
                self.persist(file)?;
            }
            return Ok(CoordinatorRecoveryResponse {
                status,
                recovery,
                audit_entries: Vec::new(),
            });
        }

        let current = (|| -> Result<(CoordinatorTerm, CoordinatorCandidateConfig)> {
            report.validate_definition()?;
            if !network.members.contains(actor) {
                bail!("coordinator_candidate.error.permission_denied");
            }
            let stored = file
                .networks
                .get(&network_id)
                .context("coordinator_term.error.missing")?;
            let term = stored
                .latest_term
                .as_ref()
                .context("coordinator_term.error.missing")?
                .clone();
            let config = stored
                .config
                .as_ref()
                .context("coordinator_term.error.config_missing")?
                .clone();
            config.validate_against_network(&network)?;
            term.validate_against_candidate_config(&config)?;
            if report.observed_audit_sequence > audit_sequence_before {
                bail!("coordinator_recovery.error.audit_cursor_ahead");
            }
            match report.observed_term {
                Some(observed_term) if observed_term > term.term => {
                    bail!("coordinator_term.error.not_installed");
                }
                Some(observed_term)
                    if observed_term == term.term
                        && (report.observed_fencing_token != Some(term.fencing_token)
                            || report.observed_leader.as_ref() != Some(&term.leader)) =>
                {
                    bail!("coordinator_term.error.conflict");
                }
                _ => {}
            }
            if report
                .observed_candidate_config_revision
                .is_some_and(|revision| revision > config.revision)
            {
                bail!("coordinator_candidate.error.revision_rollback");
            }
            Ok((term, config))
        })();
        let (term, config) = match current {
            Ok(current) => current,
            Err(error) => {
                append_audit(
                    &mut Arc::make_mut(&mut file).audit_log,
                    actor,
                    &network_id,
                    "coordinator.recovery.rejected",
                    format!("network/{network_id}/recovery/{actor}"),
                    audit_outcome_for_error(&error),
                    now_unix_ms,
                    "coordinator recovery validation rejected",
                    recovery_audit_details(actor, &report, None, None),
                )?;
                self.persist(file)?;
                return Err(error);
            }
        };

        let snapshot_current = report.observed_term == Some(term.term)
            && report.observed_fencing_token == Some(term.fencing_token)
            && report.observed_leader.as_ref() == Some(&term.leader)
            && report.observed_candidate_config_revision == Some(config.revision);
        let audit_current = report.observed_audit_sequence == audit_sequence_before;
        let role = if config
            .candidates
            .iter()
            .any(|candidate| candidate.node_id == *actor)
        {
            CoordinatorRecoveryRole::Candidate
        } else {
            CoordinatorRecoveryRole::Member
        };
        let old_leader = report
            .observed_term
            .is_some_and(|observed| observed < term.term)
            && report.observed_leader.as_ref() == Some(actor);
        let (stage, reason_code) = if !snapshot_current {
            (
                CoordinatorRecoveryStage::ReadOnly,
                if old_leader {
                    "coordinator.recovery.stale_old_leader"
                } else {
                    "coordinator.recovery.snapshot_behind"
                },
            )
        } else if !audit_current {
            (
                CoordinatorRecoveryStage::CatchingUp,
                "coordinator.recovery.audit_behind",
            )
        } else {
            (
                CoordinatorRecoveryStage::Rejoined,
                if role == CoordinatorRecoveryRole::Candidate {
                    "coordinator.recovery.rejoined_candidate"
                } else {
                    "coordinator.recovery.rejoined_member"
                },
            )
        };

        let recovery_before_audit = CoordinatorRecoveryStatus {
            network_id: network_id.clone(),
            stage,
            role,
            governance_writable: false,
            health_checks_allowed: true,
            data_plane_allowed: true,
            authoritative_term: term.term,
            authoritative_fencing_token: term.fencing_token,
            authoritative_leader: term.leader.clone(),
            authoritative_candidate_config_revision: config.revision,
            authoritative_audit_sequence: audit_sequence_before,
            reason_code: reason_code.into(),
        };
        let previous = file
            .networks
            .get(&network_id)
            .and_then(|stored| stored.recoveries.get(actor));
        let audit_changed = previous.is_none_or(|previous| {
            let mut previous = previous.clone();
            previous.authoritative_audit_sequence = audit_sequence_before;
            // Catching up and rejoining both validated the same snapshot.
            // Auditing replay progress would generate more work for every peer.
            if previous.stage != CoordinatorRecoveryStage::ReadOnly
                && stage != CoordinatorRecoveryStage::ReadOnly
            {
                previous.stage = stage;
                previous
                    .reason_code
                    .clone_from(&recovery_before_audit.reason_code);
            }
            previous != recovery_before_audit
        });
        if audit_changed {
            append_audit(
                &mut Arc::make_mut(&mut file).audit_log,
                actor,
                &network_id,
                if old_leader {
                    "coordinator.recovery.old_leader"
                } else {
                    "coordinator.recovery.validated"
                },
                format!("network/{network_id}/recovery/{actor}"),
                AuditOutcome::Succeeded,
                now_unix_ms,
                "coordinator recovery validated without restoring governance write authority",
                recovery_audit_details(actor, &report, Some(stage), Some(&term)),
            )?;
        }

        let audit_sequence_after = network_audit_sequence(&file, &network_id);
        let replay_start = usize::try_from(report.observed_audit_sequence)
            .context("coordinator_recovery.error.audit_cursor_overflow")?
            .min(audit_sequence_after as usize);
        let audit_entries = network_audit_entries(&file, &network_id)
            .skip(replay_start)
            .take(COORDINATOR_RECOVERY_AUDIT_REPLAY_LIMIT)
            .cloned()
            .collect::<Vec<_>>();
        let recovered_through = report
            .observed_audit_sequence
            .saturating_add(audit_entries.len() as u64);
        let mut recovery = recovery_before_audit;
        recovery.authoritative_audit_sequence = recovered_through;
        let stored = file.networks.get(&network_id);
        let status = status_from_file(&network, stored, now_unix_ms)?;
        let first_rejoined = recovery.stage == CoordinatorRecoveryStage::Rejoined
            && stored
                .and_then(|stored| stored.recoveries.get(actor))
                .is_some_and(|previous| previous.stage != CoordinatorRecoveryStage::Rejoined);
        // Every reply advances its own bounded cursor. Updating a checkpoint
        // for each page would rewrite the entire ledger while a node catches up.
        if audit_changed || first_rejoined {
            Arc::make_mut(&mut file)
                .networks
                .entry(network_id)
                .or_default()
                .recoveries
                .insert(actor.clone(), recovery.clone());
            self.persist(file)?;
        }
        Ok(CoordinatorRecoveryResponse {
            status,
            recovery,
            audit_entries,
        })
    }

    pub fn update_config(
        &self,
        actor: &NodeId,
        expected_revision: u64,
        config: CoordinatorCandidateConfig,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        self.ensure_parent()?;
        let _governance_gate = lock_governance_gate(&self.path)?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let mut file = self.load_unlocked()?;
        let network = read_network_record(&self.network_record_path, &config.network_id)?;

        let outcome = self.apply_config_update(
            &mut file,
            ConfigUpdate {
                actor,
                expected_revision,
                config,
                credential: None,
                network: &network,
                now_unix_ms,
            },
        );
        match outcome {
            Ok(status) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.candidate.config.update",
                    format!("network/{}/coordinator-candidates", network.network_id),
                    AuditOutcome::Succeeded,
                    now_unix_ms,
                    "coordinator candidate configuration updated",
                    BTreeMap::from([
                        (
                            "revision".into(),
                            status
                                .config
                                .as_ref()
                                .map(|config| config.revision.to_string())
                                .unwrap_or_else(|| "0".into()),
                        ),
                        ("expected_revision".into(), expected_revision.to_string()),
                    ]),
                )?;
                self.persist(file)?;
                Ok(status)
            }
            Err(error) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.candidate.config.update",
                    format!("network/{}/coordinator-candidates", network.network_id),
                    audit_outcome_for_error(&error),
                    now_unix_ms,
                    "coordinator candidate configuration rejected",
                    BTreeMap::from([
                        ("expected_revision".into(), expected_revision.to_string()),
                        ("error".into(), error.to_string()),
                    ]),
                )?;
                self.persist(file)?;
                Err(error)
            }
        }
    }

    /// Post-election candidate configuration write. Unlike the bootstrap path,
    /// this method requires an authoritative term and fencing token.
    pub fn update_config_authorized(
        &self,
        actor: &NodeId,
        expected_revision: u64,
        config: CoordinatorCandidateConfig,
        credential: &CoordinatorWriteCredential,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let mut file = self.load_unlocked()?;
        let network = read_network_record(&self.network_record_path, &config.network_id)?;

        let outcome = self.apply_config_update(
            &mut file,
            ConfigUpdate {
                actor,
                expected_revision,
                config,
                credential: Some(credential),
                network: &network,
                now_unix_ms,
            },
        );
        match outcome {
            Ok(status) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.candidate.config.update.authorized",
                    format!("network/{}/coordinator-candidates", network.network_id),
                    AuditOutcome::Succeeded,
                    now_unix_ms,
                    "coordinator candidate configuration updated under term authority",
                    BTreeMap::from([
                        (
                            "revision".into(),
                            status
                                .config
                                .as_ref()
                                .map(|config| config.revision.to_string())
                                .unwrap_or_else(|| "0".into()),
                        ),
                        ("expected_revision".into(), expected_revision.to_string()),
                        ("term".into(), credential.term.to_string()),
                        (
                            "fencing_token".into(),
                            credential.fencing_token.0.to_string(),
                        ),
                    ]),
                )?;
                self.persist(file)?;
                Ok(status)
            }
            Err(error) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.candidate.config.update.authorized",
                    format!("network/{}/coordinator-candidates", network.network_id),
                    audit_outcome_for_error(&error),
                    now_unix_ms,
                    "coordinator candidate configuration update rejected",
                    BTreeMap::from([
                        ("expected_revision".into(), expected_revision.to_string()),
                        ("term".into(), credential.term.to_string()),
                        (
                            "fencing_token".into(),
                            credential.fencing_token.0.to_string(),
                        ),
                        ("error".into(), error.to_string()),
                    ]),
                )?;
                self.persist(file)?;
                Err(error)
            }
        }
    }

    pub fn publish_declaration(
        &self,
        actor: &NodeId,
        declaration: CoordinatorCandidateDeclaration,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        let network_id = declaration.network_id.clone();
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        self.ensure_parent()?;
        let _governance_gate = lock_governance_gate(&self.path)?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let file = self.load_unlocked()?;
        let network = read_network_record(&self.network_record_path, &network_id)?;

        self.publish_declaration_locked(file, actor, declaration, &network, now_unix_ms)
    }

    /// Renew only an existing local declaration. Checking the latest willingness
    /// and publishing under the same lock prevents overwriting a manual refusal.
    pub fn renew_local_declaration_if_due(
        &self,
        identity: &Identity,
        network_id: &NetworkId,
        now_unix_ms: u64,
    ) -> Result<bool> {
        let actor = NodeId::from_public_key(&identity.public_key());
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        self.ensure_parent()?;
        let _governance_gate = lock_governance_gate(&self.path)?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let file = self.load_cached_unlocked()?;
        let network = read_network_record(&self.network_record_path, network_id)?;
        let Some(stored) = file.networks.get(network_id) else {
            return Ok(false);
        };
        let Some(config) = &stored.config else {
            return Ok(false);
        };
        let Some(previous) = stored.declarations.get(&actor) else {
            return Ok(false);
        };
        if !network.members.contains(&actor)
            || !config.is_effective_at(now_unix_ms)
            || !config
                .candidates
                .iter()
                .any(|candidate| candidate.node_id == actor)
            || previous.candidate_config_revision != config.revision
            || previous.willingness != CoordinatorCandidateWillingness::Willing
        {
            return Ok(false);
        }
        let validity_ms = previous.expires_at_unix_ms - previous.observed_at_unix_ms;
        if now_unix_ms
            < previous
                .observed_at_unix_ms
                .saturating_add((validity_ms / 3).max(1))
        {
            return Ok(false);
        }
        let expires_at_unix_ms = now_unix_ms
            .checked_add(validity_ms)
            .context("coordinator_candidate.error.declaration_expiry_overflow")?;
        let declaration = CoordinatorCandidateDeclaration::signed(
            network_id.clone(),
            config.revision,
            previous.public_reachability.clone(),
            previous.resources.clone(),
            previous.willingness,
            now_unix_ms,
            expires_at_unix_ms,
            identity,
        )?;
        let file = self.take_ledger_for_write(file)?;
        self.publish_declaration_locked(file, &actor, declaration, &network, now_unix_ms)?;
        Ok(true)
    }

    fn publish_declaration_locked(
        &self,
        mut file: CoordinatorCandidateFile,
        actor: &NodeId,
        declaration: CoordinatorCandidateDeclaration,
        network: &NetworkRecord,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        match self.apply_declaration(&mut file, actor, declaration, network, now_unix_ms) {
            Ok(status) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.candidate.declaration.publish",
                    format!("network/{}/candidate/{}", network.network_id, actor),
                    AuditOutcome::Succeeded,
                    now_unix_ms,
                    "coordinator candidate declaration published",
                    BTreeMap::from([(
                        "config_revision".into(),
                        status
                            .config
                            .as_ref()
                            .map(|config| config.revision.to_string())
                            .unwrap_or_else(|| "0".into()),
                    )]),
                )?;
                self.persist(file)?;
                Ok(status)
            }
            Err(error) => {
                append_audit(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "coordinator.candidate.declaration.publish",
                    format!("network/{}/candidate/{}", network.network_id, actor),
                    audit_outcome_for_error(&error),
                    now_unix_ms,
                    "coordinator candidate declaration rejected",
                    BTreeMap::from([("error".into(), error.to_string())]),
                )?;
                self.persist(file)?;
                Err(error)
            }
        }
    }

    pub fn status(
        &self,
        actor: &NodeId,
        network_id: &NetworkId,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let network = read_network_record(&self.network_record_path, network_id)?;
        if !network.members.contains(actor) {
            bail!("coordinator_candidate.error.permission_denied");
        }
        let file = self.load_cached_unlocked()?;
        status_from_file(&network, file.networks.get(network_id), now_unix_ms)
    }

    /// Authoritative write gate for governance operations.
    ///
    /// This deliberately does not require the caller to be a member: invitation
    /// redemption and other admission bridges must execute the same freeze
    /// check before they add the caller to the roster. A missing candidate file
    /// is treated as `NoCandidatesConfigured`, so callers fail closed whenever
    /// candidate governance is attached.
    pub fn ensure_governance_allowed(
        &self,
        network_id: &NetworkId,
        now_unix_ms: u64,
    ) -> Result<()> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        self.ensure_parent()?;
        let _governance_gate = lock_governance_gate(&self.path)?;
        self.ensure_governance_allowed_locked(network_id, now_unix_ms)
    }

    /// Run one governance write while excluding candidate configuration and
    /// declaration changes.
    ///
    /// The candidate state is re-read after taking the gate and the gate stays
    /// held until `write` returns. Candidate updates therefore cannot turn an
    /// allowed check into a frozen write (or vice versa).
    pub(crate) fn with_governance_allowed<T>(
        &self,
        network_id: &NetworkId,
        now_unix_ms: u64,
        write: impl FnOnce(&GovernancePermit<'_>) -> Result<T>,
    ) -> Result<T> {
        let process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        self.ensure_parent()?;
        let gate = lock_governance_gate(&self.path)?;
        self.ensure_governance_allowed_locked(network_id, now_unix_ms)?;
        let permit = GovernancePermit {
            _process_guard: process_guard,
            _gate: gate,
        };
        write(&permit)
    }

    fn ensure_governance_allowed_locked(
        &self,
        network_id: &NetworkId,
        now_unix_ms: u64,
    ) -> Result<()> {
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let file = self.load_cached_unlocked()?;
        let network = read_network_record(&self.network_record_path, network_id)?;
        let status = status_from_file(&network, file.networks.get(network_id), now_unix_ms)?;
        if status.emergency != fuckipv6_common::domain::CoordinatorEmergencyState::None {
            tracing::warn!(
                %network_id,
                emergency = ?status.emergency,
                "Coordinator candidate state has frozen governance writes"
            );
            bail!(GOVERNANCE_FROZEN_ERROR);
        }
        Ok(())
    }

    pub(crate) fn notification_recipients(&self, network_id: &NetworkId) -> Result<Vec<NodeId>> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        let network = read_network_record(&self.network_record_path, network_id)?;
        Ok(network.members)
    }

    /// Intersect the session-derived presence snapshot with the authoritative
    /// network roster. A missing session is offline, and a session for a node
    /// outside this network can never justify emergency authority.
    pub(crate) fn emergency_online_members(
        &self,
        network_id: &NetworkId,
        presence: &BTreeMap<NodeId, NetworkMemberPresence>,
    ) -> Result<Vec<NodeId>> {
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        let network = read_network_record(&self.network_record_path, network_id)?;
        Ok(emergency_online_members_for_network(&network, presence))
    }

    /// Reconcile every persisted emergency lease against one authenticated
    /// presence snapshot. Only leases whose authority has become invalid are
    /// removed, so an idle ticker does not create repeated audit records.
    pub(crate) fn reconcile_emergency_leases(
        &self,
        presence: &BTreeMap<NodeId, NetworkMemberPresence>,
        now_unix_ms: u64,
    ) -> Result<Vec<NetworkId>> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let leased_networks = self
            .load_cached_unlocked()?
            .networks
            .iter()
            .filter(|(_, stored)| stored.emergency_leader.is_some())
            .map(|(network_id, _)| network_id.clone())
            .collect::<Vec<_>>();
        if leased_networks.is_empty() {
            return Ok(Vec::new());
        }
        let mut file = self.load_unlocked()?;
        let mut changed = Vec::new();

        for network_id in leased_networks {
            let network = read_network_record(&self.network_record_path, &network_id)?;
            let online_members = emergency_online_members_for_network(&network, presence);
            let stored = file
                .networks
                .get_mut(&network_id)
                .expect("leased network must remain in candidate file");
            let lease = stored
                .emergency_leader
                .as_ref()
                .expect("leased network must retain emergency lease")
                .clone();
            let mut refreshed = lease.clone();
            refreshed.refresh_at(now_unix_ms)?;

            let config = stored.config.as_ref();
            let candidate_recovered = config.is_some_and(|config| {
                config
                    .candidates
                    .iter()
                    .any(|candidate| online_members.contains(&candidate.node_id))
            });
            let leader_offline =
                !network.members.contains(&lease.leader) || !online_members.contains(&lease.leader);
            let config_unavailable =
                config.is_none_or(|config| !config.is_effective_at(now_unix_ms));
            let context_invalid = config
                .is_some_and(|config| lease.validate_against_context(&network, config).is_err());
            let reason_code = if candidate_recovered {
                Some("coordinator.emergency.reason.candidate_recovered")
            } else if leader_offline {
                Some("coordinator.emergency.reason.leader_offline")
            } else if now_unix_ms >= lease.hard_expires_at_unix_ms {
                Some("coordinator.emergency.reason.hard_deadline_reached")
            } else if config_unavailable {
                Some("coordinator.emergency.reason.configuration_unavailable")
            } else if now_unix_ms >= lease.expires_at_unix_ms {
                Some("coordinator.emergency.reason.lease_expired")
            } else if context_invalid {
                Some("coordinator.emergency.reason.context_invalid")
            } else {
                None
            };
            let Some(reason_code) = reason_code else {
                continue;
            };

            stored.emergency_leader = None;
            append_audit(
                &mut file.audit_log,
                &emergency_reconciler_actor(),
                &network.network_id,
                "coordinator.emergency.leader.revoked",
                format!("network/{}/coordinator-emergency", network.network_id),
                AuditOutcome::Succeeded,
                now_unix_ms,
                "emergency runtime Leader revoked by presence reconciliation",
                BTreeMap::from([
                    ("actor_role".into(), "system".into()),
                    (
                        "observation".into(),
                        "authenticated_session_presence".into(),
                    ),
                    ("reason_code".into(), reason_code.into()),
                    ("emergency_epoch".into(), lease.emergency_epoch.to_string()),
                    ("leader".into(), lease.leader.to_string()),
                ]),
            )?;
            changed.push(network_id);
        }

        if !changed.is_empty() {
            self.persist(file)?;
        }
        Ok(changed)
    }

    /// Election events are control-plane traffic for current candidates only.
    /// Membership is intersected again because a candidate may have been
    /// removed after the administrator-signed configuration was admitted.
    pub(crate) fn election_notification_recipients(
        &self,
        network_id: &NetworkId,
    ) -> Result<Vec<NodeId>> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        let _profile_lock = lock_profile(&self.network_record_path, false)?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let file = self.load_cached_unlocked()?;
        let network = read_network_record(&self.network_record_path, network_id)?;
        let candidates = file
            .networks
            .get(network_id)
            .and_then(|stored| stored.config.as_ref())
            .map(|config| config.candidates.as_slice())
            .unwrap_or_default();
        Ok(candidates
            .iter()
            .map(|candidate| candidate.node_id.clone())
            .filter(|candidate| network.members.contains(candidate))
            .collect())
    }

    pub fn audit_entries(&self) -> Result<Vec<AuditEntry>> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        Ok(self.load_cached_unlocked()?.audit_log.entries().to_vec())
    }

    /// Read only the newest `limit` audit entries.
    ///
    /// The audit log is append-only and can hold tens of thousands of entries;
    /// periodic activity replay only needs a bounded tail, so it must not clone
    /// the full history on every request.
    pub fn audit_entries_tail(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        self.ensure_parent()?;
        let _file_lock = lock_candidate_file(&self.path)?;
        let file = self.load_cached_unlocked()?;
        let entries = file.audit_log.entries();
        let start = entries.len().saturating_sub(limit);
        Ok(entries[start..].to_vec())
    }

    fn apply_emergency_issue(
        &self,
        file: &mut CoordinatorCandidateFile,
        actor: &NodeId,
        network: &NetworkRecord,
        online_members: &[NodeId],
        now_unix_ms: u64,
    ) -> Result<(CoordinatorEmergencyLeaderResponse, bool)> {
        if !network.members.contains(actor) {
            bail!("coordinator_candidate.error.permission_denied");
        }
        let stored = file.networks.entry(network.network_id.clone()).or_default();
        let config = stored
            .config
            .as_ref()
            .context("coordinator_candidate.error.config_missing")?
            .clone();
        config.validate_against_network(network)?;
        let online = online_members
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();

        if let Some(existing) = stored.emergency_leader.clone() {
            let mut refreshed = existing;
            refreshed.refresh_at(now_unix_ms)?;
            if refreshed.is_active() && online.contains(&refreshed.leader) {
                if stored
                    .latest_term
                    .as_ref()
                    .is_some_and(|term| term.lease_status_at(now_unix_ms).is_writable())
                {
                    bail!("coordinator_candidate.error.emergency_term_conflict");
                }
                let status = status_from_file(network, Some(stored), now_unix_ms)?;
                return Ok((
                    CoordinatorEmergencyLeaderResponse {
                        status,
                        renewed: false,
                    },
                    false,
                ));
            }
        }

        if stored
            .latest_term
            .as_ref()
            .is_some_and(|term| term.lease_status_at(now_unix_ms).is_writable())
        {
            bail!("coordinator_candidate.error.emergency_term_conflict");
        }
        let emergency_epoch = stored
            .emergency_epoch
            .checked_add(1)
            .context("coordinator_candidate.error.emergency_epoch_overflow")?;
        let lease = CoordinatorEmergencyLeaderStatus::issue(
            network,
            &config,
            online_members,
            emergency_epoch,
            now_unix_ms,
        )?;
        stored.emergency_epoch = emergency_epoch;
        stored.emergency_leader = Some(lease);
        let status = status_from_file(network, Some(stored), now_unix_ms)?;
        Ok((
            CoordinatorEmergencyLeaderResponse {
                status,
                renewed: false,
            },
            true,
        ))
    }

    fn apply_emergency_renew(
        &self,
        file: &mut CoordinatorCandidateFile,
        actor: &NodeId,
        credential: &CoordinatorEmergencyWriteCredential,
        network: &NetworkRecord,
        online_members: &[NodeId],
        now_unix_ms: u64,
    ) -> Result<CoordinatorEmergencyLeaderResponse> {
        if !network.members.contains(actor) {
            bail!("coordinator_candidate.error.permission_denied");
        }
        if credential.network_id != network.network_id {
            bail!("coordinator_candidate.error.emergency_context_mismatch");
        }
        let stored = file
            .networks
            .get_mut(&network.network_id)
            .context("coordinator_candidate.error.emergency_missing")?;
        let config = stored
            .config
            .as_ref()
            .context("coordinator_candidate.error.config_missing")?
            .clone();
        let mut lease = stored
            .emergency_leader
            .as_ref()
            .context("coordinator_candidate.error.emergency_missing")?
            .clone();
        lease.refresh_at(now_unix_ms)?;

        let online = online_members
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        if config
            .candidates
            .iter()
            .any(|candidate| online.contains(&candidate.node_id))
        {
            stored.emergency_leader = None;
            bail!("domain.coordinator_emergency_candidate_online");
        }
        if credential.leader != lease.leader
            || credential.emergency_epoch != lease.emergency_epoch
            || credential.candidate_config_revision != config.revision
            || actor != &lease.leader
        {
            bail!("domain.coordinator_emergency_credential_mismatch");
        }
        if !online.contains(&lease.leader) {
            stored.emergency_leader = None;
            bail!("domain.coordinator_emergency_leader_offline");
        }
        let unavailable = config
            .candidates
            .iter()
            .map(|candidate| candidate.node_id.clone())
            .collect::<Vec<_>>();
        lease.renew(config.revision, online_members, &unavailable, now_unix_ms)?;
        stored.emergency_leader = Some(lease);
        let status = status_from_file(network, Some(stored), now_unix_ms)?;
        Ok(CoordinatorEmergencyLeaderResponse {
            status,
            renewed: true,
        })
    }

    fn apply_election_proposal(
        &self,
        file: &mut CoordinatorCandidateFile,
        actor: &NodeId,
        proposal: CoordinatorElectionProposal,
        network: &NetworkRecord,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        proposal.validate_definition()?;
        if proposal.proposer != *actor {
            bail!("coordinator_candidate.error.authenticated_actor_mismatch");
        }
        if proposal.network_id != network.network_id {
            bail!("coordinator_candidate.error.network_mismatch");
        }
        if !network.members.contains(actor) {
            bail!("coordinator_candidate.error.permission_denied");
        }

        let stored = file.networks.entry(network.network_id.clone()).or_default();
        let config = stored
            .config
            .clone()
            .context("coordinator_candidate.error.config_missing")?;
        let declarations = stored.declarations.values().cloned().collect::<Vec<_>>();
        proposal.validate_for_election(
            network,
            &config,
            &declarations,
            stored.latest_term.as_ref(),
            now_unix_ms,
        )?;

        if let Some(existing) = &stored.latest_election {
            if existing.proposal.proposal_id == proposal.proposal_id {
                return status_from_file(network, Some(stored), now_unix_ms);
            }
            if matches!(
                existing.stage,
                CoordinatorElectionStage::Started | CoordinatorElectionStage::Voting
            ) {
                bail!("coordinator_candidate.error.election_in_progress");
            }
        }

        let mut session = CoordinatorElectionSession::started(proposal, now_unix_ms)?;
        session.begin_voting(now_unix_ms)?;
        stored.latest_election = Some(session);
        status_from_file(network, Some(stored), now_unix_ms)
    }

    fn apply_election_vote(
        &self,
        file: &mut CoordinatorCandidateFile,
        actor: &NodeId,
        proposal_id: &ContentHash,
        vote: CoordinatorElectionVote,
        network: &NetworkRecord,
        now_unix_ms: u64,
    ) -> Result<(CoordinatorCandidateStatus, bool)> {
        vote.validate_definition()?;
        if vote.voter != *actor {
            bail!("coordinator_candidate.error.authenticated_actor_mismatch");
        }
        if vote.network_id != network.network_id {
            bail!("coordinator_candidate.error.network_mismatch");
        }
        if !network.members.contains(actor) {
            bail!("coordinator_candidate.error.permission_denied");
        }

        let stored = file.networks.entry(network.network_id.clone()).or_default();
        let config = stored
            .config
            .as_ref()
            .context("coordinator_candidate.error.config_missing")?;
        let session = stored
            .latest_election
            .as_ref()
            .context("coordinator_candidate.error.election_missing")?;
        if session.proposal.proposal_id != *proposal_id {
            bail!("coordinator_candidate.error.election_proposal_mismatch");
        }
        if session.proposal.candidate_config_revision != config.revision {
            bail!("coordinator_candidate.error.election_config_stale");
        }

        let mut updated = session.clone();
        updated.record_vote(vote, now_unix_ms)?;
        let mut committed = false;
        if updated.stage == CoordinatorElectionStage::Voting
            && updated.votes.len() >= updated.proposal.majority_threshold()
        {
            let fencing_token = stored
                .latest_term
                .as_ref()
                .map(|term| {
                    term.fencing_token
                        .0
                        .checked_add(1)
                        .context("coordinator_term.error.fencing_token_overflow")
                })
                .transpose()?
                .unwrap_or(1);
            let mut candidate = updated.clone();
            let term = candidate.commit(
                fuckipv6_common::domain::FencingToken(fencing_token),
                now_unix_ms,
            )?;
            term.validate_against_candidate_config(config)?;
            if let Some(current) = &stored.latest_term {
                current.validate_successor(&term, now_unix_ms)?;
            }
            updated = candidate;
            stored.latest_term = Some(term);
            // Recovery projections and emergency proof are bound to the
            // previous authority tuple. Invalidate them in the same durable
            // mutation that installs the election result, otherwise the next
            // store read rejects the persisted recovery as stale.
            stored.recoveries.clear();
            stored.emergency_leader = None;
            committed = true;
        }
        stored.latest_election = Some(updated);
        let status = status_from_file(network, Some(stored), now_unix_ms)?;
        Ok((status, committed))
    }

    fn apply_election_timeout(
        &self,
        file: &mut CoordinatorCandidateFile,
        actor: &NodeId,
        proposal_id: &ContentHash,
        network: &NetworkRecord,
        now_unix_ms: u64,
    ) -> Result<(CoordinatorCandidateStatus, bool)> {
        if !network.members.contains(actor) {
            bail!("coordinator_candidate.error.permission_denied");
        }
        let stored = file.networks.entry(network.network_id.clone()).or_default();
        let session = stored
            .latest_election
            .as_ref()
            .context("coordinator_candidate.error.election_missing")?;
        if session.proposal.proposal_id != *proposal_id {
            bail!("coordinator_candidate.error.election_proposal_mismatch");
        }
        if !session.participants.contains(actor) {
            bail!("coordinator_candidate.error.permission_denied");
        }
        if session.stage == CoordinatorElectionStage::TimedOut {
            return Ok((status_from_file(network, Some(stored), now_unix_ms)?, false));
        }

        let mut updated = session.clone();
        if updated.stage == CoordinatorElectionStage::Started {
            updated.begin_voting(now_unix_ms)?;
        }
        updated.timed_out(now_unix_ms)?;
        stored.latest_election = Some(updated);
        Ok((status_from_file(network, Some(stored), now_unix_ms)?, true))
    }

    fn apply_config_update(
        &self,
        file: &mut CoordinatorCandidateFile,
        update: ConfigUpdate<'_>,
    ) -> Result<CoordinatorCandidateStatus> {
        let ConfigUpdate {
            actor,
            expected_revision,
            config,
            credential,
            network,
            now_unix_ms,
        } = update;
        config.validate_against_network(network)?;
        if config.signer != *actor {
            bail!("coordinator_candidate.error.authenticated_actor_mismatch");
        }
        if config.expires_at_unix_ms <= now_unix_ms {
            bail!("coordinator_candidate.error.config_expired");
        }

        let stored = file.networks.entry(network.network_id.clone()).or_default();
        match (&stored.latest_term, credential) {
            (None, None) => {}
            (Some(term), Some(credential)) => {
                term.authorize_write(
                    actor,
                    credential,
                    CoordinatorWriteKind::CandidateSet,
                    now_unix_ms,
                )?;
            }
            (Some(_), None) => bail!("coordinator_term.error.write_requires_term"),
            (None, Some(_)) => bail!("coordinator_term.error.missing"),
        }
        if let Some(lease) = stored.emergency_leader.as_mut() {
            lease.refresh_at(now_unix_ms)?;
            if lease.is_active() {
                let lease = lease.clone();
                append_emergency_governance_rejected(
                    &mut file.audit_log,
                    actor,
                    &network.network_id,
                    "candidate_config_update",
                    &lease,
                    now_unix_ms,
                )?;
                bail!("domain.coordinator_emergency_governance_forbidden");
            }
        }
        let current_revision = stored
            .config
            .as_ref()
            .map(|config| config.revision)
            .unwrap_or(0);
        if config.revision == current_revision {
            if stored.config.as_ref() == Some(&config) {
                return status_from_file(network, Some(stored), now_unix_ms);
            }
            bail!("coordinator_candidate.error.revision_conflict");
        }
        if config.revision < current_revision {
            bail!("coordinator_candidate.error.revision_rollback");
        }
        if expected_revision != current_revision {
            bail!("coordinator_candidate.error.stale_revision");
        }
        let next_revision = current_revision
            .checked_add(1)
            .context("coordinator_candidate.error.revision_overflow")?;
        if config.revision != next_revision {
            bail!("coordinator_candidate.error.revision_gap");
        }

        // A declaration for the previous revision cannot be promoted to the new
        // configuration. Keeping it would make offline status look fresh.
        stored.declarations.clear();
        // Recovery projections are bound to the exact authority tuple. A new
        // configuration revision invalidates every cursor until nodes rejoin.
        stored.recoveries.clear();
        // Emergency proof is bound to the exact candidate revision. A new
        // configuration invalidates it even when the candidate identities match.
        stored.emergency_leader = None;
        stored.config = Some(config);
        status_from_file(network, Some(stored), now_unix_ms)
    }

    fn apply_term_install(
        &self,
        file: &mut CoordinatorCandidateFile,
        actor: &NodeId,
        term: CoordinatorTerm,
        network: &NetworkRecord,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        if !network.members.contains(actor) {
            bail!("coordinator_term.error.permission_denied");
        }
        if term.leader != *actor {
            bail!("coordinator_term.error.leader_mismatch");
        }
        term.validate_at(now_unix_ms)
            .with_context(|| "coordinator_term.error.invalid")?;
        let lease = term.lease_status_at(now_unix_ms);
        if !lease.is_writable() {
            bail!(
                "{}",
                lease
                    .reason_code
                    .replace("coordinator.lease", "coordinator_term.error")
            );
        }
        if term.expires_at_unix_ms.saturating_sub(now_unix_ms) > COORDINATOR_MAX_LEASE_DURATION_MS {
            bail!("coordinator_term.error.lease_too_long");
        }

        let stored = file
            .networks
            .get_mut(&network.network_id)
            .context("coordinator_term.error.config_missing")?;
        let config = stored
            .config
            .as_ref()
            .context("coordinator_term.error.config_missing")?;
        config.validate_against_network(network)?;
        if now_unix_ms < config.effective_from_unix_ms || now_unix_ms >= config.expires_at_unix_ms {
            bail!("coordinator_term.error.config_not_current");
        }
        term.validate_against_candidate_config(config)?;

        if let Some(current) = &stored.latest_term {
            if current == &term {
                stored.emergency_leader = None;
                return status_from_file(network, Some(stored), now_unix_ms);
            }
            current.validate_successor(&term, now_unix_ms)?;
        }
        stored.emergency_leader = None;
        stored.latest_term = Some(term);
        // Recovery projections name the exact term, fencing token, leader and
        // configuration revision they observed. A successor must invalidate
        // them atomically before the new authority is persisted.
        stored.recoveries.clear();
        status_from_file(network, Some(stored), now_unix_ms)
    }

    fn apply_term_renewal(
        &self,
        file: &mut CoordinatorCandidateFile,
        actor: &NodeId,
        credential: &CoordinatorWriteCredential,
        new_expires_at_unix_ms: u64,
        network: &NetworkRecord,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        let stored = file
            .networks
            .get_mut(&network.network_id)
            .context("coordinator_term.error.missing")?;
        let current = stored
            .latest_term
            .as_ref()
            .context("coordinator_term.error.missing")?;
        current.authorize_write(
            actor,
            credential,
            CoordinatorWriteKind::PublishOwnTerm,
            now_unix_ms,
        )?;
        let config = stored
            .config
            .as_ref()
            .context("coordinator_term.error.config_missing")?;
        current.validate_against_candidate_config(config)?;
        if new_expires_at_unix_ms <= current.expires_at_unix_ms {
            bail!("coordinator_term.error.lease_not_extended");
        }
        let maximum_expiry = now_unix_ms
            .checked_add(COORDINATOR_MAX_LEASE_DURATION_MS)
            .context("coordinator_term.error.lease_overflow")?;
        if new_expires_at_unix_ms > maximum_expiry {
            bail!("coordinator_term.error.lease_too_long");
        }
        let election_expiry = current
            .majority_votes
            .iter()
            .map(|vote| vote.expires_at_unix_ms)
            .min()
            .context("coordinator_term.error.election_vote_missing")?;
        if new_expires_at_unix_ms > election_expiry {
            bail!("coordinator_term.error.election_vote_expiry");
        }

        let mut renewed = current.clone();
        renewed.expires_at_unix_ms = new_expires_at_unix_ms;
        renewed.validate_definition()?;
        stored.latest_term = Some(renewed);
        status_from_file(network, Some(stored), now_unix_ms)
    }

    fn apply_declaration(
        &self,
        file: &mut CoordinatorCandidateFile,
        actor: &NodeId,
        declaration: CoordinatorCandidateDeclaration,
        network: &NetworkRecord,
        now_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus> {
        declaration.validate_definition()?;
        if declaration.node_id != *actor {
            bail!("coordinator_candidate.error.authenticated_actor_mismatch");
        }
        if declaration.network_id != network.network_id {
            bail!("coordinator_candidate.error.network_mismatch");
        }
        if !network.members.contains(actor) {
            bail!("coordinator_candidate.error.permission_denied");
        }
        if now_unix_ms >= declaration.expires_at_unix_ms {
            bail!("coordinator_candidate.error.declaration_expired");
        }
        if declaration.observed_at_unix_ms
            > now_unix_ms.saturating_add(
                fuckipv6_common::domain::COORDINATOR_CANDIDATE_DECLARATION_FUTURE_SKEW_MS,
            )
        {
            bail!("coordinator_candidate.error.declaration_from_future");
        }

        let stored = file.networks.entry(network.network_id.clone()).or_default();
        let config = stored
            .config
            .as_ref()
            .context("coordinator_candidate.error.config_missing")?;
        if declaration.candidate_config_revision != config.revision {
            bail!("coordinator_candidate.error.declaration_revision_mismatch");
        }
        if !config
            .candidates
            .iter()
            .any(|candidate| candidate.node_id == *actor)
        {
            bail!("coordinator_candidate.error.declaration_not_candidate");
        }
        stored.declarations.insert(actor.clone(), declaration);
        status_from_file(network, Some(stored), now_unix_ms)
    }

    fn ensure_parent(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("无法创建协调器候选目录: {}", parent.display()))?;
        }
        Ok(())
    }

    fn load_unlocked(&self) -> Result<CoordinatorCandidateFile> {
        self.take_ledger_for_write(self.load_cached_unlocked()?)
    }

    fn take_ledger_for_write(
        &self,
        file: Arc<CoordinatorCandidateFile>,
    ) -> Result<CoordinatorCandidateFile> {
        // The process and cross-process guards exclude readers while the owned
        // copy is being mutated. A failed write leaves the next read to reload
        // the durable generation.
        #[cfg(unix)]
        {
            let mut cache = self
                .ledger_cache
                .lock()
                .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
            *cache = None;
        }
        Ok(Arc::unwrap_or_clone(file))
    }

    fn read_ledger(&self, mut reader: File) -> Result<CoordinatorCandidateFile> {
        let mut content = Vec::new();
        reader
            .read_to_end(&mut content)
            .with_context(|| format!("无法读取协调器候选存储: {}", self.path.display()))?;
        let mut file: CoordinatorCandidateFile = serde_json::from_slice(&content)
            .with_context(|| format!("无法解析协调器候选存储: {}", self.path.display()))?;
        if matches!(
            file.schema_version,
            COORDINATOR_CANDIDATE_FILE_SCHEMA_VERSION_V1
                | COORDINATOR_CANDIDATE_FILE_SCHEMA_VERSION_V2
        ) {
            file.schema_version = COORDINATOR_CANDIDATE_FILE_SCHEMA_VERSION;
        }
        file.validate()?;
        Ok(file)
    }

    // Callers hold the cross-process file lock. Reuse the validated snapshot
    // only while the actual file generation matches.
    #[cfg(unix)]
    fn load_cached_unlocked(&self) -> Result<Arc<CoordinatorCandidateFile>> {
        let reader = match File::open(&self.path) {
            Ok(reader) => reader,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Arc::default());
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("无法读取协调器候选存储: {}", self.path.display()))
            }
        };
        let stamp = LedgerStamp::from(reader.metadata()?);
        let mut cache = self
            .ledger_cache
            .lock()
            .map_err(|_| anyhow::anyhow!("coordinator_candidate.error.store_lock_poisoned"))?;
        if let Some((previous, file)) = &*cache {
            if *previous == stamp {
                return Ok(Arc::clone(file));
            }
        }
        *cache = None;
        let file = Arc::new(self.read_ledger(reader)?);
        *cache = Some((stamp, Arc::clone(&file)));
        Ok(file)
    }

    #[cfg(not(unix))]
    fn load_cached_unlocked(&self) -> Result<Arc<CoordinatorCandidateFile>> {
        match File::open(&self.path) {
            Ok(reader) => Ok(Arc::new(self.read_ledger(reader)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Arc::default()),
            Err(error) => Err(error)
                .with_context(|| format!("无法读取协调器候选存储: {}", self.path.display())),
        }
    }

    fn persist(&self, file: impl Into<Arc<CoordinatorCandidateFile>>) -> Result<()> {
        let file = file.into();
        file.validate()?;
        let content = serde_json::to_vec(file.as_ref()).context("无法序列化协调器候选存储")?;
        persist_bytes_atomic(&self.path, &content)?;
        #[cfg(unix)]
        if let (Ok(metadata), Ok(mut cache)) =
            (std::fs::metadata(&self.path), self.ledger_cache.lock())
        {
            *cache = Some((metadata.into(), file));
        }
        Ok(())
    }
}

fn status_from_file(
    network: &NetworkRecord,
    stored: Option<&StoredCoordinatorCandidates>,
    now_unix_ms: u64,
) -> Result<CoordinatorCandidateStatus> {
    let config = stored.and_then(|stored| stored.config.as_ref());
    let latest_term = stored.and_then(|stored| stored.latest_term.as_ref());
    let declarations = stored
        .map(|stored| stored.declarations.values().cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    let mut status = CoordinatorCandidateStatus::assess(
        network,
        config,
        &declarations,
        latest_term,
        now_unix_ms,
    )
    .context("coordinator_candidate.error.status_projection_failed")?;
    status.latest_election = stored.and_then(|stored| stored.latest_election.clone());
    if config.is_some_and(|config| config.is_effective_at(now_unix_ms)) {
        status.attach_emergency_leader(
            stored.and_then(|stored| stored.emergency_leader.clone()),
            now_unix_ms,
        )?;
    }
    status.refresh_control_plane();
    Ok(status)
}

fn network_audit_entries<'a>(
    file: &'a CoordinatorCandidateFile,
    network_id: &'a NetworkId,
) -> impl Iterator<Item = &'a AuditEntry> + 'a {
    file.audit_log
        .entries()
        .iter()
        .filter(move |entry| entry.network_id.as_ref() == Some(network_id))
}

fn network_audit_sequence(file: &CoordinatorCandidateFile, network_id: &NetworkId) -> u64 {
    network_audit_entries(file, network_id).count() as u64
}

fn emergency_online_members_for_network(
    network: &NetworkRecord,
    presence: &BTreeMap<NodeId, NetworkMemberPresence>,
) -> Vec<NodeId> {
    presence
        .iter()
        .filter(|(node_id, presence)| {
            presence.state == NetworkMemberOnlineState::Online && network.members.contains(*node_id)
        })
        .map(|(node_id, _)| node_id.clone())
        .collect()
}

fn emergency_reconciler_actor() -> NodeId {
    NodeId::from_public_key(b"fuckipv6-coordinator-emergency-reconciler")
}

fn recovery_audit_details(
    actor: &NodeId,
    report: &CoordinatorRecoveryReport,
    stage: Option<CoordinatorRecoveryStage>,
    term: Option<&CoordinatorTerm>,
) -> BTreeMap<String, String> {
    let mut details = BTreeMap::from([
        ("actor".into(), actor.to_string()),
        (
            "observed_term".into(),
            report
                .observed_term
                .map(|term| term.to_string())
                .unwrap_or_else(|| "none".into()),
        ),
        (
            "observed_fencing_token".into(),
            report
                .observed_fencing_token
                .map(|token| token.0.to_string())
                .unwrap_or_else(|| "none".into()),
        ),
        (
            "observed_leader".into(),
            report
                .observed_leader
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| "none".into()),
        ),
        (
            "observed_candidate_config_revision".into(),
            report
                .observed_candidate_config_revision
                .map(|revision| revision.to_string())
                .unwrap_or_else(|| "none".into()),
        ),
        (
            "observed_audit_sequence".into(),
            report.observed_audit_sequence.to_string(),
        ),
        ("governance_writable".into(), "false".into()),
    ]);
    if let Some(stage) = stage {
        details.insert("recovery_stage".into(), format!("{stage:?}"));
    }
    if let Some(term) = term {
        details.insert("authoritative_term".into(), term.term.to_string());
        details.insert(
            "authoritative_fencing_token".into(),
            term.fencing_token.0.to_string(),
        );
        details.insert("authoritative_leader".into(), term.leader.to_string());
        details.insert(
            "authoritative_candidate_config_revision".into(),
            term.candidate_config_revision.to_string(),
        );
    }
    details
}

fn election_audit_details(
    election: Option<&CoordinatorElectionSession>,
) -> BTreeMap<String, String> {
    let Some(election) = election else {
        return BTreeMap::new();
    };
    let mut details = BTreeMap::from([
        (
            "proposal_id".into(),
            format!("{:?}", election.proposal.proposal_id),
        ),
        ("stage".into(), format!("{:?}", election.stage)),
        ("term".into(), election.proposal.term.to_string()),
        ("leader".into(), election.proposal.leader.to_string()),
        (
            "participant_count".into(),
            election.participants.len().to_string(),
        ),
        ("vote_count".into(), election.votes.len().to_string()),
        (
            "majority_threshold".into(),
            election.proposal.majority_threshold().to_string(),
        ),
    ]);
    if let Some(term) = &election.result_term {
        details.insert("fencing_token".into(), term.fencing_token.0.to_string());
        details.insert(
            "lease_expires_at_unix_ms".into(),
            term.expires_at_unix_ms.to_string(),
        );
    }
    if let Some(reason) = &election.rejection_reason {
        details.insert("rejection_reason".into(), reason.clone());
    }
    details
}

fn term_audit_details(term: Option<&CoordinatorTerm>) -> BTreeMap<String, String> {
    let Some(term) = term else {
        return BTreeMap::new();
    };
    BTreeMap::from([
        ("term".into(), term.term.to_string()),
        ("leader".into(), term.leader.to_string()),
        ("fencing_token".into(), term.fencing_token.0.to_string()),
        (
            "lease_expires_at_unix_ms".into(),
            term.expires_at_unix_ms.to_string(),
        ),
    ])
}

fn emergency_audit_details(
    emergency: Option<&CoordinatorEmergencyLeaderStatus>,
) -> BTreeMap<String, String> {
    let Some(emergency) = emergency else {
        return BTreeMap::new();
    };
    BTreeMap::from([
        ("leader".into(), emergency.leader.to_string()),
        (
            "emergency_epoch".into(),
            emergency.emergency_epoch.to_string(),
        ),
        (
            "candidate_config_revision".into(),
            emergency.candidate_config_revision.to_string(),
        ),
        (
            "issued_at_unix_ms".into(),
            emergency.issued_at_unix_ms.to_string(),
        ),
        (
            "expires_at_unix_ms".into(),
            emergency.expires_at_unix_ms.to_string(),
        ),
        (
            "hard_expires_at_unix_ms".into(),
            emergency.hard_expires_at_unix_ms.to_string(),
        ),
        ("governance_writable".into(), "false".into()),
        ("data_plane_allowed".into(), "true".into()),
    ])
}

fn append_emergency_governance_rejected(
    audit_log: &mut AuditLog,
    actor: &NodeId,
    network_id: &NetworkId,
    action: &str,
    lease: &CoordinatorEmergencyLeaderStatus,
    now_unix_ms: u64,
) -> Result<()> {
    append_audit(
        audit_log,
        actor,
        network_id,
        "coordinator.emergency.governance.rejected",
        format!("network/{network_id}/coordinator-emergency"),
        AuditOutcome::Denied,
        now_unix_ms,
        "governance mutation rejected during emergency runtime authority",
        BTreeMap::from([
            ("action".into(), action.into()),
            ("leader".into(), lease.leader.to_string()),
            ("emergency_epoch".into(), lease.emergency_epoch.to_string()),
            (
                "candidate_config_revision".into(),
                lease.candidate_config_revision.to_string(),
            ),
        ]),
    )
}

fn audit_outcome_for_error(error: &anyhow::Error) -> AuditOutcome {
    let code = error.to_string();
    if code.contains("permission_denied")
        || code.contains("actor_mismatch")
        || code.contains("leader_mismatch")
        || code.contains("not_candidate")
        || code.contains("config_missing")
        || code.contains("term_rollback")
        || code.contains("term_conflict")
        || code.contains("fencing_token_rollback")
        || code.contains("not_installed")
        || code.contains("audit_cursor_ahead")
        || code.contains("write_forbidden")
        || code.contains("transition_read_only")
        || code.contains("clock_skew")
        || code.contains("lease_expired")
        || code.contains("write_requires_term")
        || code.contains("election_")
        || code.contains("self_appointment")
        || code.contains("no_eligible_candidate")
        || code.contains("leader_not_preferred")
        || code.contains("conflicting_vote")
        || code.contains("invalid_stage")
    {
        AuditOutcome::Denied
    } else {
        AuditOutcome::Failed
    }
}

#[allow(clippy::too_many_arguments)]
fn append_audit(
    audit_log: &mut AuditLog,
    actor: &NodeId,
    network_id: &NetworkId,
    action: &str,
    resource: String,
    outcome: AuditOutcome,
    now_unix_ms: u64,
    summary: &str,
    details: BTreeMap<String, String>,
) -> Result<()> {
    let sequence = AUDIT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let seed = format!(
        "coordinator-candidate-audit:{}:{}:{}:{}:{}",
        network_id, actor, action, now_unix_ms, sequence
    );
    audit_log.append(AuditEntry {
        audit_id: AuditId::from_public_key(seed.as_bytes()),
        operation_id: None,
        actor: actor.clone(),
        network_id: Some(network_id.clone()),
        action: action.into(),
        resource,
        outcome,
        occurred_at_unix_ms: now_unix_ms,
        summary: summary.into(),
        details,
        sensitive_keys: Default::default(),
    })?;
    Ok(())
}

fn lock_profile(path: &Path, exclusive: bool) -> Result<File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("无法创建网络资料目录: {}", parent.display()))?;
    }
    let lock_path = path.with_file_name(".profile.lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("无法打开网络资料锁: {}", lock_path.display()))?;
    if exclusive {
        lock.lock_exclusive()?;
    } else {
        lock.lock_shared()?;
    }
    Ok(lock)
}

fn lock_candidate_file(path: &Path) -> Result<File> {
    let lock_path = path.with_extension("json.lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("无法打开协调器候选存储锁: {}", lock_path.display()))?;
    lock.lock_exclusive()?;
    Ok(lock)
}

fn lock_governance_gate(path: &Path) -> Result<File> {
    let lock_path = path.with_extension("governance.lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("无法打开协调器治理门禁锁: {}", lock_path.display()))?;
    lock.lock_exclusive()?;
    Ok(lock)
}

fn read_network_record(path: &Path, expected_network_id: &NetworkId) -> Result<NetworkRecord> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("无法读取协调器候选网络资料: {}", path.display()))?;
    let record: NetworkRecord = serde_json::from_str(&content)
        .with_context(|| format!("无法解析协调器候选网络资料: {}", path.display()))?;
    record.validate()?;
    if record.network_id != *expected_network_id {
        bail!("coordinator_candidate.error.network_mismatch");
    }
    Ok(record)
}

fn persist_bytes_atomic(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path.parent().context("持久化路径没有父目录")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("无法创建持久化目录: {}", parent.display()))?;
    let temporary = path.with_extension(format!(
        "json.tmp-{}-{}",
        std::process::id(),
        AUDIT_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut output = File::create(&temporary)
            .with_context(|| format!("无法创建持久化临时文件: {}", temporary.display()))?;
        output
            .write_all(content)
            .with_context(|| format!("无法写入持久化临时文件: {}", temporary.display()))?;
        output
            .sync_all()
            .with_context(|| format!("无法同步持久化临时文件: {}", temporary.display()))?;
    }
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error).with_context(|| format!("无法替换持久化文件: {}", path.display()));
    }
    let directory =
        File::open(parent).with_context(|| format!("无法打开持久化目录: {}", parent.display()))?;
    directory
        .sync_all()
        .with_context(|| format!("无法同步持久化目录: {}", parent.display()))?;
    Ok(())
}
