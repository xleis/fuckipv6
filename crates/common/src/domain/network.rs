use std::collections::BTreeSet;

use crate::crypto::Identity;

use ed25519_dalek::{Signature as DalekSignature, Verifier, VerifyingKey};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::capability::CapabilityKind;
use super::exit_selection::ExitSelectionPolicy;
use super::ids::{ContentHash, NetworkId, NodeId, PublicKey, Signature};
use super::membership::{
    legacy_exit_contribution_scope, validate_exit_contribution_policy, ExitContributionMode,
    ExitContributionObligation, ExitContributionScope, MembershipTerms,
};
use super::{DomainError, DomainResult};

/// Maximum age of a direct join disclosure. The user-visible acceptance time
/// must fall inside this window and the Coordinator revalidates the authority
/// record before any mutation.
pub const NETWORK_JOIN_PREVIEW_VALIDITY_MS: u64 = 5 * 60 * 1000;

/// Tolerated clock skew when a client validates the preview issue time.
pub const NETWORK_JOIN_PREVIEW_CLOCK_SKEW_MS: u64 = 60 * 1000;

const NETWORK_JOIN_PREVIEW_SIGNING_DOMAIN: &[u8] = b"fuckipv6/network-join-preview/v1\0";

/// How much of a network's public profile is exposed without membership.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkVisibility {
    Public,
    #[default]
    Unlisted,
    Private,
}

/// Admission policy selected by the network owner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkJoinMode {
    /// Requests are accepted immediately.
    Open,
    /// Requests enter `pending_approval`.
    ApprovalRequired,
    /// The node must first consume a signed, single-use invitation.
    #[default]
    InviteOnly,
}

/// Stable network metadata. The identifier is derived from `public_key`, not
/// from a Coordinator hostname, endpoint or mutable display name.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize)]
pub struct NetworkRecord {
    pub network_id: NetworkId,
    pub public_key: PublicKey,
    pub name: String,
    pub purpose: String,
    /// Stable, machine-readable icon token. It is presentation metadata and is
    /// not part of the network identifier.
    #[serde(default = "default_network_icon")]
    pub icon: String,
    /// BCP-47-like language tag for the network's public profile.
    #[serde(default = "default_network_language")]
    pub language: String,
    /// ISO 3166-1 alpha-2 region, or `ZZ` when the owner does not disclose one.
    #[serde(default = "default_network_region")]
    pub region: String,
    /// Stable profile tags. The domain validates uniqueness after canonical
    /// normalization; adapters should submit normalized or raw values and rely
    /// on the shared preview/apply path.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Owner-declared capabilities. A declaration is profile metadata,
    /// not proof that the capability is operational on any particular node.
    #[serde(default)]
    pub capability_declarations: Vec<CapabilityKind>,
    pub visibility: NetworkVisibility,
    pub join_mode: NetworkJoinMode,
    pub owner: NodeId,
    #[serde(default)]
    pub administrators: Vec<NodeId>,
    /// Offline recovery trustees. These are independent public keys escrowed
    /// before a disaster, never member identities and never exposed publicly.
    #[serde(default)]
    pub recovery_authorities: Vec<PublicKey>,
    /// Number of distinct offline trustee approvals required. Zero means no
    /// offline policy is configured and owner/administrator strict majority is
    /// required instead.
    #[serde(default)]
    pub recovery_threshold: u32,
    #[serde(default)]
    pub members: Vec<NodeId>,
    pub revision: u64,
    pub policy_revision: u64,
    /// Revision of the privacy notice shown before joining. Defaults preserve
    /// readable legacy owner records while new records can advance it.
    #[serde(default = "default_policy_revision")]
    pub privacy_policy_revision: u64,
    /// Optional hard cap on active members. `None` means no configured cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_limit: Option<u32>,
    /// Admission obligation disclosed before joining. This is a policy claim,
    /// never proof that this node has enabled its local Exit service.
    #[serde(default)]
    pub exit_contribution: ExitContributionObligation,
    /// Population covered by the admission obligation. Kept separate from the
    /// obligation itself so capability declarations can never imply consent.
    #[serde(default)]
    pub exit_contribution_scope: ExitContributionScope,
    /// Explicit four-mode Exit contribution policy.
    #[serde(default)]
    pub exit_contribution_mode: ExitContributionMode,
    /// Administrator policy deciding which Exits members may select. This is
    /// independent from whether a member contributes an Exit.
    #[serde(default)]
    pub exit_selection_policy: ExitSelectionPolicy,
    /// Plain-language privacy-policy changes disclosed on the join preview.
    #[serde(default)]
    pub privacy_changes: Vec<String>,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    /// Signed public profile. Legacy owner records may omit this field; UI
    /// previews must surface an `UnsignedLegacy` warning instead of treating
    /// the mutable record itself as a verified public document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_profile: Option<NetworkPublicProfileRecord>,
}

impl<'de> Deserialize<'de> for NetworkRecord {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawNetworkRecord {
            network_id: NetworkId,
            public_key: PublicKey,
            name: String,
            purpose: String,
            #[serde(default = "default_network_icon")]
            icon: String,
            #[serde(default = "default_network_language")]
            language: String,
            #[serde(default = "default_network_region")]
            region: String,
            #[serde(default)]
            tags: Vec<String>,
            #[serde(default)]
            capability_declarations: Vec<CapabilityKind>,
            visibility: NetworkVisibility,
            join_mode: NetworkJoinMode,
            owner: NodeId,
            #[serde(default)]
            administrators: Vec<NodeId>,
            #[serde(default)]
            recovery_authorities: Vec<PublicKey>,
            #[serde(default)]
            recovery_threshold: u32,
            #[serde(default)]
            members: Vec<NodeId>,
            revision: u64,
            policy_revision: u64,
            #[serde(default = "default_policy_revision")]
            privacy_policy_revision: u64,
            #[serde(default)]
            member_limit: Option<u32>,
            #[serde(default)]
            exit_contribution: ExitContributionObligation,
            #[serde(default)]
            exit_contribution_scope: Option<ExitContributionScope>,
            #[serde(default)]
            exit_contribution_mode: Option<ExitContributionMode>,
            #[serde(default)]
            exit_selection_policy: ExitSelectionPolicy,
            #[serde(default)]
            privacy_changes: Vec<String>,
            created_at_unix_ms: u64,
            updated_at_unix_ms: u64,
            #[serde(default)]
            signed_profile: Option<NetworkPublicProfileRecord>,
        }

        let raw = RawNetworkRecord::deserialize(deserializer)?;
        Ok(Self {
            network_id: raw.network_id,
            public_key: raw.public_key,
            name: raw.name,
            purpose: raw.purpose,
            icon: raw.icon,
            language: raw.language,
            region: raw.region,
            tags: raw.tags,
            capability_declarations: raw.capability_declarations,
            visibility: raw.visibility,
            join_mode: raw.join_mode,
            owner: raw.owner,
            administrators: raw.administrators,
            recovery_authorities: raw.recovery_authorities,
            recovery_threshold: raw.recovery_threshold,
            members: raw.members,
            revision: raw.revision,
            policy_revision: raw.policy_revision,
            privacy_policy_revision: raw.privacy_policy_revision,
            member_limit: raw.member_limit,
            exit_contribution: raw.exit_contribution,
            exit_contribution_scope: raw
                .exit_contribution_scope
                .unwrap_or_else(|| legacy_exit_contribution_scope(raw.exit_contribution)),
            exit_contribution_mode: raw
                .exit_contribution_mode
                .unwrap_or_else(|| ExitContributionMode::from_legacy(raw.exit_contribution)),
            exit_selection_policy: raw.exit_selection_policy,
            privacy_changes: raw.privacy_changes,
            created_at_unix_ms: raw.created_at_unix_ms,
            updated_at_unix_ms: raw.updated_at_unix_ms,
            signed_profile: raw.signed_profile,
        })
    }
}

impl NetworkRecord {
    pub fn validate(&self) -> DomainResult<()> {
        let expected = NetworkId::from_public_key(self.public_key.as_str().as_bytes());
        if self.network_id != expected {
            return Err(DomainError::invariant(
                "network id does not match the network public key",
            ));
        }
        validate_network_name(&self.name)?;
        validate_network_purpose(&self.purpose)?;
        validate_network_icon(&self.icon)?;
        validate_network_language(&self.language)?;
        validate_network_region(&self.region)?;
        validate_network_tags(&self.tags)?;
        validate_capability_declarations(&self.capability_declarations)?;
        if self.revision == 0 || self.policy_revision == 0 || self.privacy_policy_revision == 0 {
            return Err(DomainError::invalid_value(
                "network, policy and privacy revisions must be positive",
            ));
        }
        if self.member_limit == Some(0) {
            return Err(DomainError::invalid_value(
                "network member limit must be positive when set",
            ));
        }
        if self.privacy_changes.len() > 32
            || self
                .privacy_changes
                .iter()
                .any(|change| change.is_empty() || change.chars().count() > 256)
        {
            return Err(DomainError::invalid_value(
                "network privacy changes are invalid",
            ));
        }
        validate_exit_contribution_policy(
            self.exit_contribution,
            self.exit_contribution_scope,
            self.exit_contribution_mode,
        )?;
        self.exit_selection_policy.validate()?;
        if self.updated_at_unix_ms < self.created_at_unix_ms {
            return Err(DomainError::invariant(
                "network update time predates creation",
            ));
        }
        let mut administrators = BTreeSet::new();
        for administrator in &self.administrators {
            if !administrators.insert(administrator) {
                return Err(DomainError::invariant("duplicate network administrator"));
            }
        }
        if administrators.contains(&self.owner) {
            return Err(DomainError::invariant(
                "network owner must not also be listed as administrator",
            ));
        }
        let mut recovery_authorities = BTreeSet::new();
        for authority in &self.recovery_authorities {
            if !recovery_authorities.insert(authority) {
                return Err(DomainError::invariant(
                    "duplicate network recovery authority",
                ));
            }
        }
        if (recovery_authorities.is_empty() && self.recovery_threshold != 0)
            || (!recovery_authorities.is_empty()
                && (self.recovery_threshold == 0
                    || self.recovery_threshold as usize > recovery_authorities.len()))
        {
            return Err(DomainError::invariant(
                "network recovery threshold must fit its configured authorities",
            ));
        }
        let mut members = BTreeSet::new();
        for member in &self.members {
            if !members.insert(member) {
                return Err(DomainError::invariant("duplicate network member"));
            }
        }
        if !members.contains(&self.owner)
            || self
                .administrators
                .iter()
                .any(|administrator| !members.contains(administrator))
        {
            return Err(DomainError::invariant(
                "network owner and administrators must be members",
            ));
        }
        if let Some(profile) = &self.signed_profile {
            profile.validate()?;
            profile.validate_against_record(self)?;
        }
        Ok(())
    }

    /// Build the exact fields that are allowed to cross the public profile
    /// boundary. Member IDs, addresses, endpoints, topology, activity and
    /// secrets are intentionally absent from this type.
    pub fn public_profile_document(
        &self,
        issued_at_unix_ms: u64,
        expires_at_unix_ms: u64,
    ) -> DomainResult<NetworkPublicProfileDocument> {
        let document = NetworkPublicProfileDocument {
            schema_version: NETWORK_PUBLIC_PROFILE_SCHEMA_VERSION,
            network_id: self.network_id.clone(),
            public_key: self.public_key.clone(),
            owner: self.owner.clone(),
            name: self.name.clone(),
            purpose: self.purpose.clone(),
            icon: self.icon.clone(),
            language: self.language.clone(),
            region: self.region.clone(),
            tags: self.tags.clone(),
            capability_declarations: self.capability_declarations.clone(),
            visibility: self.visibility,
            join_mode: self.join_mode,
            revision: self.revision,
            issued_at_unix_ms,
            expires_at_unix_ms,
        };
        document.validate()?;
        Ok(document)
    }

    /// Issue a fresh signed profile using the network's independent signing
    /// identity. The identity's public key must match the record.
    pub fn sign_public_profile(
        &mut self,
        identity: &Identity,
        issued_at_unix_ms: u64,
        expires_at_unix_ms: u64,
    ) -> DomainResult<()> {
        let identity_public_key = PublicKey::from_bytes(identity.public_key_bytes());
        if identity_public_key != self.public_key {
            return Err(DomainError::invariant(
                "network signing identity does not match the network record",
            ));
        }
        let document = self.public_profile_document(issued_at_unix_ms, expires_at_unix_ms)?;
        self.signed_profile = Some(NetworkPublicProfileRecord::sign(document, identity));
        self.validate()
    }

    /// Apply only public-profile fields. Governance membership and policy
    /// revisions require separate audited operations.
    pub fn apply_profile_update(
        &mut self,
        update: &NetworkProfileUpdate,
        expected_revision: u64,
        now_unix_ms: u64,
    ) -> DomainResult<Vec<NetworkProfileDiffEntry>> {
        update.validate()?;
        if self.revision != expected_revision {
            return Err(DomainError::new(
                "domain.network_profile_revision_conflict",
                "network profile revision no longer matches the preview",
            ));
        }
        let diff = network_profile_diff(self, update);
        if diff.is_empty() {
            return Ok(diff);
        }
        if now_unix_ms < self.created_at_unix_ms {
            return Err(DomainError::invariant(
                "network update time predates creation",
            ));
        }
        self.purpose = update.purpose.clone();
        self.icon = update.icon.clone();
        self.language = update.language.clone();
        self.region = update.region.clone();
        self.tags = canonical_tags(&update.tags)?;
        self.capability_declarations = canonical_capabilities(&update.capability_declarations)?;
        self.visibility = update.visibility;
        self.join_mode = update.join_mode;
        if self.exit_contribution != update.exit_contribution
            || self.exit_contribution_scope != update.exit_contribution_scope
            || self.exit_contribution_mode != update.exit_contribution_mode
            || update
                .exit_selection_policy
                .as_ref()
                .is_some_and(|policy| policy != &self.exit_selection_policy)
        {
            self.policy_revision = self.policy_revision.saturating_add(1);
        }
        self.exit_contribution = update.exit_contribution;
        self.exit_contribution_scope = update.exit_contribution_scope;
        self.exit_contribution_mode = update.exit_contribution_mode;
        if let Some(policy) = &update.exit_selection_policy {
            self.exit_selection_policy = policy.clone();
        }
        self.revision = self.revision.saturating_add(1);
        self.updated_at_unix_ms = self.updated_at_unix_ms.max(now_unix_ms);
        // The old signature no longer covers the mutated fields. The caller
        // must issue a new signature before persisting the record.
        self.signed_profile = None;
        self.validate()?;
        Ok(diff)
    }

    /// Create the first revision owned by the identity that created the
    /// network. The owner is a member with full owner authority; the separate
    /// administrator list starts empty because the domain forbids duplicating
    /// the owner there.
    pub fn create_owned(
        profile: NetworkCreateProfile,
        public_key: PublicKey,
        owner: NodeId,
        now_unix_ms: u64,
    ) -> DomainResult<Self> {
        let record = Self {
            network_id: NetworkId::from_public_key(public_key.as_str().as_bytes()),
            public_key,
            name: profile.name,
            purpose: profile.purpose,
            icon: profile.icon,
            language: profile.language,
            region: profile.region,
            tags: profile.tags,
            capability_declarations: profile.capability_declarations,
            visibility: profile.visibility,
            join_mode: profile.join_mode,
            owner: owner.clone(),
            administrators: Vec::new(),
            recovery_authorities: Vec::new(),
            recovery_threshold: 0,
            members: vec![owner],
            revision: 1,
            policy_revision: 1,
            privacy_policy_revision: 1,
            member_limit: None,
            exit_contribution: profile.exit_contribution,
            exit_contribution_scope: profile.exit_contribution_scope,
            exit_contribution_mode: profile.exit_contribution_mode,
            exit_selection_policy: profile.exit_selection_policy,
            privacy_changes: Vec::new(),
            created_at_unix_ms: now_unix_ms,
            updated_at_unix_ms: now_unix_ms,
            signed_profile: None,
        };
        let mut record = record;
        record.tags = canonical_tags(&record.tags)?;
        record.capability_declarations = canonical_capabilities(&record.capability_declarations)?;
        record.validate()?;
        Ok(record)
    }

    /// Terms an approval applicant must acknowledge for this exact record.
    /// Keeping this derivation in the domain prevents the Coordinator and both
    /// UIs from inventing separate admission-policy views.
    pub fn membership_terms(&self) -> MembershipTerms {
        MembershipTerms {
            network_policy_revision: self.policy_revision,
            privacy_policy_revision: self.privacy_policy_revision,
            exit_contribution: self.exit_contribution,
            exit_contribution_scope: self.exit_contribution_scope,
            exit_contribution_mode: self.exit_contribution_mode,
            member_limit: self.member_limit,
        }
    }


    /// Add one approved member without changing the signed public profile
    /// revision. Membership IDs are private roster data, so only the roster
    /// mutation clock advances. Duplicate admission is idempotent and a hard
    /// member limit is enforced before mutation.
    pub fn admit_member(&mut self, member: NodeId, now_unix_ms: u64) -> DomainResult<bool> {
        if self.members.contains(&member) {
            return Ok(false);
        }
        if self
            .member_limit
            .is_some_and(|limit| self.members.len() >= limit as usize)
        {
            return Err(DomainError::new(
                "domain.network_member_limit",
                "network member limit has been reached",
            ));
        }
        self.members.push(member);
        self.updated_at_unix_ms = self.updated_at_unix_ms.max(now_unix_ms);
        self.validate()?;
        Ok(true)
    }

    /// Rename mutable profile metadata without changing the identifier derived
    /// from the immutable network public key.
    pub fn rename(&mut self, new_name: impl Into<String>, now_unix_ms: u64) -> DomainResult<()> {
        let new_name = new_name.into();
        validate_network_name(&new_name)?;
        if now_unix_ms < self.created_at_unix_ms {
            return Err(DomainError::invariant(
                "network update time predates creation",
            ));
        }
        if self.name != new_name {
            self.name = new_name;
            self.revision = self.revision.saturating_add(1);
            self.updated_at_unix_ms = self.updated_at_unix_ms.max(now_unix_ms);
        }
        self.validate()
    }
}

/// Wire-stable membership terms for direct join disclosure. Unlike the legacy
/// `MembershipTerms` JSON adapter, every field has exactly one binary encoding.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkJoinTerms {
    pub network_policy_revision: u64,
    pub privacy_policy_revision: u64,
    pub exit_contribution: ExitContributionObligation,
    pub exit_contribution_scope: ExitContributionScope,
    pub exit_contribution_mode: ExitContributionMode,
    #[serde(default)]
    pub member_limit: Option<u32>,
}

impl NetworkJoinTerms {
    pub fn validate(&self) -> DomainResult<()> {
        self.to_membership_terms().validate()
    }

    pub fn content_hash(&self) -> DomainResult<ContentHash> {
        self.to_membership_terms().content_hash()
    }

    fn to_membership_terms(&self) -> MembershipTerms {
        MembershipTerms {
            network_policy_revision: self.network_policy_revision,
            privacy_policy_revision: self.privacy_policy_revision,
            exit_contribution: self.exit_contribution,
            exit_contribution_scope: self.exit_contribution_scope,
            exit_contribution_mode: self.exit_contribution_mode,
            member_limit: self.member_limit,
        }
    }
}

impl From<MembershipTerms> for NetworkJoinTerms {
    fn from(terms: MembershipTerms) -> Self {
        Self {
            network_policy_revision: terms.network_policy_revision,
            privacy_policy_revision: terms.privacy_policy_revision,
            exit_contribution: terms.exit_contribution,
            exit_contribution_scope: terms.exit_contribution_scope,
            exit_contribution_mode: terms.exit_contribution_mode,
            member_limit: terms.member_limit,
        }
    }
}

/// Short-lived, authenticated disclosure returned by the Coordinator before a
/// direct network join. It deliberately contains no roster, endpoint topology,
/// invitation credential or member activity.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkJoinPreview {
    pub network_id: NetworkId,
    pub public_key: PublicKey,
    pub network_name: String,
    pub owner: NodeId,
    pub revision: u64,
    pub policy_revision: u64,
    pub privacy_policy_revision: u64,
    pub join_mode: NetworkJoinMode,
    pub terms: NetworkJoinTerms,
    pub terms_hash: ContentHash,
    pub preview_digest: ContentHash,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    /// Signature by the Coordinator/owner identity embedded in the join ticket.
    pub signature: Signature,
}

/// The ticket-derived claims a client sends when asking the Coordinator to
/// disclose its trusted network record. The Coordinator compares these claims
/// with the authoritative record; the ticket itself is never sent or echoed.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkJoinPreviewRequest {
    /// Coordinator host public key embedded in the `fk://` ticket.
    pub coordinator_public_key: [u8; 32],
    pub network_name: String,
}

impl NetworkJoinPreview {
    pub fn for_record(
        record: &NetworkRecord,
        coordinator_identity: &Identity,
        issued_at_unix_ms: u64,
        expires_at_unix_ms: u64,
    ) -> DomainResult<Self> {
        let mut preview = Self::unsigned_for_record(record, issued_at_unix_ms, expires_at_unix_ms)?;
        if NodeId::from_public_key(coordinator_identity.public_key().as_slice()) != record.owner {
            return Err(DomainError::invalid_value(
                "join preview signer does not own the trusted network record",
            ));
        }
        preview.signature = Signature::from_bytes(
            coordinator_identity
                .sign(&preview.signing_payload()?)
                .to_bytes(),
        );
        Ok(preview)
    }

    fn unsigned_for_record(
        record: &NetworkRecord,
        issued_at_unix_ms: u64,
        expires_at_unix_ms: u64,
    ) -> DomainResult<Self> {
        record.validate()?;
        if issued_at_unix_ms == 0 || issued_at_unix_ms >= expires_at_unix_ms {
            return Err(DomainError::invalid_value(
                "network join preview validity window is invalid",
            ));
        }
        if expires_at_unix_ms.saturating_sub(issued_at_unix_ms) > NETWORK_JOIN_PREVIEW_VALIDITY_MS {
            return Err(DomainError::invalid_value(
                "network join preview validity window is too long",
            ));
        }
        let terms = NetworkJoinTerms::from(record.membership_terms());
        let mut preview = Self {
            network_id: record.network_id.clone(),
            public_key: record.public_key.clone(),
            network_name: record.name.clone(),
            owner: record.owner.clone(),
            revision: record.revision,
            policy_revision: record.policy_revision,
            privacy_policy_revision: record.privacy_policy_revision,
            join_mode: record.join_mode,
            terms_hash: terms.content_hash()?,
            terms,
            preview_digest: ContentHash::from_bytes(b"network-join-preview-pending"),
            issued_at_unix_ms,
            expires_at_unix_ms,
            signature: Signature::from_bytes([0; 64]),
        };
        preview.preview_digest = preview.compute_digest()?;
        Ok(preview)
    }

    pub fn compute_digest(&self) -> DomainResult<ContentHash> {
        let mut canonical = self.clone();
        canonical.preview_digest =
            ContentHash::from_bytes(b"network-join-preview-digest-placeholder");
        canonical.signature = Signature::from_bytes([0; 64]);
        let bytes = serde_json::to_vec(&canonical)
            .map_err(|_| DomainError::invalid_value("network join preview cannot be encoded"))?;
        Ok(ContentHash::from_bytes(&bytes))
    }

    /// The signature covers the digest, which in turn covers every preview
    /// field except the signature itself. The fixed domain separator prevents
    /// reuse of this signature in another protocol context.
    pub fn signing_payload(&self) -> DomainResult<Vec<u8>> {
        let mut payload = Vec::with_capacity(
            NETWORK_JOIN_PREVIEW_SIGNING_DOMAIN.len() + self.preview_digest.as_str().len(),
        );
        payload.extend_from_slice(NETWORK_JOIN_PREVIEW_SIGNING_DOMAIN);
        payload.extend_from_slice(self.preview_digest.as_str().as_bytes());
        Ok(payload)
    }

    pub fn signature_is_valid(&self, coordinator_public_key: &[u8]) -> bool {
        let Ok(payload) = self.signing_payload() else {
            return false;
        };
        let Ok(signature) = self.signature.to_bytes() else {
            return false;
        };
        Identity::verify(coordinator_public_key, &payload, &signature)
    }

    pub fn validate_freshness(&self, now_unix_ms: u64) -> DomainResult<()> {
        if self.issued_at_unix_ms == 0 || self.issued_at_unix_ms >= self.expires_at_unix_ms {
            return Err(DomainError::invalid_value(
                "network join preview validity window is invalid",
            ));
        }
        if self
            .expires_at_unix_ms
            .saturating_sub(self.issued_at_unix_ms)
            > NETWORK_JOIN_PREVIEW_VALIDITY_MS
        {
            return Err(DomainError::invalid_value(
                "network join preview validity window is too long",
            ));
        }
        if self.issued_at_unix_ms > now_unix_ms.saturating_add(NETWORK_JOIN_PREVIEW_CLOCK_SKEW_MS) {
            return Err(DomainError::invalid_value(
                "network join preview issue time is in the future",
            ));
        }
        if self.is_expired(now_unix_ms) {
            return Err(DomainError::new(
                "domain.network_join_preview_expired",
                "network join preview has expired",
            ));
        }
        Ok(())
    }

    pub fn is_expired(&self, now_unix_ms: u64) -> bool {
        now_unix_ms >= self.expires_at_unix_ms
    }

    pub fn validate_for_record(
        &self,
        record: &NetworkRecord,
        coordinator_public_key: &[u8],
        now_unix_ms: u64,
    ) -> DomainResult<()> {
        self.validate_freshness(now_unix_ms)?;
        self.terms.validate()?;
        if self.policy_revision != self.terms.network_policy_revision
            || self.privacy_policy_revision != self.terms.privacy_policy_revision
        {
            return Err(DomainError::invalid_value(
                "network join preview policy revisions do not match its terms",
            ));
        }
        if NodeId::from_public_key(coordinator_public_key) != record.owner
            || !self.signature_is_valid(coordinator_public_key)
        {
            return Err(DomainError::new(
                "domain.invalid_signature",
                "network join preview signature is invalid",
            ));
        }
        record.validate()?;
        let expected =
            Self::unsigned_for_record(record, self.issued_at_unix_ms, self.expires_at_unix_ms)?;
        if self.network_id != expected.network_id
            || self.public_key != expected.public_key
            || self.network_name != expected.network_name
            || self.owner != expected.owner
            || self.revision != expected.revision
            || self.policy_revision != expected.policy_revision
            || self.privacy_policy_revision != expected.privacy_policy_revision
            || self.join_mode != expected.join_mode
            || self.terms_hash != expected.terms_hash
            || self.terms != expected.terms
            || self.preview_digest != expected.preview_digest
            || self.issued_at_unix_ms != expected.issued_at_unix_ms
            || self.expires_at_unix_ms != expected.expires_at_unix_ms
        {
            return Err(DomainError::new(
                "domain.network_join_preview_changed",
                "network join preview no longer matches the trusted record",
            ));
        }
        Ok(())
    }
}

/// Owner-supplied public profile used to create a network. Hostnames, ports and
/// runtime settings deliberately do not participate in this contract.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize)]
pub struct NetworkCreateProfile {
    pub name: String,
    pub purpose: String,
    pub icon: String,
    pub language: String,
    #[serde(default = "default_network_region")]
    pub region: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub capability_declarations: Vec<CapabilityKind>,
    pub visibility: NetworkVisibility,
    pub join_mode: NetworkJoinMode,
    #[serde(default)]
    pub exit_contribution: ExitContributionObligation,
    #[serde(default)]
    pub exit_contribution_scope: ExitContributionScope,
    #[serde(default)]
    pub exit_contribution_mode: ExitContributionMode,
    #[serde(default)]
    pub exit_selection_policy: ExitSelectionPolicy,
}

impl<'de> Deserialize<'de> for NetworkCreateProfile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawNetworkCreateProfile {
            name: String,
            purpose: String,
            icon: String,
            language: String,
            #[serde(default = "default_network_region")]
            region: String,
            #[serde(default)]
            tags: Vec<String>,
            #[serde(default)]
            capability_declarations: Vec<CapabilityKind>,
            visibility: NetworkVisibility,
            join_mode: NetworkJoinMode,
            #[serde(default)]
            exit_contribution: ExitContributionObligation,
            #[serde(default)]
            exit_contribution_scope: Option<ExitContributionScope>,
            #[serde(default)]
            exit_contribution_mode: Option<ExitContributionMode>,
            #[serde(default)]
            exit_selection_policy: ExitSelectionPolicy,
        }

        let raw = RawNetworkCreateProfile::deserialize(deserializer)?;
        Ok(Self {
            name: raw.name,
            purpose: raw.purpose,
            icon: raw.icon,
            language: raw.language,
            region: raw.region,
            tags: raw.tags,
            capability_declarations: raw.capability_declarations,
            visibility: raw.visibility,
            join_mode: raw.join_mode,
            exit_contribution: raw.exit_contribution,
            exit_contribution_scope: raw
                .exit_contribution_scope
                .unwrap_or_else(|| legacy_exit_contribution_scope(raw.exit_contribution)),
            exit_contribution_mode: raw
                .exit_contribution_mode
                .unwrap_or_else(|| ExitContributionMode::from_legacy(raw.exit_contribution)),
            exit_selection_policy: raw.exit_selection_policy,
        })
    }
}

impl NetworkCreateProfile {
    pub fn validate(&self) -> DomainResult<()> {
        validate_network_name(&self.name)?;
        validate_network_purpose(&self.purpose)?;
        validate_network_icon(&self.icon)?;
        validate_network_language(&self.language)?;
        validate_network_region(&self.region)?;
        validate_network_tags(&self.tags)?;
        validate_capability_declarations(&self.capability_declarations)?;
        validate_exit_contribution_policy(
            self.exit_contribution,
            self.exit_contribution_scope,
            self.exit_contribution_mode,
        )?;
        self.exit_selection_policy.validate()
    }

    pub fn normalized(mut self) -> DomainResult<Self> {
        self.tags = canonical_tags(&self.tags)?;
        self.capability_declarations = canonical_capabilities(&self.capability_declarations)?;
        self.validate()?;
        Ok(self)
    }
}

/// Owner-editable public fields for an existing network. The network name and
/// stable identity deliberately cannot be changed through this command.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize)]
pub struct NetworkProfileUpdate {
    pub purpose: String,
    pub icon: String,
    pub language: String,
    pub region: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub capability_declarations: Vec<CapabilityKind>,
    pub visibility: NetworkVisibility,
    pub join_mode: NetworkJoinMode,
    #[serde(default)]
    pub exit_contribution: ExitContributionObligation,
    #[serde(default)]
    pub exit_contribution_scope: ExitContributionScope,
    #[serde(default)]
    pub exit_contribution_mode: ExitContributionMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_selection_policy: Option<ExitSelectionPolicy>,
}

impl<'de> Deserialize<'de> for NetworkProfileUpdate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawNetworkProfileUpdate {
            purpose: String,
            icon: String,
            language: String,
            region: String,
            #[serde(default)]
            tags: Vec<String>,
            #[serde(default)]
            capability_declarations: Vec<CapabilityKind>,
            visibility: NetworkVisibility,
            join_mode: NetworkJoinMode,
            #[serde(default)]
            exit_contribution: ExitContributionObligation,
            #[serde(default)]
            exit_contribution_scope: Option<ExitContributionScope>,
            #[serde(default)]
            exit_contribution_mode: Option<ExitContributionMode>,
            #[serde(default)]
            exit_selection_policy: Option<ExitSelectionPolicy>,
        }

        let raw = RawNetworkProfileUpdate::deserialize(deserializer)?;
        Ok(Self {
            purpose: raw.purpose,
            icon: raw.icon,
            language: raw.language,
            region: raw.region,
            tags: raw.tags,
            capability_declarations: raw.capability_declarations,
            visibility: raw.visibility,
            join_mode: raw.join_mode,
            exit_contribution: raw.exit_contribution,
            exit_contribution_scope: raw
                .exit_contribution_scope
                .unwrap_or_else(|| legacy_exit_contribution_scope(raw.exit_contribution)),
            exit_contribution_mode: raw
                .exit_contribution_mode
                .unwrap_or_else(|| ExitContributionMode::from_legacy(raw.exit_contribution)),
            exit_selection_policy: raw.exit_selection_policy,
        })
    }
}

impl NetworkProfileUpdate {
    pub fn from_record(record: &NetworkRecord) -> Self {
        Self {
            purpose: record.purpose.clone(),
            icon: record.icon.clone(),
            language: record.language.clone(),
            region: record.region.clone(),
            tags: record.tags.clone(),
            capability_declarations: record.capability_declarations.clone(),
            visibility: record.visibility,
            join_mode: record.join_mode,
            exit_contribution: record.exit_contribution,
            exit_contribution_scope: record.exit_contribution_scope,
            exit_contribution_mode: record.exit_contribution_mode,
            exit_selection_policy: Some(record.exit_selection_policy.clone()),
        }
    }

    pub fn validate(&self) -> DomainResult<()> {
        validate_network_purpose(&self.purpose)?;
        validate_network_icon(&self.icon)?;
        validate_network_language(&self.language)?;
        validate_network_region(&self.region)?;
        validate_network_tags(&self.tags)?;
        validate_capability_declarations(&self.capability_declarations)?;
        validate_exit_contribution_policy(
            self.exit_contribution,
            self.exit_contribution_scope,
            self.exit_contribution_mode,
        )?;
        if let Some(policy) = &self.exit_selection_policy {
            policy.validate()?;
        }
        Ok(())
    }

    pub fn normalized(mut self) -> DomainResult<Self> {
        self.tags = canonical_tags(&self.tags)?;
        self.capability_declarations = canonical_capabilities(&self.capability_declarations)?;
        self.validate()?;
        Ok(self)
    }
}

pub const DEFAULT_NETWORK_PURPOSE: &str = "Owner-created network";
pub const DEFAULT_NETWORK_ICON: &str = "network";
pub const DEFAULT_NETWORK_LANGUAGE: &str = "und";
pub const DEFAULT_NETWORK_REGION: &str = "ZZ";
pub const NETWORK_PUBLIC_PROFILE_SCHEMA_VERSION: u16 = 1;
pub const NETWORK_PUBLIC_PROFILE_VALIDITY_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub const NETWORK_PROFILE_MAX_TAGS: usize = 12;
pub const NETWORK_PROFILE_MAX_TAG_CHARS: usize = 32;

pub fn default_network_purpose() -> String {
    DEFAULT_NETWORK_PURPOSE.into()
}

pub fn default_network_icon() -> String {
    DEFAULT_NETWORK_ICON.into()
}

pub fn default_network_language() -> String {
    DEFAULT_NETWORK_LANGUAGE.into()
}

pub fn default_network_region() -> String {
    DEFAULT_NETWORK_REGION.into()
}

fn default_policy_revision() -> u64 {
    1
}

fn validate_network_name(name: &str) -> DomainResult<()> {
    if name.is_empty() || name.len() > 80 || name.trim() != name || name == "." || name == ".." {
        return Err(DomainError::invalid_value("network name is invalid"));
    }
    if name.chars().any(|character| {
        !(character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'))
    }) {
        return Err(DomainError::invalid_value("network name is invalid"));
    }
    Ok(())
}

fn validate_network_purpose(purpose: &str) -> DomainResult<()> {
    if purpose.is_empty()
        || purpose.chars().count() > 512
        || purpose.trim() != purpose
        || purpose.chars().any(char::is_control)
    {
        return Err(DomainError::invalid_value("network purpose is invalid"));
    }
    Ok(())
}

fn validate_network_icon(icon: &str) -> DomainResult<()> {
    if icon.is_empty()
        || icon.len() > 64
        || icon.trim() != icon
        || icon.chars().any(|character| {
            !(character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || matches!(character, '-' | '_' | '.'))
        })
    {
        return Err(DomainError::invalid_value("network icon is invalid"));
    }
    Ok(())
}

fn validate_network_region(region: &str) -> DomainResult<()> {
    if region.len() != 2
        || !region
            .chars()
            .all(|character| character.is_ascii_uppercase())
    {
        return Err(DomainError::invalid_value("network region is invalid"));
    }
    Ok(())
}

fn validate_network_tags(tags: &[String]) -> DomainResult<()> {
    if tags.len() > NETWORK_PROFILE_MAX_TAGS {
        return Err(DomainError::invalid_value("network has too many tags"));
    }
    let mut normalized = BTreeSet::new();
    for tag in tags {
        if tag.is_empty()
            || tag.chars().count() > NETWORK_PROFILE_MAX_TAG_CHARS
            || tag.trim() != tag
            || tag.chars().any(|character| {
                character.is_control()
                    || character.is_whitespace()
                    || !(character.is_alphanumeric() || matches!(character, '-' | '_' | '.'))
            })
        {
            return Err(DomainError::invalid_value("network tag is invalid"));
        }
        if !normalized.insert(tag.to_ascii_lowercase()) {
            return Err(DomainError::invalid_value("network tags must be unique"));
        }
    }
    Ok(())
}

fn canonical_tags(tags: &[String]) -> DomainResult<Vec<String>> {
    validate_network_tags(tags)?;
    let mut normalized = tags
        .iter()
        .map(|tag| tag.to_ascii_lowercase())
        .collect::<Vec<_>>();
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

fn validate_capability_declarations(capabilities: &[CapabilityKind]) -> DomainResult<()> {
    if capabilities.len() > CapabilityKind::ALL.len() {
        return Err(DomainError::invalid_value(
            "network has too many capability declarations",
        ));
    }
    let mut unique = BTreeSet::new();
    for capability in capabilities {
        if !unique.insert(*capability) {
            return Err(DomainError::invalid_value(
                "network capability declarations must be unique",
            ));
        }
    }
    Ok(())
}

fn canonical_capabilities(capabilities: &[CapabilityKind]) -> DomainResult<Vec<CapabilityKind>> {
    validate_capability_declarations(capabilities)?;
    let mut normalized = capabilities.to_vec();
    normalized.sort();
    Ok(normalized)
}

fn validate_network_language(language: &str) -> DomainResult<()> {
    let mut segments = language.split('-');
    let Some(primary) = segments.next() else {
        return Err(DomainError::invalid_value("network language is invalid"));
    };
    if language.len() > 35
        || !(2..=8).contains(&primary.len())
        || !primary
            .chars()
            .all(|character| character.is_ascii_alphabetic())
        || segments.any(|segment| {
            !(1..=8).contains(&segment.len())
                || !segment
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric())
        })
    {
        return Err(DomainError::invalid_value("network language is invalid"));
    }
    Ok(())
}

/// Public profile data that is safe to show before membership. This type is
/// an allowlist: it has no member identities, assigned addresses, endpoints,
/// topology, activity history or secret references.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkPublicProfileDocument {
    pub schema_version: u16,
    pub network_id: NetworkId,
    pub public_key: PublicKey,
    pub owner: NodeId,
    pub name: String,
    pub purpose: String,
    pub icon: String,
    pub language: String,
    pub region: String,
    pub tags: Vec<String>,
    pub capability_declarations: Vec<CapabilityKind>,
    pub visibility: NetworkVisibility,
    pub join_mode: NetworkJoinMode,
    pub revision: u64,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
}

impl NetworkPublicProfileDocument {
    pub fn validate(&self) -> DomainResult<()> {
        if self.schema_version != NETWORK_PUBLIC_PROFILE_SCHEMA_VERSION {
            return Err(DomainError::invalid_value(
                "network public profile schema version is unsupported",
            ));
        }
        let expected = NetworkId::from_public_key(self.public_key.as_str().as_bytes());
        if self.network_id != expected {
            return Err(DomainError::invariant(
                "network public profile id does not match its public key",
            ));
        }
        validate_network_name(&self.name)?;
        validate_network_purpose(&self.purpose)?;
        validate_network_icon(&self.icon)?;
        validate_network_language(&self.language)?;
        validate_network_region(&self.region)?;
        validate_network_tags(&self.tags)?;
        validate_capability_declarations(&self.capability_declarations)?;
        if self.revision == 0 {
            return Err(DomainError::invalid_value(
                "network public profile revision must be positive",
            ));
        }
        if self.issued_at_unix_ms >= self.expires_at_unix_ms {
            return Err(DomainError::invariant(
                "network public profile validity interval is empty",
            ));
        }
        Ok(())
    }

    pub fn is_expired_at(&self, now_unix_ms: u64) -> bool {
        now_unix_ms >= self.expires_at_unix_ms
    }

    pub fn signing_payload(&self) -> DomainResult<Vec<u8>> {
        serde_json::to_vec(self)
            .map_err(|_| DomainError::invalid_value("network public profile cannot be encoded"))
    }

    fn validate_against_record(&self, record: &NetworkRecord) -> DomainResult<()> {
        self.validate()?;
        if self.schema_version != NETWORK_PUBLIC_PROFILE_SCHEMA_VERSION
            || self.network_id != record.network_id
            || self.public_key != record.public_key
            || self.owner != record.owner
            || self.name != record.name
            || self.purpose != record.purpose
            || self.icon != record.icon
            || self.language != record.language
            || self.region != record.region
            || self.tags != record.tags
            || self.capability_declarations != record.capability_declarations
            || self.visibility != record.visibility
            || self.join_mode != record.join_mode
            || self.revision != record.revision
        {
            return Err(DomainError::invariant(
                "network public profile does not match the signed record",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkPublicProfileRecord {
    pub document: NetworkPublicProfileDocument,
    pub signature: Signature,
}

impl NetworkPublicProfileRecord {
    pub fn sign(document: NetworkPublicProfileDocument, identity: &Identity) -> Self {
        let signature = identity.sign(&document.signing_payload().unwrap_or_default());
        Self {
            document,
            signature: Signature::from_bytes(signature.to_bytes()),
        }
    }

    pub fn validate(&self) -> DomainResult<()> {
        self.document.validate()?;
        let key = VerifyingKey::from_bytes(&self.document.public_key.to_bytes()?)
            .map_err(|_| DomainError::invalid_value("network public key is invalid"))?;
        let signature = DalekSignature::from_bytes(&self.signature.to_bytes()?);
        key.verify(&self.document.signing_payload()?, &signature)
            .map_err(|_| {
                DomainError::new(
                    "domain.invalid_signature",
                    "network public profile signature is invalid",
                )
            })
    }

    fn validate_against_record(&self, record: &NetworkRecord) -> DomainResult<()> {
        self.validate()?;
        self.document.validate_against_record(record)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProfileWarningCode {
    UnsignedLegacy,
    ProfileExpired,
    RevisionConflict,
    CapabilityNotObserved,
    CapabilityUndeclared,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkProfileWarning {
    pub code: NetworkProfileWarningCode,
    pub field: Option<String>,
    pub capability: Option<CapabilityKind>,
    pub message: String,
}

impl NetworkProfileWarning {
    pub fn new(code: NetworkProfileWarningCode, message: impl Into<String>) -> Self {
        Self {
            code,
            field: None,
            capability: None,
            message: message.into(),
        }
    }

    pub fn capability(
        code: NetworkProfileWarningCode,
        capability: CapabilityKind,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            field: Some("capability_declarations".into()),
            capability: Some(capability),
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkProfileDiffEntry {
    pub path: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

/// Exact public-card projection plus the categories that are withheld. The
/// withheld values themselves never cross this boundary.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkPublicProfileProjection {
    pub candidate: NetworkPublicProfileDocument,
    pub currently_published: Option<NetworkPublicProfileRecord>,
    pub withheld_categories: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkMemberProfileProjection {
    pub profile: NetworkPublicProfileDocument,
    pub member_count: usize,
    pub administrator_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkAdminProfileProjection {
    pub profile: NetworkPublicProfileDocument,
    pub member_count: usize,
    pub administrator_count: usize,
    pub revision: u64,
    pub policy_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkLocalSecretProjection {
    pub identity_present: bool,
    pub public_key_fingerprint: String,
    pub storage: String,
    pub secret_material_included: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkProfileProjections {
    pub public_card: NetworkPublicProfileProjection,
    pub member_view: NetworkMemberProfileProjection,
    pub administrator_view: NetworkAdminProfileProjection,
    pub local_secret: NetworkLocalSecretProjection,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkProfilePreview {
    pub network_name: String,
    pub expected_revision: u64,
    pub current_revision: u64,
    pub candidate_revision: u64,
    pub conflict: bool,
    pub can_apply: bool,
    pub projections: NetworkProfileProjections,
    pub diff: Vec<NetworkProfileDiffEntry>,
    pub warnings: Vec<NetworkProfileWarning>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkProfileApplyResult {
    pub network_name: String,
    pub revision: u64,
    pub previous_revision: u64,
    pub applied_at_unix_ms: u64,
    pub changed_paths: Vec<String>,
    pub signed_profile: NetworkPublicProfileRecord,
    pub projections: NetworkProfileProjections,
    pub warnings: Vec<NetworkProfileWarning>,
    pub audit_action: String,
}

fn network_profile_diff(
    record: &NetworkRecord,
    update: &NetworkProfileUpdate,
) -> Vec<NetworkProfileDiffEntry> {
    let current = NetworkProfileUpdate::from_record(record);
    let mut entries = Vec::new();
    let mut compare = |path: &str, before: String, after: String| {
        if before != after {
            entries.push(NetworkProfileDiffEntry {
                path: path.into(),
                before: Some(before),
                after: Some(after),
            });
        }
    };
    compare("purpose", current.purpose, update.purpose.clone());
    compare("icon", current.icon, update.icon.clone());
    compare("language", current.language, update.language.clone());
    compare("region", current.region, update.region.clone());
    compare(
        "tags",
        current.tags.join(","),
        canonical_tags(&update.tags)
            .unwrap_or_else(|_| update.tags.clone())
            .join(","),
    );
    compare(
        "capability_declarations",
        current
            .capability_declarations
            .iter()
            .map(|capability| capability.wire_name())
            .collect::<Vec<_>>()
            .join(","),
        canonical_capabilities(&update.capability_declarations)
            .unwrap_or_else(|_| update.capability_declarations.clone())
            .iter()
            .map(|capability| capability.wire_name())
            .collect::<Vec<_>>()
            .join(","),
    );
    compare(
        "visibility",
        format!("{:?}", current.visibility).to_ascii_lowercase(),
        format!("{:?}", update.visibility).to_ascii_lowercase(),
    );
    compare(
        "join_mode",
        format!("{:?}", current.join_mode).to_ascii_lowercase(),
        format!("{:?}", update.join_mode).to_ascii_lowercase(),
    );
    compare(
        "exit_contribution",
        format!("{:?}", current.exit_contribution).to_ascii_lowercase(),
        format!("{:?}", update.exit_contribution).to_ascii_lowercase(),
    );
    compare(
        "exit_contribution_scope",
        format!("{:?}", current.exit_contribution_scope).to_ascii_lowercase(),
        format!("{:?}", update.exit_contribution_scope).to_ascii_lowercase(),
    );
    compare(
        "exit_contribution_mode",
        format!("{:?}", current.exit_contribution_mode).to_ascii_lowercase(),
        format!("{:?}", update.exit_contribution_mode).to_ascii_lowercase(),
    );
    compare(
        "exit_selection_policy",
        serde_json::to_string(
            current
                .exit_selection_policy
                .as_ref()
                .unwrap_or(&record.exit_selection_policy),
        )
        .unwrap_or_default(),
        serde_json::to_string(
            update
                .exit_selection_policy
                .as_ref()
                .unwrap_or(&record.exit_selection_policy),
        )
        .unwrap_or_default(),
    );
    entries
}

/// Build the truthful four-layer preview used by creation and editing. The
/// caller may append capability warnings after comparing declarations with the
/// live `NodeCapabilityRegistrySnapshot`.
pub fn preview_network_profile(
    network_name: &str,
    record: &NetworkRecord,
    expected_revision: u64,
    update: &NetworkProfileUpdate,
    now_unix_ms: u64,
) -> DomainResult<NetworkProfilePreview> {
    update.validate()?;
    let conflict = record.revision != expected_revision;
    let diff = network_profile_diff(record, update);
    let candidate_revision = if diff.is_empty() {
        record.revision
    } else {
        record.revision.saturating_add(1)
    };
    let candidate_document = NetworkPublicProfileDocument {
        schema_version: NETWORK_PUBLIC_PROFILE_SCHEMA_VERSION,
        network_id: record.network_id.clone(),
        public_key: record.public_key.clone(),
        owner: record.owner.clone(),
        name: record.name.clone(),
        purpose: update.purpose.clone(),
        icon: update.icon.clone(),
        language: update.language.clone(),
        region: update.region.clone(),
        tags: canonical_tags(&update.tags)?,
        capability_declarations: canonical_capabilities(&update.capability_declarations)?,
        visibility: update.visibility,
        join_mode: update.join_mode,
        revision: candidate_revision,
        issued_at_unix_ms: now_unix_ms,
        expires_at_unix_ms: now_unix_ms.saturating_add(NETWORK_PUBLIC_PROFILE_VALIDITY_MS),
    };
    candidate_document.validate()?;

    let mut warnings = Vec::new();
    if record.signed_profile.is_none() {
        warnings.push(NetworkProfileWarning::new(
            NetworkProfileWarningCode::UnsignedLegacy,
            "该网络资料来自旧版记录，尚无可验证签名；应用变更后会签发新资料",
        ));
    }
    if record
        .signed_profile
        .as_ref()
        .is_some_and(|profile| profile.document.is_expired_at(now_unix_ms))
    {
        warnings.push(NetworkProfileWarning::new(
            NetworkProfileWarningCode::ProfileExpired,
            "当前公网资料已超过有效期，请重新签发",
        ));
    }
    if conflict {
        warnings.push(NetworkProfileWarning::new(
            NetworkProfileWarningCode::RevisionConflict,
            "网络资料已在别处更新；请重新加载后再预览",
        ));
    }

    let projections =
        network_profile_projections(record, candidate_document, record.signed_profile.clone());
    Ok(NetworkProfilePreview {
        network_name: network_name.into(),
        expected_revision,
        current_revision: record.revision,
        candidate_revision,
        conflict,
        can_apply: !conflict,
        projections,
        diff,
        warnings,
    })
}

pub fn network_profile_projections(
    record: &NetworkRecord,
    candidate: NetworkPublicProfileDocument,
    currently_published: Option<NetworkPublicProfileRecord>,
) -> NetworkProfileProjections {
    let public_profile = candidate.clone();
    let candidate_revision = candidate.revision;
    let fingerprint = blake3::hash(record.public_key.as_str().as_bytes())
        .to_hex()
        .to_string();
    NetworkProfileProjections {
        public_card: NetworkPublicProfileProjection {
            candidate,
            currently_published,
            withheld_categories: vec![
                "member_identity".into(),
                "network_addresses".into(),
                "internal_topology".into(),
                "activity_history".into(),
                "secret_material".into(),
                "invitation_tickets".into(),
            ],
        },
        member_view: NetworkMemberProfileProjection {
            profile: public_profile.clone(),
            member_count: record.members.len(),
            administrator_count: record.administrators.len(),
        },
        administrator_view: NetworkAdminProfileProjection {
            profile: public_profile,
            member_count: record.members.len(),
            administrator_count: record.administrators.len(),
            revision: candidate_revision,
            policy_revision: record.policy_revision,
        },
        local_secret: NetworkLocalSecretProjection {
            identity_present: true,
            public_key_fingerprint: fingerprint,
            storage: "network_identity_file".into(),
            secret_material_included: false,
        },
    }
}
