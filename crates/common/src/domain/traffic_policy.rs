use std::collections::BTreeSet;
use std::net::IpAddr;

use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::application_identity::{
    ApplicationIdentity, ApplicationIdentityCapability, ApplicationIdentityCapabilityState,
    ApplicationIdentityFormat,
};
use super::ids::{ContentHash, NetworkId, NodeId, TrafficRuleId};
use super::traffic_failure::{
    TrafficFailureDecision, TrafficFailureKind, TrafficFailurePolicy, TrafficFailureRouteContext,
};
use super::{DomainError, DomainResult};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TrafficProtocol {
    Tcp,
    Udp,
    Icmp,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(self, port: u16) -> bool {
        self.start <= port && port <= self.end
    }

    fn validate(self) -> DomainResult<()> {
        if self.start == 0 || self.end < self.start {
            return Err(DomainError::invalid_value("traffic port range is invalid"));
        }
        Ok(())
    }
}

/// Canonical, case-insensitive DNS name used for exact host matching. IDNs are
/// normalized to their ASCII A-label form and a single trailing root dot is
/// accepted but not retained.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
#[serde(try_from = "String")]
pub struct DomainName(
    #[schemars(regex(
        pattern = "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
    ))]
    String,
);

impl DomainName {
    pub fn parse(value: impl Into<String>) -> DomainResult<Self> {
        canonical_domain(value.into(), false).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn matches_exact(&self, observed: &str) -> bool {
        self.0 == observed
    }
}

impl TryFrom<String> for DomainName {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<DomainName> for String {
    fn from(value: DomainName) -> Self {
        value.0
    }
}

/// Canonical DNS suffix. A bare domain matches itself and descendant labels;
/// a leading `*.` is accepted only as an explicit spelling of that same
/// complete-label boundary rule. It never performs substring matching.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
#[serde(try_from = "String")]
pub struct DomainSuffix(
    #[schemars(regex(
        pattern = "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
    ))]
    String,
);

impl DomainSuffix {
    pub fn parse(value: impl Into<String>) -> DomainResult<Self> {
        canonical_domain(value.into(), true).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn matches(&self, observed: &str) -> bool {
        observed == self.0
            || observed
                .strip_suffix(&self.0)
                .is_some_and(|prefix| prefix.ends_with('.'))
    }
}

impl TryFrom<String> for DomainSuffix {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<DomainSuffix> for String {
    fn from(value: DomainSuffix) -> Self {
        value.0
    }
}

/// IP/CIDR matcher stored as text at the contract edge for cross-language
/// portability and parsed before policy activation.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
#[serde(try_from = "String")]
pub struct IpCidr(
    #[schemars(regex(pattern = "^[0-9A-Fa-f:.]+/[0-9]{1,3}$|^[0-9A-Fa-f:.]+$"))] String,
);

impl IpCidr {
    pub fn parse(value: impl Into<String>) -> DomainResult<Self> {
        let value = value.into();
        let network = if let Ok(address) = value.parse::<IpAddr>() {
            IpNet::from(address)
        } else {
            value
                .parse::<IpNet>()
                .map_err(|_| DomainError::invalid_value("IP/CIDR matcher is invalid"))?
        };
        Ok(Self(network.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn matches(&self, destination: IpAddr) -> bool {
        let Ok(network) = self.0.parse::<IpNet>() else {
            return false;
        };
        network.contains(&destination)
    }

    fn prefix_len(&self) -> u8 {
        self.0
            .parse::<IpNet>()
            .map_or(0, |network| network.prefix_len())
    }

    fn is_ipv4(&self) -> bool {
        self.0
            .parse::<IpNet>()
            .is_ok_and(|network| network.addr().is_ipv4())
    }
}

impl TryFrom<String> for IpCidr {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<IpCidr> for String {
    fn from(value: IpCidr) -> Self {
        value.0
    }
}

/// Exactly one traffic decision. Network and Exit decisions carry the concrete
/// target in the variant, so a rule can never return an ambiguous set of exits.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum TrafficAction {
    Direct,
    Network(NetworkId),
    Exit(NodeId),
    Reject,
}

/// Who explicitly confirmed the fallback decision for traffic that matches no
/// rule. There is intentionally no default confirmation value.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TrafficDefaultConfirmedBy {
    Owner,
    Administrator,
}

/// A visible, acknowledged fallback. Runtime evaluation must never infer a
/// fallback from a mode, recommendation, or absent rule.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TrafficDefaultPolicy {
    pub action: TrafficAction,
    pub confirmed_by: TrafficDefaultConfirmedBy,
    pub confirmed_at_unix_ms: u64,
}

/// A non-blocking warning attached to a matcher. Invalid or ambiguous values
/// are rejected by `validate`; these codes describe valid rules whose scope is
/// intentionally or accidentally broad and must be shown before activation.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrafficMatchRisk {
    AlwaysMatches,
    AnyDestination,
    AnyPort,
    AnyProtocol,
    AnyApplication,
    BroadCidr { cidr: String, prefix_len: u8 },
    FullPortRange { start: u16, end: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TrafficRuleRisk {
    pub rule_id: TrafficRuleId,
    pub priority: u32,
    pub enabled: bool,
    pub risks: Vec<TrafficMatchRisk>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TrafficMatch {
    /// Exact, normalized DNS names. This condition never parses or compares IP
    /// literals and never matches a subdomain.
    #[serde(default)]
    pub exact_domains: Vec<DomainName>,
    /// Complete-label DNS suffix match, for example `example.com` also matches
    /// `www.example.com` but never `notexample.com` or `example.com.evil`.
    #[serde(default)]
    pub domain_suffixes: Vec<DomainSuffix>,
    /// Exact IP values are canonicalized as `/32` or `/128`; CIDRs are matched
    /// only against the observed destination IP.
    #[serde(default)]
    pub destination_cidrs: Vec<IpCidr>,
    #[serde(default)]
    pub destination_ports: Vec<PortRange>,
    #[serde(default)]
    pub protocols: Vec<TrafficProtocol>,
    #[serde(default)]
    pub applications: Vec<ApplicationIdentity>,
}

impl TrafficMatch {
    pub fn validate(&self) -> DomainResult<()> {
        if self.exact_domains.len() > 256
            || self.domain_suffixes.len() > 256
            || self.destination_cidrs.len() > 256
            || self.destination_ports.len() > 256
            || self.protocols.len() > 8
            || self.applications.len() > 256
        {
            return Err(DomainError::invariant("traffic matcher is too large"));
        }
        if has_duplicates(&self.exact_domains)
            || has_duplicates(&self.domain_suffixes)
            || has_duplicates(&self.destination_cidrs)
            || has_duplicates(&self.destination_ports)
            || has_duplicates(&self.protocols)
            || has_duplicates(&self.applications)
        {
            return Err(DomainError::invariant(
                "traffic matcher contains duplicate values",
            ));
        }
        for port in &self.destination_ports {
            port.validate()?;
        }
        for application in &self.applications {
            application.validate()?;
            if application.is_unknown() {
                return Err(DomainError::new(
                    "domain.application_identity_unknown_matcher",
                    "unknown application identity cannot be used as a positive rule condition",
                ));
            }
        }
        Ok(())
    }

    /// Check the same platform capability used to enable the UI selector.
    /// Disabled capabilities and formats not supported by that platform reject
    /// an application condition instead of silently compiling it into a rule
    /// that can never match.
    pub fn validate_for_application_capability(
        &self,
        capability: &ApplicationIdentityCapability,
    ) -> DomainResult<()> {
        self.validate()?;
        capability.validate()?;
        if self.applications.is_empty() {
            return Ok(());
        }
        if !capability.is_enabled() {
            let explanation = capability
                .disabled_explanation()
                .unwrap_or("application identity capability is unavailable");
            let code = match &capability.state {
                ApplicationIdentityCapabilityState::Unavailable(_) => {
                    "domain.application_identity_unavailable"
                }
                ApplicationIdentityCapabilityState::Unsupported(_) => {
                    "domain.application_identity_unsupported"
                }
                ApplicationIdentityCapabilityState::Available => {
                    unreachable!("enabled capability returned no formats")
                }
            };
            return Err(DomainError::new(code, explanation));
        }
        for application in &self.applications {
            let format = application.format().ok_or_else(|| {
                DomainError::new(
                    "domain.application_identity_unknown_matcher",
                    "unknown application identity cannot be used as a positive rule condition",
                )
            })?;
            if !capability.formats.contains(&format) {
                return Err(DomainError::new(
                    "domain.application_identity_format_unsupported",
                    format!(
                        "{} is not available as an application identity on {:?}",
                        format_name(format),
                        capability.platform
                    ),
                ));
            }
        }
        Ok(())
    }

    pub fn matches(&self, flow: &TrafficFlow) -> bool {
        let domain_matches = (self.exact_domains.is_empty() && self.domain_suffixes.is_empty())
            || flow.domain.as_ref().is_some_and(|domain| {
                self.exact_domains
                    .iter()
                    .any(|exact| exact.matches_exact(domain.as_str()))
                    || self
                        .domain_suffixes
                        .iter()
                        .any(|suffix| suffix.matches(domain.as_str()))
            });
        let cidr_matches = self.destination_cidrs.is_empty()
            || self
                .destination_cidrs
                .iter()
                .any(|cidr| cidr.matches(flow.destination_ip));
        let port_matches = self.destination_ports.is_empty()
            || (flow.protocol != TrafficProtocol::Icmp
                && self
                    .destination_ports
                    .iter()
                    .any(|range| range.contains(flow.destination_port)));
        let protocol_matches = self.protocols.is_empty() || self.protocols.contains(&flow.protocol);
        let application_matches = self.applications.is_empty()
            || self
                .applications
                .iter()
                .any(|application| application.matches(&flow.application));
        domain_matches && cidr_matches && port_matches && protocol_matches && application_matches
    }

    pub fn is_empty(&self) -> bool {
        self.exact_domains.is_empty()
            && self.domain_suffixes.is_empty()
            && self.destination_cidrs.is_empty()
            && self.destination_ports.is_empty()
            && self.protocols.is_empty()
            && self.applications.is_empty()
    }

    pub fn risks(&self) -> Vec<TrafficMatchRisk> {
        if self.is_empty() {
            return vec![TrafficMatchRisk::AlwaysMatches];
        }

        let mut risks = Vec::new();
        if self.exact_domains.is_empty()
            && self.domain_suffixes.is_empty()
            && self.destination_cidrs.is_empty()
        {
            risks.push(TrafficMatchRisk::AnyDestination);
        }
        if self.destination_ports.is_empty() {
            risks.push(TrafficMatchRisk::AnyPort);
        }
        if self.protocols.is_empty() {
            risks.push(TrafficMatchRisk::AnyProtocol);
        }
        if self.applications.is_empty() {
            risks.push(TrafficMatchRisk::AnyApplication);
        }
        for cidr in &self.destination_cidrs {
            let prefix_len = cidr.prefix_len();
            if (cidr.is_ipv4() && prefix_len <= 8) || (!cidr.is_ipv4() && prefix_len <= 32) {
                risks.push(TrafficMatchRisk::BroadCidr {
                    cidr: cidr.as_str().to_string(),
                    prefix_len,
                });
            }
        }
        for port in &self.destination_ports {
            if port.start == 1 && port.end == u16::MAX {
                risks.push(TrafficMatchRisk::FullPortRange {
                    start: port.start,
                    end: port.end,
                });
            }
        }
        risks
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TrafficRule {
    pub rule_id: TrafficRuleId,
    pub priority: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub matcher: TrafficMatch,
    pub action: TrafficAction,
    #[serde(default)]
    pub description: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TrafficFlow {
    pub domain: Option<DomainName>,
    pub destination_ip: IpAddr,
    pub destination_port: u16,
    pub protocol: TrafficProtocol,
    pub application: ApplicationIdentity,
}

impl TrafficFlow {
    fn validate(&self) -> DomainResult<()> {
        if self.destination_port == 0 {
            return Err(DomainError::invalid_value(
                "traffic destination port must be positive",
            ));
        }
        self.application.validate()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TrafficPolicy {
    pub node_id: NodeId,
    pub revision: u64,
    pub default_policy: TrafficDefaultPolicy,
    /// Failure handling is part of the policy revision, not an ambient mode.
    /// Missing values deserialize to the fail-closed default.
    #[serde(default)]
    pub failure_policy: TrafficFailurePolicy,
    #[serde(default)]
    pub rules: Vec<TrafficRule>,
}

impl TrafficPolicy {
    pub fn validate(&self) -> DomainResult<()> {
        if self.revision == 0 {
            return Err(DomainError::invalid_value(
                "traffic policy revision must be positive",
            ));
        }
        self.validate_default_policy()?;
        self.failure_policy.validate()?;
        let mut rule_ids = BTreeSet::new();
        for (index, rule) in self.rules.iter().enumerate() {
            rule.matcher.validate()?;
            if !rule_ids.insert(&rule.rule_id) {
                return Err(DomainError::invariant("duplicate traffic rule id"));
            }
            let expected_priority = u32::try_from(index + 1).map_err(|_| {
                DomainError::invalid_value("traffic policy contains too many rules")
            })?;
            if rule.priority != expected_priority {
                return Err(DomainError::invariant(
                    "traffic rule priority must match its visible order",
                ));
            }
            if matches!(&rule.action, TrafficAction::Exit(exit) if exit == &self.node_id) {
                return Err(DomainError::invariant(
                    "traffic policy cannot route a node through itself",
                ));
            }
            if rule.description.len() > 256 {
                return Err(DomainError::invalid_value(
                    "traffic rule description is too long",
                ));
            }
        }
        Ok(())
    }

    fn validate_default_policy(&self) -> DomainResult<()> {
        if self.default_policy.confirmed_at_unix_ms == 0 {
            return Err(DomainError::new(
                "domain.traffic_default_unconfirmed",
                "traffic default policy must be explicitly confirmed",
            ));
        }
        if matches!(
            &self.default_policy.action,
            TrafficAction::Exit(exit) if exit == &self.node_id
        ) {
            return Err(DomainError::invariant(
                "traffic policy cannot route a node through itself",
            ));
        }
        Ok(())
    }

    /// Return structured, non-blocking scope warnings after validating every
    /// rule. The policy remains applicable, but UI and API callers must surface
    /// these warnings before activation rather than silently accepting an
    /// unconditional or very broad rule.
    pub fn risk_report(&self) -> DomainResult<Vec<TrafficRuleRisk>> {
        self.validate()?;
        Ok(self
            .rules
            .iter()
            .map(|rule| TrafficRuleRisk {
                rule_id: rule.rule_id.clone(),
                priority: rule.priority,
                enabled: rule.enabled,
                risks: rule.matcher.risks(),
            })
            .collect())
    }

    pub fn evaluate(&self, flow: &TrafficFlow) -> DomainResult<TrafficDecision> {
        self.validate()?;
        flow.validate()?;
        // Vector order is the exact order shown by every UI and serialized by
        // the API. Priority validation above prevents a second hidden order.
        for rule in self.rules.iter().filter(|rule| rule.enabled) {
            if rule.matcher.matches(flow) {
                return Ok(TrafficDecision {
                    action: rule.action.clone(),
                    matched_rule: Some(rule.rule_id.clone()),
                    reason: TrafficDecisionReason::FirstMatch,
                });
            }
        }
        Ok(TrafficDecision {
            action: self.default_policy.action.clone(),
            matched_rule: None,
            reason: TrafficDecisionReason::Default,
        })
    }

    /// Evaluate the failure policy that is versioned with this traffic
    /// policy. The UI must call this method for previews and the runtime must
    /// call the same method after a real failure.
    pub fn decide_failure(
        &self,
        route: &TrafficFailureRouteContext,
        failure: TrafficFailureKind,
    ) -> DomainResult<TrafficFailureDecision> {
        self.validate()?;
        self.failure_policy.decide(route, failure)
    }

    pub fn preview_failure_policy(
        &self,
        route: &TrafficFailureRouteContext,
    ) -> DomainResult<Vec<TrafficFailureDecision>> {
        self.validate()?;
        self.failure_policy.preview(route)
    }

    pub fn content_hash(&self) -> DomainResult<ContentHash> {
        let bytes = serde_json::to_vec(self)
            .map_err(|_| DomainError::invalid_value("traffic policy cannot be encoded"))?;
        Ok(ContentHash::from_bytes(&bytes))
    }

    /// Atomically validate a candidate against the current policy. The caller
    /// commits only on success, so a rejected update leaves the old policy live.
    pub fn validate_successor(&self, candidate: &TrafficPolicy) -> DomainResult<()> {
        self.validate()?;
        candidate.validate()?;
        if candidate.node_id != self.node_id {
            return Err(DomainError::invariant(
                "traffic policy candidate belongs to another node",
            ));
        }
        if candidate.revision <= self.revision {
            return Err(DomainError::new(
                "domain.traffic_policy_rollback",
                "traffic policy revision must increase",
            ));
        }
        Ok(())
    }

    /// Reorder rules by stable IDs using optimistic concurrency. The expected
    /// revision must still equal the current revision, and every rule ID must
    /// appear exactly once. The returned policy is a validated successor; this
    /// method never mutates the live policy in place.
    pub fn with_reordered_rules(
        &self,
        expected_revision: u64,
        ordered_rule_ids: &[TrafficRuleId],
    ) -> DomainResult<TrafficPolicy> {
        self.validate()?;
        if expected_revision != self.revision {
            return Err(DomainError::new(
                "domain.traffic_policy_concurrent_update",
                "traffic policy was modified after it was read",
            ));
        }
        if ordered_rule_ids.len() != self.rules.len() {
            return Err(DomainError::invalid_value(
                "reordered traffic rules must include every existing rule",
            ));
        }
        let mut seen = BTreeSet::new();
        let mut ordered = Vec::with_capacity(self.rules.len());
        for rule_id in ordered_rule_ids {
            if !seen.insert(rule_id) {
                return Err(DomainError::invariant(
                    "reordered traffic rules contain a duplicate id",
                ));
            }
            let rule = self
                .rules
                .iter()
                .find(|rule| &rule.rule_id == rule_id)
                .ok_or_else(|| {
                    DomainError::invalid_value("reordered traffic rule id is unknown")
                })?;
            ordered.push(rule.clone());
        }
        for (index, rule) in ordered.iter_mut().enumerate() {
            rule.priority = u32::try_from(index + 1).map_err(|_| {
                DomainError::invalid_value("traffic policy contains too many rules")
            })?;
        }
        let candidate = TrafficPolicy {
            node_id: self.node_id.clone(),
            revision: self
                .revision
                .checked_add(1)
                .ok_or_else(|| DomainError::invalid_value("traffic policy revision overflowed"))?,
            default_policy: self.default_policy.clone(),
            failure_policy: self.failure_policy.clone(),
            rules: ordered,
        };
        self.validate_successor(&candidate)?;
        Ok(candidate)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficDecisionReason {
    FirstMatch,
    Default,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TrafficDecision {
    pub action: TrafficAction,
    pub matched_rule: Option<TrafficRuleId>,
    pub reason: TrafficDecisionReason,
}

fn format_name(format: ApplicationIdentityFormat) -> &'static str {
    match format {
        ApplicationIdentityFormat::ExecutablePath => "executable_path",
        ApplicationIdentityFormat::PackageId => "package_id",
    }
}

fn canonical_domain(value: String, allow_wildcard_suffix: bool) -> DomainResult<String> {
    if value.is_empty() || value.trim() != value || value.contains('\0') {
        return Err(DomainError::invalid_value("traffic domain is invalid"));
    }
    let value = if allow_wildcard_suffix {
        value.strip_prefix("*.").unwrap_or(&value)
    } else {
        &value
    };
    if value.is_empty() || value.contains('*') {
        return Err(DomainError::invalid_value("traffic domain is invalid"));
    }
    let value = value.strip_suffix('.').unwrap_or(value);
    if value.is_empty() || value.ends_with('.') || value.parse::<IpAddr>().is_ok() {
        return Err(DomainError::invalid_value("traffic domain is invalid"));
    }
    let ascii = idna::domain_to_ascii(value)
        .map_err(|_| DomainError::invalid_value("traffic domain is invalid"))?
        .to_ascii_lowercase();
    if ascii.len() > 253
        || ascii.is_empty()
        || ascii.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(DomainError::invalid_value("traffic domain is invalid"));
    }
    Ok(ascii)
}

fn has_duplicates<T: Ord>(values: &[T]) -> bool {
    let mut seen = BTreeSet::new();
    values.iter().any(|value| !seen.insert(value))
}
