use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::ids::{NetworkId, NodeId};
use super::node::NodeHealth;
use super::permissions::NetworkRole;
use super::{DomainError, DomainResult};

/// The fixed first-version capability set. Unknown wire values fail closed at
/// deserialization and are never inferred from a free-form label.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityKind {
    Coordinator,
    Relay,
    Exit,
    File,
}

impl CapabilityKind {
    /// Ring order is stable and shared by Tauri, WebUI and Android.
    pub const ALL: [Self; 4] = [Self::Coordinator, Self::Relay, Self::Exit, Self::File];

    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Coordinator => "coordinator",
            Self::Relay => "relay",
            Self::Exit => "exit",
            Self::File => "file",
        }
    }

    pub const fn icon_token(self) -> &'static str {
        match self {
            Self::Coordinator => "capability.coordinator",
            Self::Relay => "capability.relay",
            Self::Exit => "capability.exit",
            Self::File => "capability.file",
        }
    }

    /// Colors are semantic tokens, not theme-specific hex values.
    pub const fn color_token(self) -> &'static str {
        match self {
            Self::Coordinator => "capability.coordinator",
            Self::Relay => "capability.relay",
            Self::Exit => "capability.exit",
            Self::File => "capability.file",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityState {
    Disabled,
    Starting,
    Enabled,
    Degraded,
    Unavailable,
    Unsupported,
    /// A migrated record may preserve an unreadable state without making the
    /// capability usable. New writes may not create this state.
    Unknown,
}

impl CapabilityState {
    pub fn is_operational(self) -> bool {
        matches!(self, Self::Enabled | Self::Degraded)
    }
}

/// Authorization and disclosure are separate. A member can discover that a
/// capability exists without being allowed to use it.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct CapabilityAuthorization {
    pub discoverable: bool,
    pub usable_by_members: bool,
    pub requires_admin_grant: bool,
}

impl Default for CapabilityAuthorization {
    fn default() -> Self {
        Self {
            discoverable: true,
            usable_by_members: false,
            requires_admin_grant: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct CapabilityLimits {
    pub max_bandwidth_kbps: Option<u64>,
    pub max_connections: Option<u32>,
    pub max_storage_bytes: Option<u64>,
    pub quota_reset_at_unix_ms: Option<u64>,
}

impl CapabilityLimits {
    pub fn validate(&self) -> DomainResult<()> {
        if self.max_bandwidth_kbps == Some(0)
            || self.max_connections == Some(0)
            || self.max_storage_bytes == Some(0)
        {
            return Err(DomainError::invalid_value(
                "capability limits must be positive when present",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct CapabilityRegistration {
    pub network_id: NetworkId,
    pub node_id: NodeId,
    pub kind: CapabilityKind,
    pub state: CapabilityState,
    pub authorization: CapabilityAuthorization,
    pub limits: CapabilityLimits,
    pub health: NodeHealth,
    pub updated_at_unix_ms: u64,
}

impl CapabilityRegistration {
    pub fn validate(&self) -> DomainResult<()> {
        self.limits.validate()?;
        self.health.validate()?;
        if self.state == CapabilityState::Unknown {
            return Err(DomainError::invalid_value(
                "unknown capability state cannot be newly registered",
            ));
        }
        Ok(())
    }

    pub fn is_usable_by(&self, role: NetworkRole, administrator_granted: bool) -> bool {
        if !self.state.is_operational() || !self.authorization.discoverable {
            return false;
        }
        match role {
            NetworkRole::Owner | NetworkRole::Administrator => {
                !self.authorization.requires_admin_grant || administrator_granted
            }
            NetworkRole::Member => {
                self.authorization.usable_by_members
                    && (!self.authorization.requires_admin_grant || administrator_granted)
            }
            // Temporary Coordinators coordinate the existing runtime; they do
            // not gain data-plane or file capability grants.
            NetworkRole::TemporaryCoordinator => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct CapabilityRegistry {
    pub network_id: NetworkId,
    pub registrations: Vec<CapabilityRegistration>,
}

impl CapabilityRegistry {
    pub fn validate(&self) -> DomainResult<()> {
        let mut keys = BTreeSet::new();
        for registration in &self.registrations {
            if registration.network_id != self.network_id {
                return Err(DomainError::invariant(
                    "capability registration belongs to another network",
                ));
            }
            registration.validate()?;
            if !keys.insert((registration.node_id.clone(), registration.kind)) {
                return Err(DomainError::invariant(
                    "duplicate node capability registration",
                ));
            }
        }
        Ok(())
    }

    pub fn find(&self, node_id: &NodeId, kind: CapabilityKind) -> Option<&CapabilityRegistration> {
        self.registrations
            .iter()
            .find(|registration| &registration.node_id == node_id && registration.kind == kind)
    }

    /// Missing and unknown registrations are indistinguishable and unusable.
    pub fn is_usable(
        &self,
        node_id: &NodeId,
        kind: CapabilityKind,
        role: NetworkRole,
        administrator_granted: bool,
    ) -> bool {
        self.find(node_id, kind)
            .is_some_and(|registration| registration.is_usable_by(role, administrator_granted))
    }

    pub fn visible_capabilities(&self, node_id: &NodeId) -> Vec<CapabilityKind> {
        CapabilityKind::ALL
            .into_iter()
            .filter(|kind| {
                self.find(node_id, *kind)
                    .is_some_and(|registration| registration.authorization.discoverable)
            })
            .collect()
    }
}
