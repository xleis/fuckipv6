//! Coordinator-owned, self-reported Exit node region metadata.
//!
//! Region is display metadata, not routing or capability evidence. Each
//! authenticated member may only update its own entry, and entries are
//! filtered against the trusted network membership before projection.

use anyhow::{bail, Result};
use fuckipv6_common::domain::{NetworkId, NodeId};
use fuckipv6_common::protocol::ExitNodeRegionEntry;
use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Debug, Clone)]
struct ExitNodeRegionObservation {
    region: String,
    observed_at_unix_ms: u64,
}

#[derive(Default)]
pub(crate) struct ExitNodeRegionRegistry {
    observations: Mutex<BTreeMap<(NetworkId, NodeId), ExitNodeRegionObservation>>,
}

impl ExitNodeRegionRegistry {
    pub(crate) fn observe(
        &self,
        network_id: NetworkId,
        node_id: NodeId,
        region: Option<String>,
        observed_at_unix_ms: u64,
    ) -> Result<()> {
        let normalized = validate_region(region)?;
        let mut observations = self
            .observations
            .lock()
            .map_err(|_| anyhow::anyhow!("exit node region store lock is poisoned"))?;
        match normalized {
            Some(region) => {
                observations.insert(
                    (network_id, node_id),
                    ExitNodeRegionObservation {
                        region,
                        observed_at_unix_ms,
                    },
                );
            }
            None => {
                observations.remove(&(network_id, node_id));
            }
        }
        Ok(())
    }

    pub(crate) fn entries(
        &self,
        network_id: &NetworkId,
        members: &[NodeId],
    ) -> Vec<ExitNodeRegionEntry> {
        let Ok(observations) = self.observations.lock() else {
            return Vec::new();
        };
        observations
            .iter()
            .filter(|((entry_network, node_id), _)| {
                entry_network == network_id && members.contains(node_id)
            })
            .map(|((_, node_id), observation)| ExitNodeRegionEntry {
                node_id: node_id.clone(),
                region: observation.region.clone(),
                observed_at_unix_ms: observation.observed_at_unix_ms,
            })
            .collect()
    }
}

fn validate_region(region: Option<String>) -> Result<Option<String>> {
    let Some(region) = region else {
        return Ok(None);
    };
    let normalized = region.trim().to_ascii_uppercase();
    if normalized.is_empty() {
        return Ok(None);
    }
    if normalized.len() > 32
        || !normalized
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        bail!("exit_region.error.invalid_region");
    }
    Ok(Some(normalized))
}
