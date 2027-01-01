use anyhow::{Context, Result};
use fuckipv6_common::ClientConfig;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;

use crate::config_manager::ConfigManager;

/// How a node should choose the networks it loads at startup.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeNetworkSelection {
    /// Keep the node and its control surfaces running without joining a network.
    None,
    Default,
    All,
    Named(Vec<String>),
}

/// Fully loaded network configuration ready for a network runtime.
#[derive(Debug, Clone)]
pub struct NodeNetworkSpec {
    pub name: String,
    /// Stable network identity from persisted metadata. Legacy configurations
    /// may not have this value until a signed membership is recorded.
    pub network_id: Option<String>,
    pub config_path: PathBuf,
    pub config: ClientConfig,
}

/// Validated startup plan shared by every node entry point.
#[derive(Debug, Clone, Default)]
pub struct NodeRuntimePlan {
    networks: Vec<NodeNetworkSpec>,
}

impl NodeRuntimePlan {
    pub fn load(manager: &ConfigManager, selection: NodeNetworkSelection) -> Result<Self> {
        let persisted = manager.list_networks()?;
        let names = match selection {
            NodeNetworkSelection::None => Vec::new(),
            NodeNetworkSelection::Default => vec![manager
                .get_default_network()?
                .context("未设置默认网络。请指定网络名称或使用 --all")?],
            NodeNetworkSelection::All => manager
                .list_networks()?
                .into_iter()
                .map(|network| network.name)
                .collect(),
            NodeNetworkSelection::Named(names) => {
                if names.is_empty() {
                    anyhow::bail!("至少需要指定一个网络名称");
                }
                names
            }
        };

        let mut seen = HashSet::new();
        let mut networks = Vec::with_capacity(names.len());

        for name in names {
            if !seen.insert(name.clone()) {
                anyhow::bail!("网络重复: {name}");
            }

            let config_path = manager
                .get_network_config(&name)
                .with_context(|| format!("无法加载网络 [{name}] 的配置路径"))?;
            let mut config = ClientConfig::from_file(&config_path)
                .with_context(|| format!("加载网络 [{name}] 配置文件失败"))?;
            // Identity belongs to the node, not to an individual network.
            config.private_key_path = manager.node_identity_path();
            let network_id = persisted
                .iter()
                .find(|network| network.name == name)
                .and_then(|network| network.network_id.clone())
                .or_else(|| {
                    // Networks joined through an invitation or WebUI join keep
                    // their stable identity in the signed membership record
                    // even when legacy network-list metadata has no copy yet.
                    manager
                        .list_joined_memberships()
                        .ok()
                        .and_then(|memberships| {
                            memberships
                                .into_iter()
                                .find(|joined| joined.network_name == name)
                                .map(|joined| joined.membership.network_id.to_string())
                        })
                });
            networks.push(NodeNetworkSpec {
                name,
                network_id,
                config_path,
                config,
            });
        }

        Ok(Self { networks })
    }

    pub fn networks(&self) -> &[NodeNetworkSpec] {
        &self.networks
    }

    pub fn into_networks(self) -> Vec<NodeNetworkSpec> {
        self.networks
    }

    pub fn is_empty(&self) -> bool {
        self.networks.is_empty()
    }

    pub fn len(&self) -> usize {
        self.networks.len()
    }
}
