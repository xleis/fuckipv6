use crate::config_transaction::{
    ConfigurationApplyResult, ConfigurationDocument, ConfigurationHistoryEntry,
    ConfigurationPreview, ConfigurationTransactionError, ConfigurationTransactionStore,
};
use anyhow::{Context, Result};
use fs2::FileExt;
use fuckipv6_common::domain::{
    preview_network_profile, AuditEntry, AuditId, AuditLog, AuditOutcome, ContentHash,
    JoinTermsAck, MembershipRole, MembershipTerms, NetworkCreateProfile, NetworkId,
    NetworkMembership, NetworkProfileApplyResult, NetworkProfileDiffEntry, NetworkProfilePreview,
    NetworkProfileUpdate, NetworkRecord, NodeId as DomainNodeId, OperationId, PublicKey,
    NETWORK_PUBLIC_PROFILE_VALIDITY_MS,
};
use fuckipv6_common::i18n::LanguagePreference;
use fuckipv6_common::{ClientConfig, Identity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const NODE_IDENTITY_FILE: &str = "node_identity.pem";
const NODE_METADATA_FILE: &str = "node_identity.json";
const NETWORK_IDENTITY_FILE: &str = "network_identity.pem";
const NETWORK_RECORD_FILE: &str = "network.json";
const NETWORK_GOVERNANCE_FILE: &str = "governance.json";
const JOINED_MEMBERSHIPS_FILE: &str = "memberships.json";
const JOINED_MEMBERSHIPS_SCHEMA_VERSION: u16 = 1;

/// 网络配置信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub name: String,
    pub coordinator_url: String,
    pub created_at: String,
    pub last_used: String,
    /// Stable network identifier derived from the network public key. Legacy
    /// joined networks do not have this metadata yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Whether this node owns and must restore the embedded signaling/relay
    /// services for this network.
    #[serde(default)]
    pub owns_embedded_services: bool,
    /// The concrete listening ports are persisted after the services bind so a
    /// restart can restore the same invitation endpoint. `None` keeps old
    /// network-list files readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signaling_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_port: Option<u16>,
    /// Owner intent for providing Relay service. This is deliberately separate
    /// from `owns_embedded_services`: disabling Relay must not stop signaling.
    #[serde(default = "default_relay_enabled")]
    pub relay_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_pool: Option<String>,
}

fn default_relay_enabled() -> bool {
    true
}

/// 网络配置列表
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkList {
    pub networks: HashMap<String, NetworkConfig>,
    pub default_network: Option<String>,
}

/// Durable local relationship between a configured network directory and the
/// stable network membership it represents. Membership state is deliberately
/// separate from connection/runtime state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct JoinedNetworkMembership {
    pub network_name: String,
    pub membership: NetworkMembership,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinedMembershipFile {
    #[serde(default = "joined_membership_schema_version")]
    schema_version: u16,
    #[serde(default)]
    memberships: BTreeMap<String, JoinedNetworkMembership>,
}

impl Default for JoinedMembershipFile {
    fn default() -> Self {
        Self {
            schema_version: JOINED_MEMBERSHIPS_SCHEMA_VERSION,
            memberships: BTreeMap::new(),
        }
    }
}

fn joined_membership_schema_version() -> u16 {
    JOINED_MEMBERSHIPS_SCHEMA_VERSION
}

/// A successfully persisted owner-created network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedOwnedNetwork {
    pub config_path: PathBuf,
    pub record: NetworkRecord,
}

/// Stable, adapter-mappable reasons for a failed network creation attempt.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetworkCreationError {
    #[error("网络资料无效: {0}")]
    Invalid(String),
    #[error("网络名称已存在: {0}")]
    DuplicateName(String),
    #[error("网络 ID 已存在: {0}")]
    DuplicateId(String),
    #[error("无权创建网络: {0}")]
    PermissionDenied(String),
    #[error("网络持久化失败: {0}")]
    Storage(String),
}

/// Stable, adapter-mappable profile preview/update failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetworkProfileError {
    #[error("网络资料无效: {0}")]
    Invalid(String),
    #[error("网络资料版本冲突: 期望 {expected}，当前 {actual}")]
    RevisionConflict { expected: u64, actual: u64 },
    #[error("网络资料不存在: {0}")]
    NotFound(String),
    #[error("网络资料持久化失败: {0}")]
    Storage(String),
    #[error("网络资料写入失败且无法恢复上一版: {write}; {restore}")]
    RestoreFailed { write: String, restore: String },
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Node-wide metadata that is independent from any one joined network.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    /// Preset avatar token selected by the node owner (for example `cat`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    avatar: Option<String>,
    #[serde(default)]
    language: LanguagePreference,
    /// Unix timestamp of the current node identity. Legacy metadata is migrated
    /// once from the identity file's modification time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity_created_at_unix_ms: Option<u64>,
    /// Durable node-owner intent for serving Exit traffic. Network role
    /// configuration is separate and can never turn this back on remotely.
    #[serde(default, skip_serializing_if = "is_false")]
    local_exit_enabled: bool,
}

/// 配置管理器
#[derive(Clone)]
pub struct ConfigManager {
    config_dir: PathBuf,
}

impl ConfigManager {
    /// 创建配置管理器
    pub fn new() -> Result<Self> {
        let config_dir = Self::get_config_dir()?;

        // 确保配置目录存在
        std::fs::create_dir_all(&config_dir).context("无法创建配置目录")?;

        Ok(Self { config_dir })
    }

    /// Create a manager rooted at an explicit directory.
    ///
    /// This is used by embedders and tests that must not touch the user's
    /// default configuration directory.
    pub fn new_for_dir(config_dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&config_dir).context("无法创建配置目录")?;
        Ok(Self { config_dir })
    }

    /// Read-only root used for node-local protected state.
    pub(crate) fn config_dir(&self) -> &std::path::Path {
        &self.config_dir
    }

    /// 获取配置目录
    fn get_config_dir() -> Result<PathBuf> {
        #[cfg(windows)]
        {
            let configured = std::env::var_os("FUCKIPV6_CONFIG_DIR");
            let xdg_config = std::env::var_os("XDG_CONFIG_HOME");
            let home = std::env::var_os("HOME");
            if configured.is_none() && xdg_config.is_none() && home.is_none() {
                if let Some(dir) = windows_default_config_dir() {
                    return Ok(dir);
                }
            }
            return Self::resolve_config_dir(configured, xdg_config, home);
        }
        #[cfg(not(windows))]
        {
            Self::resolve_config_dir(
                std::env::var_os("FUCKIPV6_CONFIG_DIR"),
                std::env::var_os("XDG_CONFIG_HOME"),
                std::env::var_os("HOME"),
            )
        }
    }

    fn resolve_config_dir(
        configured: Option<OsString>,
        xdg_config: Option<OsString>,
        home: Option<OsString>,
    ) -> Result<PathBuf> {
        // Service managers need a fixed, writable configuration root that is
        // independent of the invoking user's desktop session.
        if let Some(configured) = configured {
            return Ok(PathBuf::from(configured));
        }

        // 优先使用 $XDG_CONFIG_HOME/fuckipv6
        if let Some(xdg_config) = xdg_config {
            return Ok(PathBuf::from(xdg_config).join("fuckipv6"));
        }

        // 其次使用 $HOME/.config/fuckipv6
        if let Some(home) = home {
            return Ok(PathBuf::from(home).join(".config").join("fuckipv6"));
        }

        anyhow::bail!("无法确定配置目录位置")
    }

    /// 获取网络配置目录
    fn get_network_dir(&self, network_name: &str) -> PathBuf {
        self.config_dir.join(network_name)
    }

    fn validate_network_name(network_name: &str) -> Result<()> {
        if network_name.is_empty() {
            anyhow::bail!("网络名称不能为空");
        }

        if network_name == "." || network_name == ".." {
            anyhow::bail!("网络名称不能为 '.' 或 '..'");
        }

        if network_name
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
        {
            anyhow::bail!("网络名称只能包含字母、数字、'.'、'-' 和 '_'");
        }

        Ok(())
    }

    /// 获取网络列表文件路径
    fn get_networks_file(&self) -> PathBuf {
        self.config_dir.join("networks.json")
    }

    fn joined_memberships_path(&self) -> PathBuf {
        self.config_dir.join(JOINED_MEMBERSHIPS_FILE)
    }

    fn joined_memberships_lock_path(&self) -> PathBuf {
        self.config_dir.join(".memberships.lock")
    }

    fn lock_joined_memberships(&self) -> Result<std::fs::File> {
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.joined_memberships_lock_path())
            .context("无法打开本地成员关系锁")?;
        lock_file.lock_exclusive().context("无法锁定本地成员关系")?;
        Ok(lock_file)
    }

    fn load_joined_membership_file(&self) -> Result<JoinedMembershipFile> {
        let path = self.joined_memberships_path();
        let content = match std::fs::read(&path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(JoinedMembershipFile::default());
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("无法读取本地成员关系: {}", path.display()))
            }
        };
        let file: JoinedMembershipFile = serde_json::from_slice(&content)
            .with_context(|| format!("无法解析本地成员关系: {}", path.display()))?;
        if file.schema_version != JOINED_MEMBERSHIPS_SCHEMA_VERSION {
            anyhow::bail!("不支持的本地成员关系版本: {}", file.schema_version);
        }
        Ok(file)
    }

    fn persist_joined_membership_file(&self, file: &JoinedMembershipFile) -> Result<()> {
        let path = self.joined_memberships_path();
        let previous = if path.is_file() {
            Some(
                std::fs::read(&path)
                    .with_context(|| format!("无法备份本地成员关系: {}", path.display()))?,
            )
        } else {
            None
        };
        if let Err(error) = write_json_atomic(&path, file) {
            let rollback = match previous {
                Some(previous) => write_bytes_atomic(&path, &previous),
                None if path.is_file() => std::fs::remove_file(&path)
                    .with_context(|| format!("无法回滚本地成员关系: {}", path.display())),
                None => Ok(()),
            };
            return match rollback {
                Ok(()) => Err(error),
                Err(rollback_error) => Err(error).context(format!(
                    "本地成员关系写入失败且回滚失败: {rollback_error:#}"
                )),
            };
        }
        Ok(())
    }

    /// Read the durable membership projections without consulting runtime or
    /// discovery state. The file is replaced atomically, so readers never see a
    /// partial JSON document.
    pub(crate) fn list_joined_memberships(&self) -> Result<Vec<JoinedNetworkMembership>> {
        let _lock = self.lock_joined_memberships()?;
        Ok(self
            .load_joined_membership_file()?
            .memberships
            .into_values()
            .collect())
    }

    pub(crate) fn joined_membership(
        &self,
        network_id: &str,
    ) -> Result<Option<JoinedNetworkMembership>> {
        let network_id = NetworkId::parse(network_id.to_owned())
            .map_err(|error| anyhow::anyhow!("网络 ID 格式无效: {error}"))?;
        let _lock = self.lock_joined_memberships()?;
        Ok(self
            .load_joined_membership_file()?
            .memberships
            .get(network_id.as_str())
            .cloned())
    }

    pub(crate) fn joined_membership_for_network_name(
        &self,
        network_name: &str,
    ) -> Result<Option<JoinedNetworkMembership>> {
        Self::validate_network_name(network_name)?;
        let _lock = self.lock_joined_memberships()?;
        Ok(self
            .load_joined_membership_file()?
            .memberships
            .into_values()
            .find(|joined| joined.network_name == network_name))
    }

    /// Persist one accepted local membership. Repeating the same join returns
    /// the existing non-terminal record without changing the file. Terminal
    /// records may be replaced by a new explicit join.
    pub(crate) fn upsert_joined_membership(
        &self,
        network_name: &str,
        membership: NetworkMembership,
    ) -> Result<(JoinedNetworkMembership, bool)> {
        Self::validate_network_name(network_name)?;
        membership.validate().context("本地成员关系无效")?;
        if membership.state != fuckipv6_common::domain::MembershipState::Accepted {
            anyhow::bail!("只能持久化已接受的本地成员关系");
        }
        let network_id = membership.network_id.as_str().to_owned();
        let _lock = self.lock_joined_memberships()?;
        let mut file = self.load_joined_membership_file()?;
        if let Some(existing) = file.memberships.get(&network_id) {
            if existing.membership.node_id != membership.node_id {
                anyhow::bail!("网络 [{network_id}] 的本地成员关系属于其他节点身份");
            }
            if !existing.membership.state.is_terminal() {
                return Ok((existing.clone(), false));
            }
        }
        let stored = JoinedNetworkMembership {
            network_name: network_name.to_owned(),
            membership,
        };
        file.memberships.insert(network_id, stored.clone());
        self.persist_joined_membership_file(&file)?;
        Ok((stored, true))
    }

    /// Persist the creator's accepted membership for an owner-scoped network.
    ///
    /// Creating a network is the owner's admission decision. The durable
    /// membership still carries an acknowledgement of the exact initial terms
    /// so later policy projections and policy-migration checks have the same
    /// provenance as an invited member.
    pub(crate) fn persist_owned_network_membership(
        &self,
        record: &NetworkRecord,
    ) -> Result<JoinedNetworkMembership> {
        let identity = self.load_node_identity()?;
        let node_id = DomainNodeId::from_public_key(&identity.public_key_bytes());
        if record.owner != node_id {
            anyhow::bail!("网络所有者与当前节点身份不一致");
        }

        let now_unix_ms = unix_time_ms().max(record.updated_at_unix_ms).max(1);
        let terms = record.membership_terms();
        let terms_hash = terms
            .content_hash()
            .context("计算网络初始成员条款哈希失败")?;
        let mut membership = NetworkMembership::new(
            record.network_id.clone(),
            node_id,
            MembershipRole::Owner,
            now_unix_ms,
        );
        membership
            .begin_apply(
                terms,
                JoinTermsAck {
                    terms_hash,
                    acknowledged_at_unix_ms: now_unix_ms,
                },
                now_unix_ms,
            )
            .context("记录网络所有者初始成员条款失败")?;
        membership
            .accept(now_unix_ms)
            .context("接受网络所有者初始成员关系失败")?;
        let (stored, _) = self.upsert_joined_membership(&record.name, membership)?;
        Ok(stored)
    }

    /// Persist signed policy observations for joined memberships. A single
    /// lock and atomic replacement cover the whole batch so a partial policy
    /// refresh cannot leave memberships disagreeing with each other.
    pub(crate) fn observe_joined_membership_policies(
        &self,
        current_terms: &BTreeMap<String, MembershipTerms>,
        now_unix_ms: u64,
    ) -> Result<bool> {
        if current_terms.is_empty() {
            return Ok(false);
        }
        let _lock = self.lock_joined_memberships()?;
        let mut file = self.load_joined_membership_file()?;
        let mut changed = false;
        for (network_id, terms) in current_terms {
            if let Some(joined) = file.memberships.get_mut(network_id) {
                changed |= joined
                    .membership
                    .observe_current_terms(terms.clone(), now_unix_ms)
                    .context("记录本地成员关系策略变更失败")?;
            }
        }
        if changed {
            self.persist_joined_membership_file(&file)?;
        }
        Ok(changed)
    }

    /// Re-confirm the exact current terms for one existing membership. The
    /// network ID and expected hash pin the decision against policy changes.
    pub(crate) fn acknowledge_joined_membership_policy(
        &self,
        network_id: &str,
        expected_terms_hash: &ContentHash,
        ack: JoinTermsAck,
        now_unix_ms: u64,
    ) -> Result<JoinedNetworkMembership> {
        let network_id = NetworkId::parse(network_id.to_owned())
            .map_err(|error| anyhow::anyhow!("网络 ID 格式无效: {error}"))?;
        let _lock = self.lock_joined_memberships()?;
        let mut file = self.load_joined_membership_file()?;
        let joined = file
            .memberships
            .get_mut(network_id.as_str())
            .ok_or_else(|| anyhow::anyhow!("本地不存在该网络的成员关系"))?;
        joined
            .membership
            .acknowledge_current_terms(expected_terms_hash, ack, now_unix_ms)
            .context("确认本地成员关系策略失败")?;
        joined.membership.validate().context("本地成员关系无效")?;
        let stored = joined.clone();
        self.persist_joined_membership_file(&file)?;
        Ok(stored)
    }

    /// Remove only one stable network membership. Other network relationships
    /// remain byte-for-byte equivalent in the persisted file.
    pub(crate) fn remove_joined_membership(
        &self,
        network_id: &str,
    ) -> Result<Option<JoinedNetworkMembership>> {
        let network_id = NetworkId::parse(network_id.to_owned())
            .map_err(|error| anyhow::anyhow!("网络 ID 格式无效: {error}"))?;
        let _lock = self.lock_joined_memberships()?;
        let mut file = self.load_joined_membership_file()?;
        let removed = file.memberships.remove(network_id.as_str());
        if removed.is_some() {
            self.persist_joined_membership_file(&file)?;
        }
        Ok(removed)
    }

    /// Stable node identity shared by every network hosted by this node.
    pub(crate) fn node_identity_path(&self) -> PathBuf {
        self.config_dir.join(NODE_IDENTITY_FILE)
    }

    /// Per-network coordinator configuration, including the persistent blacklist.
    pub(crate) fn coordinator_config_path(&self, network_name: &str) -> Result<PathBuf> {
        Self::validate_network_name(network_name)?;
        Ok(self.get_network_dir(network_name).join("coordinator.toml"))
    }

    /// Load or create the node-wide signing identity.
    pub(crate) fn load_node_identity(&self) -> Result<Identity> {
        crate::owner_security::rotation::load_reconciled_identity(self)
    }

    fn load_node_metadata(&self) -> Result<NodeMetadata> {
        let metadata_path = self.config_dir.join(NODE_METADATA_FILE);
        if !metadata_path.exists() {
            return Ok(NodeMetadata::default());
        }
        let content = std::fs::read_to_string(&metadata_path)
            .with_context(|| format!("无法读取节点元数据: {}", metadata_path.display()))?;
        serde_json::from_str(&content)
            .with_context(|| format!("无法解析节点元数据: {}", metadata_path.display()))
    }

    fn save_node_metadata(&self, metadata: &NodeMetadata) -> Result<()> {
        let metadata_path = self.config_dir.join(NODE_METADATA_FILE);
        let content = serde_json::to_string_pretty(metadata).context("无法序列化节点元数据")?;
        let temporary_file =
            metadata_path.with_extension(format!("json.tmp-{}", std::process::id()));
        std::fs::write(&temporary_file, content)
            .with_context(|| format!("无法写入临时节点元数据: {}", temporary_file.display()))?;
        if let Err(error) = std::fs::rename(&temporary_file, &metadata_path) {
            let _ = std::fs::remove_file(&temporary_file);
            return Err(error)
                .with_context(|| format!("无法替换节点元数据: {}", metadata_path.display()));
        }
        Ok(())
    }

    /// Load the display name from node-wide metadata, generating a stable
    /// default from the operating-system account when none was set.
    ///
    /// The generated name is written back once so later snapshots, topology
    /// broadcasts and the identity page all agree on it. A write failure must
    /// never break snapshot construction, so persistence is best-effort.
    pub(crate) fn node_display_name(&self) -> Result<Option<String>> {
        if let Some(name) = normalize_display_name(self.load_node_metadata()?.display_name)? {
            return Ok(Some(name));
        }
        let generated = default_display_name().or_else(|| self.fallback_display_name());
        if let Some(name) = generated.as_deref() {
            let _ = self.set_node_display_name(Some(name));
        }
        Ok(generated)
    }

    /// Last readable name when the operating system exposes neither an account
    /// nor a host name: the stable node id prefix, so a node is never
    /// represented by a bare identifier only.
    fn fallback_display_name(&self) -> Option<String> {
        let identity = self.load_node_identity().ok()?;
        let node_id = DomainNodeId::from_public_key(&identity.public_key_bytes());
        let raw = node_id
            .as_str()
            .strip_prefix("node_")
            .unwrap_or(node_id.as_str());
        let short = raw.chars().take(8).collect::<String>();
        let name = sanitize_display_name(&short);
        (!name.is_empty()).then_some(name)
    }

    /// Return the stable creation time for the current node identity.
    ///
    /// Metadata written by older releases has no timestamp. In that case the
    /// identity file's modification time is the best available evidence; it is
    /// persisted immediately so later metadata edits and reopen operations do
    /// not make the displayed creation time drift.
    pub(crate) fn node_identity_created_at_unix_ms(&self) -> Result<u64> {
        let mut metadata = self.load_node_metadata()?;
        if let Some(created_at) = metadata.identity_created_at_unix_ms {
            return Ok(created_at);
        }

        let identity_path = self.node_identity_path();
        let modified = std::fs::metadata(&identity_path)
            .with_context(|| format!("无法读取节点身份信息: {}", identity_path.display()))?
            .modified()
            .with_context(|| format!("无法读取节点身份创建时间: {}", identity_path.display()))?;
        let created_at = modified
            .duration_since(std::time::UNIX_EPOCH)
            .context("节点身份创建时间早于 Unix epoch")?
            .as_millis()
            .try_into()
            .context("节点身份创建时间超出 u64 范围")?;
        metadata.identity_created_at_unix_ms = Some(created_at);
        self.save_node_metadata(&metadata)?;
        Ok(created_at)
    }

    /// Record the creation time of a newly generated identity while preserving
    /// unrelated node-wide metadata such as display name and language.
    pub(crate) fn set_node_identity_created_at_unix_ms(&self, created_at: u64) -> Result<()> {
        let mut metadata = self.load_node_metadata()?;
        metadata.identity_created_at_unix_ms = Some(created_at);
        self.save_node_metadata(&metadata)
    }

    /// Persist a node-wide display name. Empty or whitespace-only values clear it.
    pub(crate) fn set_node_display_name(&self, display_name: Option<&str>) -> Result<()> {
        let mut metadata = self.load_node_metadata()?;
        metadata.display_name = normalize_display_name(display_name.map(str::to_string))?;
        self.save_node_metadata(&metadata)
    }

    /// Load the preset avatar token chosen by the node owner.
    pub(crate) fn node_avatar(&self) -> Result<Option<String>> {
        let avatar = self.load_node_metadata()?.avatar;
        normalize_node_avatar(avatar)
    }

    /// Persist a preset avatar token. Empty or whitespace-only values clear it.
    pub(crate) fn set_node_avatar(&self, avatar: Option<&str>) -> Result<()> {
        let mut metadata = self.load_node_metadata()?;
        metadata.avatar = normalize_node_avatar(avatar.map(str::to_string))?;
        self.save_node_metadata(&metadata)
    }

    /// Durable node-owner intent for the local Exit data plane.
    pub(crate) fn node_local_exit_enabled(&self) -> Result<bool> {
        Ok(self.load_node_metadata()?.local_exit_enabled)
    }

    pub(crate) fn set_node_local_exit_enabled(&self, enabled: bool) -> Result<()> {
        let mut metadata = self.load_node_metadata()?;
        metadata.local_exit_enabled = enabled;
        self.save_node_metadata(&metadata)
    }

    /// Node-local language choice. This is deliberately not synchronized as
    /// network state: each owner controls their own interface language.
    pub(crate) fn node_language_preference(&self) -> Result<LanguagePreference> {
        Ok(self.load_node_metadata()?.language)
    }

    pub(crate) fn set_node_language_preference(&self, language: LanguagePreference) -> Result<()> {
        let mut metadata = self.load_node_metadata()?;
        metadata.language = language;
        self.save_node_metadata(&metadata)
    }

    /// 加载网络列表
    fn load_network_list(&self) -> Result<NetworkList> {
        let networks_file = self.get_networks_file();

        let content = match std::fs::read_to_string(&networks_file) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(NetworkList::default())
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("无法读取网络列表: {}", networks_file.display()))
            }
        };
        serde_json::from_str(&content)
            .with_context(|| format!("无法解析网络列表: {}", networks_file.display()))
    }

    /// 保存网络列表
    fn save_network_list(&self, list: &NetworkList) -> Result<()> {
        let networks_file = self.get_networks_file();
        let content = serde_json::to_string_pretty(list).context("无法序列化网络列表")?;
        let temporary_file =
            networks_file.with_extension(format!("json.tmp-{}", std::process::id()));
        std::fs::write(&temporary_file, content)
            .with_context(|| format!("无法写入临时网络列表: {}", temporary_file.display()))?;
        if let Err(error) = std::fs::rename(&temporary_file, &networks_file) {
            let _ = std::fs::remove_file(&temporary_file);
            return Err(error)
                .with_context(|| format!("无法替换网络列表: {}", networks_file.display()));
        }
        Ok(())
    }

    pub(crate) fn network_identity_path(&self, network_name: &str) -> Result<PathBuf> {
        Self::validate_network_name(network_name)?;
        Ok(self
            .get_network_dir(network_name)
            .join(NETWORK_IDENTITY_FILE))
    }

    pub(crate) fn network_record_path(&self, network_name: &str) -> Result<PathBuf> {
        Self::validate_network_name(network_name)?;
        Ok(self.get_network_dir(network_name).join(NETWORK_RECORD_FILE))
    }

    pub(crate) fn network_governance_path(&self, network_name: &str) -> Result<PathBuf> {
        Self::validate_network_name(network_name)?;
        Ok(self
            .get_network_dir(network_name)
            .join(NETWORK_GOVERNANCE_FILE))
    }

    /// Load the durable governance record for an owner-created network.
    pub fn load_network_record(
        &self,
        network_name: &str,
    ) -> std::result::Result<NetworkRecord, NetworkCreationError> {
        self.load_optional_network_record(network_name)?
            .ok_or_else(|| {
                NetworkCreationError::Storage(format!("网络 [{network_name}] 没有本地资料"))
            })
    }

    pub(crate) fn load_optional_network_record(
        &self,
        network_name: &str,
    ) -> std::result::Result<Option<NetworkRecord>, NetworkCreationError> {
        let path = self
            .network_record_path(network_name)
            .map_err(|error| NetworkCreationError::Invalid(error.to_string()))?;
        let content = match std::fs::read_to_string(&path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(NetworkCreationError::Storage(format!(
                    "无法读取 {}: {error}",
                    path.display()
                )))
            }
        };
        let record = serde_json::from_str::<NetworkRecord>(&content).map_err(|error| {
            NetworkCreationError::Storage(format!("无法解析 {}: {error}", path.display()))
        })?;
        record
            .validate()
            .map_err(|error| NetworkCreationError::Invalid(error.to_string()))?;
        Ok(Some(record))
    }

    /// Preview an owner-editable public profile against the exact persisted
    /// record. Preview is read-only and does not create an audit entry.
    pub fn preview_network_profile(
        &self,
        network_name: &str,
        expected_revision: u64,
        update: NetworkProfileUpdate,
    ) -> std::result::Result<NetworkProfilePreview, NetworkProfileError> {
        let record = self
            .load_optional_network_record(network_name)
            .map_err(map_network_profile_load_error)?
            .ok_or_else(|| NetworkProfileError::NotFound(network_name.into()))?;
        preview_network_profile(
            network_name,
            &record,
            expected_revision,
            &update,
            unix_time_ms().max(1),
        )
        .map_err(|error| NetworkProfileError::Invalid(error.to_string()))
    }

    /// Apply a previously previewed profile update under an exclusive
    /// filesystem lock. The record is re-read inside the lock, re-signed with
    /// the independent network identity, written atomically, and followed by a
    /// governance audit entry. If the audit write fails, the previous record is
    /// restored atomically.
    pub fn update_network_profile(
        &self,
        network_name: &str,
        expected_revision: u64,
        update: NetworkProfileUpdate,
        actor: &str,
        source: &str,
        operation_id: Option<OperationId>,
    ) -> std::result::Result<NetworkProfileApplyResult, NetworkProfileError> {
        let record_path = self
            .network_record_path(network_name)
            .map_err(|error| NetworkProfileError::Invalid(error.to_string()))?;
        let identity_path = self
            .network_identity_path(network_name)
            .map_err(|error| NetworkProfileError::Invalid(error.to_string()))?;
        let governance_path = self
            .network_governance_path(network_name)
            .map_err(|error| NetworkProfileError::Invalid(error.to_string()))?;
        let lock_path = record_path.with_file_name(".profile.lock");
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => NetworkProfileError::NotFound(network_name.into()),
                _ => NetworkProfileError::Storage(format!("无法打开资料锁: {error}")),
            })?;
        lock_file
            .lock_exclusive()
            .map_err(|error| NetworkProfileError::Storage(format!("无法锁定网络资料: {error}")))?;

        let result = (|| {
            let old_bytes = std::fs::read(&record_path).map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => NetworkProfileError::NotFound(network_name.into()),
                _ => NetworkProfileError::Storage(format!("无法读取当前网络资料: {error}")),
            })?;
            let record: NetworkRecord = serde_json::from_slice(&old_bytes).map_err(|error| {
                NetworkProfileError::Storage(format!("无法解析当前网络资料: {error}"))
            })?;
            record
                .validate()
                .map_err(|error| NetworkProfileError::Invalid(error.to_string()))?;
            let now_unix_ms = unix_time_ms().max(1);
            let mut preview = preview_network_profile(
                network_name,
                &record,
                expected_revision,
                &update,
                now_unix_ms,
            )
            .map_err(|error| NetworkProfileError::Invalid(error.to_string()))?;
            if preview.conflict {
                return Err(NetworkProfileError::RevisionConflict {
                    expected: expected_revision,
                    actual: record.revision,
                });
            }

            let identity = Identity::load_from_file(&identity_path).map_err(|error| {
                NetworkProfileError::Storage(format!("无法加载网络签名身份: {error:#}"))
            })?;
            let identity_public_key = PublicKey::from_bytes(identity.public_key_bytes());
            if identity_public_key != record.public_key {
                return Err(NetworkProfileError::Invalid(
                    "网络签名身份与网络公钥不匹配".into(),
                ));
            }

            let changed_paths = preview
                .diff
                .iter()
                .map(|entry| entry.path.clone())
                .collect::<Vec<_>>();
            let needs_signature = record.signed_profile.is_none()
                || record
                    .signed_profile
                    .as_ref()
                    .is_some_and(|profile| profile.document.is_expired_at(now_unix_ms));
            let needs_write = !changed_paths.is_empty() || needs_signature;
            let previous_revision = record.revision;
            let mut updated = record.clone();
            if !changed_paths.is_empty() {
                updated
                    .apply_profile_update(&update, expected_revision, now_unix_ms)
                    .map_err(|error| NetworkProfileError::Invalid(error.to_string()))?;
            }
            if needs_write {
                updated
                    .sign_public_profile(
                        &identity,
                        now_unix_ms,
                        now_unix_ms.saturating_add(NETWORK_PUBLIC_PROFILE_VALIDITY_MS),
                    )
                    .map_err(|error| NetworkProfileError::Invalid(error.to_string()))?;
                // Recompute the preview against the newly prepared record so
                // the public candidate, revision and warnings are the exact
                // values that will be persisted.
                let post_update = NetworkProfileUpdate::from_record(&updated);
                preview = preview_network_profile(
                    network_name,
                    &updated,
                    updated.revision,
                    &post_update,
                    now_unix_ms,
                )
                .map_err(|error| NetworkProfileError::Invalid(error.to_string()))?;
                preview.diff = changed_paths
                    .iter()
                    .map(|path| NetworkProfileDiffEntry {
                        path: path.clone(),
                        before: preview
                            .diff
                            .iter()
                            .find(|entry| entry.path == *path)
                            .and_then(|entry| entry.before.clone()),
                        after: preview
                            .diff
                            .iter()
                            .find(|entry| entry.path == *path)
                            .and_then(|entry| entry.after.clone()),
                    })
                    .collect();
            }

            if needs_write {
                let mut governance = match std::fs::read(&governance_path) {
                    Ok(bytes) => serde_json::from_slice::<AuditLog>(&bytes).map_err(|error| {
                        NetworkProfileError::Storage(format!("无法解析资料更新记录: {error}"))
                    })?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        AuditLog::default()
                    }
                    Err(error) => {
                        return Err(NetworkProfileError::Storage(format!(
                            "无法读取资料更新记录: {error}"
                        )))
                    }
                };
                let actor_id = DomainNodeId::parse(actor)
                    .map_err(|error| NetworkProfileError::Invalid(error.to_string()))?;
                let audit_id = AuditId::from_public_key(
                    format!(
                        "{}:network.profile.update:{}:{}",
                        updated.network_id, updated.revision, now_unix_ms
                    )
                    .as_bytes(),
                );
                let mut details = BTreeMap::new();
                details.insert("old_revision".into(), previous_revision.to_string());
                details.insert("new_revision".into(), updated.revision.to_string());
                details.insert("changed_paths".into(), changed_paths.join(","));
                details.insert("source".into(), source.to_string());
                details.insert("actor".into(), actor.to_string());
                governance
                    .append(AuditEntry {
                        audit_id,
                        operation_id,
                        actor: actor_id,
                        network_id: Some(updated.network_id.clone()),
                        action: "network.profile.update".into(),
                        resource: format!("network/{}", updated.network_id),
                        outcome: AuditOutcome::Succeeded,
                        occurred_at_unix_ms: now_unix_ms,
                        summary: format!("Network [{}] public profile updated", updated.name),
                        details,
                        sensitive_keys: Default::default(),
                    })
                    .map_err(|error| {
                        NetworkProfileError::Storage(format!("无法写入资料审计: {error}"))
                    })?;

                write_network_profile_record_and_audit(
                    &record_path,
                    &old_bytes,
                    &updated,
                    &governance_path,
                    &governance,
                )?;
            }

            let signed_profile = updated
                .signed_profile
                .clone()
                .ok_or_else(|| NetworkProfileError::Invalid("网络资料没有可返回的签名".into()))?;
            Ok(NetworkProfileApplyResult {
                network_name: network_name.into(),
                revision: updated.revision,
                previous_revision,
                applied_at_unix_ms: now_unix_ms,
                changed_paths,
                signed_profile,
                projections: preview.projections,
                warnings: preview.warnings,
                audit_action: if needs_write {
                    "network.profile.update".into()
                } else {
                    "network.profile.unchanged".into()
                },
            })
        })();
        let _ = lock_file.unlock();
        result
    }

    /// Create an owner-scoped network and its independent signing identity.
    ///
    /// The network identity is intentionally distinct from the node identity:
    /// one node may create several networks, and each must retain its own stable
    /// network ID. The caller is responsible for service startup, while this
    /// method owns all durable profile, governance and configuration writes.
    pub fn create_owned_network(
        &self,
        profile: NetworkCreateProfile,
        coordinator_url: &str,
        set_default: bool,
    ) -> std::result::Result<CreatedOwnedNetwork, NetworkCreationError> {
        let network_identity = Identity::generate().map_err(|error| {
            NetworkCreationError::Storage(format!("无法生成网络身份: {error:#}"))
        })?;
        self.create_owned_network_with_identity(
            profile,
            coordinator_url,
            set_default,
            network_identity,
        )
    }

    fn create_owned_network_with_identity(
        &self,
        profile: NetworkCreateProfile,
        coordinator_url: &str,
        set_default: bool,
        network_identity: Identity,
    ) -> std::result::Result<CreatedOwnedNetwork, NetworkCreationError> {
        let profile = profile
            .normalized()
            .map_err(|error| NetworkCreationError::Invalid(error.to_string()))?;
        let network_name = profile.name.clone();
        let network_dir = self.get_network_dir(&network_name);
        let network_identity_path = self
            .network_identity_path(&network_name)
            .map_err(|error| NetworkCreationError::Invalid(error.to_string()))?;
        let network_record_path = self
            .network_record_path(&network_name)
            .map_err(|error| NetworkCreationError::Invalid(error.to_string()))?;
        let network_governance_path = self
            .network_governance_path(&network_name)
            .map_err(|error| NetworkCreationError::Invalid(error.to_string()))?;
        let config_file = network_dir.join("config.toml");
        let mut list = self
            .load_network_list()
            .map_err(|error| NetworkCreationError::Storage(format!("{error:#}")))?;

        if list.networks.contains_key(&network_name)
            || config_file.exists()
            || network_record_path.exists()
        {
            return Err(NetworkCreationError::DuplicateName(network_name));
        }

        let node_identity = self.load_node_identity().map_err(|error| {
            NetworkCreationError::Storage(format!("无法加载节点身份: {error:#}"))
        })?;
        let public_key = PublicKey::from_bytes(network_identity.public_key_bytes());
        let owner = DomainNodeId::from_public_key(&node_identity.public_key_bytes());
        let now_unix_ms = unix_time_ms().max(1);
        let mut record =
            NetworkRecord::create_owned(profile, public_key, owner.clone(), now_unix_ms)
                .map_err(|error| NetworkCreationError::Invalid(error.to_string()))?;
        record
            .sign_public_profile(
                &network_identity,
                now_unix_ms,
                now_unix_ms.saturating_add(NETWORK_PUBLIC_PROFILE_VALIDITY_MS),
            )
            .map_err(|error| NetworkCreationError::Invalid(error.to_string()))?;

        self.ensure_network_id_unique(&list, &record)?;

        std::fs::create_dir_all(&network_dir).map_err(|error| {
            NetworkCreationError::Storage(format!(
                "无法创建网络目录 {}: {error}",
                network_dir.display()
            ))
        })?;

        let result = (|| -> std::result::Result<PathBuf, NetworkCreationError> {
            network_identity
                .save_to_file(&network_identity_path)
                .map_err(|error| {
                    NetworkCreationError::Storage(format!("无法保存网络身份: {error:#}"))
                })?;
            write_json_atomic(&network_record_path, &record).map_err(|error| {
                NetworkCreationError::Storage(format!("无法保存网络记录: {error:#}"))
            })?;

            let mut governance = AuditLog::default();
            let mut details = BTreeMap::new();
            details.insert("name".into(), record.name.clone());
            details.insert("owner".into(), record.owner.to_string());
            details.insert("revision".into(), record.revision.to_string());
            details.insert(
                "visibility".into(),
                format!("{:?}", record.visibility).to_ascii_lowercase(),
            );
            details.insert(
                "join_mode".into(),
                format!("{:?}", record.join_mode).to_ascii_lowercase(),
            );
            governance
                .append(AuditEntry {
                    audit_id: AuditId::from_public_key(
                        format!("{}:network.create:{now_unix_ms}", record.network_id).as_bytes(),
                    ),
                    operation_id: None,
                    actor: owner,
                    network_id: Some(record.network_id.clone()),
                    action: "network.create".into(),
                    resource: format!("network/{}", record.network_id),
                    outcome: AuditOutcome::Succeeded,
                    occurred_at_unix_ms: now_unix_ms,
                    summary: format!("Network [{}] created", record.name),
                    details,
                    sensitive_keys: Default::default(),
                })
                .map_err(|error| {
                    NetworkCreationError::Storage(format!("无法写入创建审计事件: {error}"))
                })?;
            write_json_atomic(&network_governance_path, &governance).map_err(|error| {
                NetworkCreationError::Storage(format!("无法保存治理日志: {error:#}"))
            })?;

            let config = ClientConfig {
                client_id: None,
                coordinator_url: coordinator_url.to_string(),
                private_key_path: self.node_identity_path(),
                network: Default::default(),
                tun: Default::default(),
                p2p: Default::default(),
                log: Default::default(),
                acl: Default::default(),
                routing: Default::default(),
                exit_node: Default::default(),
            };
            let transaction_store = self.configuration_store();
            transaction_store
                .add_network(
                    &network_name,
                    &config,
                    "local-owner",
                    "network-owner-create",
                )
                .map_err(|error| {
                    NetworkCreationError::Storage(format!("无法保存网络配置: {error:#}"))
                })?;

            let timestamp = chrono::Utc::now().to_rfc3339();
            list.networks.insert(
                network_name.clone(),
                NetworkConfig {
                    name: network_name.clone(),
                    coordinator_url: coordinator_url.to_string(),
                    created_at: timestamp.clone(),
                    last_used: timestamp,
                    network_id: Some(record.network_id.to_string()),
                    public_key: Some(record.public_key.to_string()),
                    owns_embedded_services: false,
                    signaling_port: None,
                    relay_port: None,
                    relay_enabled: true,
                    external_host: None,
                    ip_pool: None,
                },
            );
            if set_default || list.default_network.is_none() {
                list.default_network = Some(network_name.clone());
            }
            if let Err(error) = self.save_network_list(&list) {
                let rollback = transaction_store.remove_network(
                    &network_name,
                    "local-owner",
                    "network-owner-create-rollback",
                );
                if let Err(rollback_error) = rollback {
                    return Err(NetworkCreationError::Storage(format!(
                        "网络列表保存失败且配置回滚失败: {error:#}; {rollback_error:#}"
                    )));
                }
                return Err(NetworkCreationError::Storage(format!(
                    "网络列表保存失败: {error:#}"
                )));
            }

            let network_names = sorted_network_names(&list);
            transaction_store
                .current_network_path(&network_names, &network_name)
                .map_err(|error| {
                    NetworkCreationError::Storage(format!("无法定位网络配置: {error:#}"))
                })
        })();

        match result {
            Ok(config_path) => Ok(CreatedOwnedNetwork {
                config_path,
                record,
            }),
            Err(error) => {
                let _ = std::fs::remove_dir_all(&network_dir);
                Err(error)
            }
        }
    }

    fn ensure_network_id_unique(
        &self,
        list: &NetworkList,
        record: &NetworkRecord,
    ) -> std::result::Result<(), NetworkCreationError> {
        let target = record.network_id.as_str();
        for network in list.networks.values() {
            if network.network_id.as_deref() == Some(target) {
                return Err(NetworkCreationError::DuplicateId(target.to_string()));
            }
        }

        let entries = std::fs::read_dir(&self.config_dir).map_err(|error| {
            NetworkCreationError::Storage(format!(
                "无法扫描网络目录 {}: {error}",
                self.config_dir.display()
            ))
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                NetworkCreationError::Storage(format!("无法读取网络目录项: {error}"))
            })?;
            let record_path = entry.path().join(NETWORK_RECORD_FILE);
            if !record_path.is_file() {
                continue;
            }
            let content = std::fs::read_to_string(&record_path).map_err(|error| {
                NetworkCreationError::Storage(format!(
                    "无法读取 {}: {error}",
                    record_path.display()
                ))
            })?;
            let existing = serde_json::from_str::<NetworkRecord>(&content).map_err(|error| {
                NetworkCreationError::Storage(format!(
                    "无法解析 {}: {error}",
                    record_path.display()
                ))
            })?;
            if existing.network_id.as_str() == target {
                return Err(NetworkCreationError::DuplicateId(target.to_string()));
            }
        }
        Ok(())
    }

    /// 创建新网络配置
    pub fn create_network(
        &self,
        network_name: &str,
        coordinator_url: &str,
        set_default: bool,
    ) -> Result<PathBuf> {
        Self::validate_network_name(network_name)?;
        let network_dir = self.get_network_dir(network_name);
        let config_file = network_dir.join("config.toml");
        let mut list = self.load_network_list()?;

        // The coordinator persists coordinator.toml under the same per-network
        // directory before the client configuration is created. Only an
        // existing client config (or list entry) is a duplicate network.
        if list.networks.contains_key(network_name) || config_file.exists() {
            return Err(NetworkCreationError::DuplicateName(network_name.to_owned()).into());
        }

        // 创建网络目录，并确保基础配置进入当前原子 generation。
        std::fs::create_dir_all(&network_dir)
            .with_context(|| format!("无法创建网络配置目录: {}", network_dir.display()))?;
        // 生成配置文件
        let config = ClientConfig {
            client_id: None,
            coordinator_url: coordinator_url.to_string(),
            private_key_path: self.node_identity_path(),
            network: Default::default(),
            tun: Default::default(),
            p2p: Default::default(),
            log: Default::default(),
            acl: Default::default(),
            routing: Default::default(),
            exit_node: Default::default(),
        };

        let transaction_store = self.configuration_store();
        transaction_store.add_network(network_name, &config, "local-owner", "config-manager")?;

        // 更新网络列表
        let now = chrono::Utc::now().to_rfc3339();
        list.networks.insert(
            network_name.to_string(),
            NetworkConfig {
                name: network_name.to_string(),
                coordinator_url: coordinator_url.to_string(),
                created_at: now.clone(),
                last_used: now,
                network_id: None,
                public_key: None,
                owns_embedded_services: false,
                signaling_port: None,
                relay_port: None,
                relay_enabled: true,
                external_host: None,
                ip_pool: None,
            },
        );

        if set_default || list.default_network.is_none() {
            list.default_network = Some(network_name.to_string());
        }

        if let Err(error) = self.save_network_list(&list) {
            let rollback = transaction_store.remove_network(
                network_name,
                "local-owner",
                "config-manager-rollback",
            );
            if let Err(rollback_error) = rollback {
                return Err(error).context(format!(
                    "网络列表保存失败，且配置事务回滚失败: {rollback_error:#}"
                ));
            }
            return Err(error).context("网络列表保存失败，已回滚配置事务");
        }

        let mut network_names = list.networks.keys().cloned().collect::<Vec<_>>();
        network_names.sort();
        let config_file = transaction_store.current_network_path(&network_names, network_name)?;

        Ok(config_file)
    }

    /// Record the concrete endpoints of embedded services owned by this node.
    /// This must happen after the listeners bind because port `0` is resolved by
    /// the operating system and the invitation ticket contains the actual port.
    pub fn set_embedded_service_metadata(
        &self,
        network_name: &str,
        signaling_port: u16,
        relay_port: Option<u16>,
        relay_enabled: bool,
        external_host: Option<String>,
        ip_pool: Option<String>,
    ) -> Result<()> {
        Self::validate_network_name(network_name)?;
        let mut list = self.load_network_list()?;
        let network = list
            .networks
            .get_mut(network_name)
            .with_context(|| format!("无法保存内嵌服务元数据：网络 [{network_name}] 不存在"))?;
        network.owns_embedded_services = true;
        network.signaling_port = Some(signaling_port);
        network.relay_port = relay_port;
        network.relay_enabled = relay_enabled;
        network.external_host = external_host;
        network.ip_pool = ip_pool;
        self.save_network_list(&list)?;
        Ok(())
    }

    /// Update only the owner's Relay intent and last bound port.
    ///
    /// Relay is independent from the embedded signaling service, so changing
    /// it must not rewrite unrelated endpoint metadata. Keeping the last bound
    /// port also allows a later re-enable to restore the same UDP listener.
    pub fn set_embedded_relay_intent(
        &self,
        network_name: &str,
        relay_enabled: bool,
        relay_port: Option<u16>,
    ) -> Result<()> {
        Self::validate_network_name(network_name)?;
        let mut list = self.load_network_list()?;
        let network = list.networks.get_mut(network_name).with_context(|| {
            format!("无法保存 Relay owner intent：网络 [{network_name}] 不存在")
        })?;
        if !network.owns_embedded_services {
            anyhow::bail!("网络 [{network_name}] 未托管内嵌服务，不能修改 Relay owner intent");
        }
        network.relay_enabled = relay_enabled;
        if relay_port.is_some() {
            network.relay_port = relay_port;
        }
        self.save_network_list(&list)?;
        Ok(())
    }

    /// 获取网络配置文件路径，并记录使用时间。
    pub fn get_network_config(&self, network_name: &str) -> Result<PathBuf> {
        let mut list = self.load_network_list()?;
        let config_file = self.network_config_path(&list, network_name)?;
        if let Some(network) = list.networks.get_mut(network_name) {
            network.last_used = chrono::Utc::now().to_rfc3339();
            let _ = self.save_network_list(&list);
        }
        Ok(config_file)
    }

    /// 读取已有客户端配置，不更新网络的最后使用时间。
    pub fn read_network_config(&self, network_name: &str) -> Result<ClientConfig> {
        let list = self.load_network_list()?;
        ClientConfig::from_file(self.network_config_path(&list, network_name)?)
    }

    fn network_config_path(&self, list: &NetworkList, network_name: &str) -> Result<PathBuf> {
        Self::validate_network_name(network_name)?;
        if !list.networks.contains_key(network_name) {
            anyhow::bail!("网络配置不存在: {}", network_name);
        }
        let network_names = list.networks.keys().cloned().collect::<Vec<_>>();
        let config_file = self
            .configuration_store()
            .current_network_path(&network_names, network_name)?;
        if !config_file.metadata()?.is_file() {
            anyhow::bail!("不是客户端配置文件: {}", config_file.display());
        }
        Ok(config_file)
    }

    /// 删除网络配置
    pub fn delete_network(&self, network_name: &str) -> Result<()> {
        Self::validate_network_name(network_name)?;
        let network_dir = self.get_network_dir(network_name);
        let mut list = self.load_network_list()?;
        let previous_list = list.clone();

        if list.networks.contains_key(network_name) {
            let transaction_store = self.configuration_store();
            let result =
                transaction_store.remove_network(network_name, "local-owner", "config-manager")?;

            list.networks.remove(network_name);
            if list.default_network.as_deref() == Some(network_name) {
                list.default_network = None;
            }

            if let Err(error) = self.save_network_list(&list) {
                let previous_names = previous_list.networks.keys().cloned().collect::<Vec<_>>();
                let rollback = transaction_store.rollback(
                    result.revision,
                    result.previous_revision,
                    &previous_names,
                    "local-owner",
                    "config-manager-rollback",
                );
                if let Err(rollback_error) = rollback {
                    return Err(error).context(format!(
                        "网络列表保存失败，且配置事务回滚失败: {rollback_error:#}"
                    ));
                }
                return Err(error).context("网络列表保存失败，已回滚配置事务");
            }
        }

        if network_dir.exists() {
            std::fs::remove_dir_all(&network_dir)
                .with_context(|| format!("无法删除网络配置目录: {}", network_dir.display()))?;
        }

        Ok(())
    }

    /// 列出所有网络配置
    pub fn list_networks(&self) -> Result<Vec<NetworkConfig>> {
        let list = self.load_network_list()?;
        let mut networks: Vec<_> = list.networks.into_values().collect();

        // 按最后使用时间排序
        networks.sort_by(|a, b| b.last_used.cmp(&a.last_used));

        Ok(networks)
    }

    /// 获取默认网络名称
    pub fn get_default_network(&self) -> Result<Option<String>> {
        let list = self.load_network_list()?;
        Ok(list.default_network)
    }

    /// 设置默认网络
    pub fn set_default_network(&self, network_name: &str) -> Result<()> {
        Self::validate_network_name(network_name)?;
        let mut list = self.load_network_list()?;

        if !list.networks.contains_key(network_name) {
            anyhow::bail!("网络配置不存在: {}", network_name);
        }

        list.default_network = Some(network_name.to_string());
        self.save_network_list(&list)?;

        Ok(())
    }

    /// 检查网络是否存在
    pub fn network_exists(&self, network_name: &str) -> bool {
        if Self::validate_network_name(network_name).is_err() {
            return false;
        }

        if let Ok(list) = self.load_network_list() {
            list.networks.contains_key(network_name)
        } else {
            false
        }
    }

    /// Attach the signed discovery identity to an existing local network.
    /// Repeating the same metadata is idempotent; a conflicting stable identity
    /// must never overwrite another network's configuration.
    pub(crate) fn set_network_identity_metadata(
        &self,
        network_name: &str,
        network_id: &str,
        public_key: &str,
    ) -> Result<()> {
        Self::validate_network_name(network_name)?;
        let network_id = NetworkId::parse(network_id.to_owned())
            .map_err(|error| anyhow::anyhow!("网络 ID 格式无效: {error}"))?;
        let mut list = self.load_network_list()?;
        let network = list
            .networks
            .get_mut(network_name)
            .with_context(|| format!("无法设置身份元数据：网络 [{network_name}] 不存在"))?;
        if let Some(existing) = network.network_id.as_deref() {
            if existing != network_id.as_str() {
                anyhow::bail!(
                    "网络 [{network_name}] 已绑定稳定网络 ID [{existing}]，不能覆盖为 [{network_id}]"
                );
            }
        }
        if let Some(existing) = network.public_key.as_deref() {
            if existing != public_key {
                anyhow::bail!("网络 [{network_name}] 的公钥元数据与签名发现记录不一致");
            }
        }
        network.network_id = Some(network_id.to_string());
        network.public_key = Some(public_key.to_owned());
        self.save_network_list(&list)
    }

    /// Bind a stable network ID when an invitation was the authority and no
    /// signed public-network record was available. The public key remains
    /// unknown until a signed profile is discovered; the stable ID is still
    /// sufficient to prevent accidental joins to a different network.
    pub(crate) fn set_network_id_metadata(
        &self,
        network_name: &str,
        network_id: &str,
    ) -> Result<()> {
        Self::validate_network_name(network_name)?;
        let network_id = NetworkId::parse(network_id.to_owned())
            .map_err(|error| anyhow::anyhow!("网络 ID 格式无效: {error}"))?;
        let mut list = self.load_network_list()?;
        if list.networks.iter().any(|(name, network)| {
            name != network_name && network.network_id.as_deref() == Some(network_id.as_str())
        }) {
            anyhow::bail!("稳定网络 ID [{network_id}] 已绑定到其他本地配置");
        }
        let network = list
            .networks
            .get_mut(network_name)
            .with_context(|| format!("无法设置身份元数据：网络 [{network_name}] 不存在"))?;
        if let Some(existing) = network.network_id.as_deref() {
            if existing != network_id.as_str() {
                anyhow::bail!(
                    "网络 [{network_name}] 已绑定稳定网络 ID [{existing}]，不能覆盖为 [{network_id}]"
                );
            }
        }
        network.network_id = Some(network_id.to_string());
        self.save_network_list(&list)
    }

    fn configuration_store(&self) -> ConfigurationTransactionStore {
        ConfigurationTransactionStore::new(self.config_dir.clone())
    }

    fn configured_network_names(&self) -> Result<Vec<String>> {
        let mut names = self
            .load_network_list()?
            .networks
            .into_keys()
            .collect::<Vec<_>>();
        names.sort();
        Ok(names)
    }

    /// Complete, redacted configuration for every configured network.
    pub fn configuration_document(&self) -> Result<ConfigurationDocument> {
        let names = self.configured_network_names()?;
        self.configuration_store().current_document(&names)
    }

    /// Import and preview a complete configuration candidate without writing it.
    pub fn preview_configuration(
        &self,
        expected_revision: u64,
        networks: std::collections::BTreeMap<String, serde_json::Value>,
    ) -> Result<ConfigurationPreview> {
        let names = self.configured_network_names()?;
        self.configuration_store()
            .preview(expected_revision, &names, networks)
    }

    /// Atomically commit every network configuration under a new revision.
    pub fn apply_configuration(
        &self,
        expected_revision: u64,
        networks: std::collections::BTreeMap<String, serde_json::Value>,
        actor: &str,
        source: &str,
    ) -> std::result::Result<ConfigurationApplyResult, ConfigurationTransactionError> {
        let names = self
            .configured_network_names()
            .map_err(|error| ConfigurationTransactionError::Persistence(format!("{error:#}")))?;
        self.configuration_store()
            .apply(expected_revision, &names, networks, actor, source)
    }

    /// Restore a previous generation as a new, auditable revision.
    pub fn rollback_configuration(
        &self,
        expected_revision: u64,
        target_revision: u64,
        actor: &str,
        source: &str,
    ) -> std::result::Result<ConfigurationApplyResult, ConfigurationTransactionError> {
        let names = self
            .configured_network_names()
            .map_err(|error| ConfigurationTransactionError::Persistence(format!("{error:#}")))?;
        self.configuration_store().rollback(
            expected_revision,
            target_revision,
            &names,
            actor,
            source,
        )
    }

    /// Append-only configuration revision history, newest first.
    pub fn configuration_history(&self) -> Result<Vec<ConfigurationHistoryEntry>> {
        let names = self.configured_network_names()?;
        self.configuration_store().history(&names)
    }

    /// 从URL提取网络名称
    pub fn extract_network_name(url: &str) -> String {
        // 从URL中提取域名作为网络名称
        // 例如: ws://example.com:6666 -> example
        //      wss://vpn.example.com -> vpn.example

        let url = url.trim_start_matches("ws://").trim_start_matches("wss://");

        let domain = if let Some(rest) = url.strip_prefix('[') {
            rest.split(']').next().unwrap_or("ipv6")
        } else {
            url.split(':').next().unwrap_or(url)
        };
        let domain = url_to_network_slug(domain.split('/').next().unwrap_or(domain));

        // 移除顶级域名，保留主域名和子域名
        let parts: Vec<&str> = domain.split('.').collect();
        if parts.len() > 2 {
            parts[..parts.len() - 1].join(".")
        } else if !parts.is_empty() {
            parts[0].to_string()
        } else {
            "default".to_string()
        }
    }
}

#[cfg(windows)]
fn windows_default_config_dir() -> Option<PathBuf> {
    for key in ["LOCALAPPDATA", "APPDATA"] {
        if let Some(base) = std::env::var_os(key).filter(|value| !value.is_empty()) {
            return Some(PathBuf::from(base).join("fuckipv6"));
        }
    }
    std::env::var_os("USERPROFILE")
        .filter(|value| !value.is_empty())
        .map(|base| PathBuf::from(base).join(".config").join("fuckipv6"))
}

fn write_network_profile_record_and_audit(
    record_path: &Path,
    old_record_bytes: &[u8],
    record: &NetworkRecord,
    governance_path: &Path,
    governance: &AuditLog,
) -> std::result::Result<(), NetworkProfileError> {
    if let Err(error) = write_json_atomic(record_path, record) {
        let message = format!("无法保存网络资料: {error:#}");
        // Directory sync can fail after replacement. Check the bytes before
        // reporting that the previous profile is still in place.
        return Err(restore_profile_after_error(
            record_path,
            old_record_bytes,
            message,
        ));
    }
    if let Err(error) = write_json_atomic(governance_path, governance) {
        return Err(restore_profile_after_error(
            record_path,
            old_record_bytes,
            format!("无法保存资料更新记录: {error:#}"),
        ));
    }
    Ok(())
}

fn restore_profile_after_error(path: &Path, previous: &[u8], write: String) -> NetworkProfileError {
    if std::fs::read(path).is_ok_and(|current| current == previous) {
        return NetworkProfileError::Storage(write);
    }
    match write_bytes_atomic(path, previous) {
        Ok(()) => NetworkProfileError::Storage(format!("{write}。已恢复上一版资料")),
        Err(error) => NetworkProfileError::RestoreFailed {
            write,
            restore: format!("{error:#}"),
        },
    }
}

fn map_network_profile_load_error(error: NetworkCreationError) -> NetworkProfileError {
    match error {
        NetworkCreationError::Invalid(message) => NetworkProfileError::Invalid(message),
        NetworkCreationError::DuplicateName(name)
        | NetworkCreationError::DuplicateId(name)
        | NetworkCreationError::PermissionDenied(name) => NetworkProfileError::Invalid(name),
        NetworkCreationError::Storage(message) => NetworkProfileError::Storage(message),
    }
}

fn sorted_network_names(list: &NetworkList) -> Vec<String> {
    let mut names = list.networks.keys().cloned().collect::<Vec<_>>();
    names.sort();
    names
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

pub(crate) fn write_json_atomic(path: &Path, value: &impl Serialize) -> Result<()> {
    let content = serde_json::to_vec_pretty(value).context("无法序列化 JSON")?;
    write_bytes_atomic(path, &content)
}

fn write_bytes_atomic(path: &Path, content: &[u8]) -> Result<()> {
    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("目标文件没有父目录: {}", path.display()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("目标文件没有文件名: {}", path.display()))?;
    let mut temporary_name = file_name.to_os_string();
    temporary_name.push(format!(
        ".tmp-{}-{}",
        std::process::id(),
        TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let temporary_path = parent.join(temporary_name);
    let write_result = (|| -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary_path)
            .with_context(|| format!("无法创建临时文件: {}", temporary_path.display()))?;
        file.write_all(content)
            .with_context(|| format!("无法写入临时文件: {}", temporary_path.display()))?;
        file.sync_all()
            .with_context(|| format!("无法同步临时文件: {}", temporary_path.display()))?;
        std::fs::rename(&temporary_path, path)
            .with_context(|| format!("无法替换文件: {}", path.display()))?;
        #[cfg(unix)]
        std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .with_context(|| format!("无法同步目录: {}", parent.display()))?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&temporary_path);
    }
    write_result
}

/// Length budget for a generated default node name. A user-chosen name keeps
/// the longer budget accepted by `normalize_display_name`.
const GENERATED_DISPLAY_NAME_MAX_CHARS: usize = 32;

/// Build the fallback node name from the host account and hostname so every
/// node is identifiable by a readable name instead of a node id.
fn default_display_name() -> Option<String> {
    let account = os_username()
        .filter(|name| !is_privileged_account(name) && !is_generic_account(name));
    let host = os_hostname();
    let base = match (account, host) {
        (Some(account), Some(host)) => format!("{account}-{host}"),
        (Some(account), None) => account,
        (None, Some(host)) => host,
        (None, None) => return None,
    };
    let name = sanitize_display_name(&base);
    (!name.is_empty()).then_some(name)
}

/// Read the signed-in account across platforms: POSIX/Windows environment
/// hints first, then the home directory name, then the passwd database (this
/// is the only reliable source on Android, where no user variable is set).
fn os_username() -> Option<String> {
    for key in ["USER", "USERNAME", "LOGNAME"] {
        if let Some(value) = environment_value(key) {
            return Some(value);
        }
    }
    for key in ["HOME", "USERPROFILE"] {
        // iOS sandboxes the app in a per-install container whose UUID would
        // become an unstable node name; the passwd entry and hostname below
        // identify the device better.
        if cfg!(target_os = "ios") {
            break;
        }
        if let Some(path) = environment_value(key) {
            if let Some(name) = std::path::Path::new(&path)
                .file_name()
                .and_then(|name| name.to_str())
            {
                if let Some(name) = clean_text(name) {
                    // 移动端家目录常是通用目录名，不能当作账号名。
                    if !is_privileged_account(&name) && !is_generic_account(&name) {
                        return Some(name);
                    }
                }
            }
        }
    }
    #[cfg(unix)]
    {
        let mut storage: libc::passwd = unsafe { std::mem::zeroed() };
        let mut buffer = vec![0_u8; 4096];
        let mut entry: *mut libc::passwd = std::ptr::null_mut();
        let result = unsafe {
            libc::getpwuid_r(
                libc::getuid(),
                &mut storage,
                buffer.as_mut_ptr().cast::<libc::c_char>(),
                buffer.len(),
                &mut entry,
            )
        };
        if result == 0 && !entry.is_null() {
            let name = unsafe { std::ffi::CStr::from_ptr((*entry).pw_name) };
            if let Some(name) = clean_text(name.to_string_lossy().as_ref()) {
                return Some(name);
            }
        }
    }
    None
}

/// Read a stable host label, preferring the environment because some mobile
/// runtimes report a generic hostname through libc.
fn os_hostname() -> Option<String> {
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Some(value) = environment_value(key) {
            return Some(value);
        }
    }
    let host = hostname::get()
        .ok()
        .and_then(|value| value.into_string().ok())
        .and_then(|value| clean_text(&value))?;
    let host = host.trim_end_matches(".local").trim_end_matches('.');
    (!host.is_empty()).then(|| host.to_string())
}

fn environment_value(key: &str) -> Option<String> {
    std::env::var(key).ok().and_then(|value| clean_text(&value))
}

/// Trim and reject values that cannot be shown as a name (control characters,
/// path separators, or empty strings).
fn clean_text(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() || value.chars().any(char::is_control) {
        return None;
    }
    if value.contains('/') || value.contains('\\') {
        return None;
    }
    Some(value.to_string())
}

/// Service and built-in administrator accounts do not identify a person, so
/// the host name alone is a better node label.
fn is_generic_account(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    // Android exposes the app sandbox uid (`u0_a123`) as the passwd entry and
    // iOS reports the shared system account `mobile`; neither identifies a
    // person, so the host name is the better node label there.
    lowered.starts_with("u0_a")
        || matches!(
            lowered.as_str(),
            "home" | "data" | "storage" | "users" | "rootfs" | "sdcard" | "0" | "mobile"
        )
}

fn is_privileged_account(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "root" | "admin" | "administrator" | "system" | "shell"
    )
}

fn sanitize_display_name(value: &str) -> String {
    let mut name = String::with_capacity(value.len());
    let mut pending_separator = false;
    for ch in value.chars() {
        if ch.is_control() {
            continue;
        }
        if ch.is_whitespace() {
            if !name.is_empty() {
                pending_separator = true;
            }
            continue;
        }
        if !(ch.is_alphanumeric() || matches!(ch, '-' | '_' | '.')) {
            continue;
        }
        if pending_separator && !(matches!(ch, '-' | '_' | '.')) {
            name.push('-');
        }
        pending_separator = false;
        for lowered in ch.to_lowercase() {
            name.push(lowered);
        }
    }
    while name.chars().count() > GENERATED_DISPLAY_NAME_MAX_CHARS {
        if name.pop().is_none() {
            break;
        }
    }
    name.trim_matches(|ch| ch == '-' || ch == '.').to_string()
}

/// Normalize a node avatar token or embedded image. Format membership is
/// validated by the node command layer; metadata only keeps the value trimmed
/// and bounded so a stale or foreign token can never grow unbounded.
fn normalize_node_avatar(avatar: Option<String>) -> Result<Option<String>> {
    let Some(avatar) = avatar else {
        return Ok(None);
    };
    let avatar = avatar.trim();
    if avatar.is_empty() {
        return Ok(None);
    }
    if avatar.chars().any(char::is_control) || avatar.chars().count() > 400_000 {
        anyhow::bail!("节点头像格式无效");
    }
    Ok(Some(avatar.to_string()))
}

fn normalize_display_name(display_name: Option<String>) -> Result<Option<String>> {
    let Some(display_name) = display_name else {
        return Ok(None);
    };
    let display_name = display_name.trim();
    if display_name.is_empty() {
        return Ok(None);
    }
    if display_name.chars().any(char::is_control) {
        anyhow::bail!("节点显示名不能包含控制字符");
    }
    if display_name.chars().count() > 80 {
        anyhow::bail!("节点显示名不能超过 80 个字符");
    }
    Ok(Some(display_name.to_string()))
}

fn url_to_network_slug(value: &str) -> String {
    let mut slug = String::new();

    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            slug.push(ch);
        } else if matches!(ch, ':' | ' ' | '\t') && !slug.ends_with('-') {
            slug.push('-');
        }
    }

    let slug = slug.trim_matches(['.', '-', '_']).to_string();
    if slug.is_empty() {
        "default".to_string()
    } else {
        slug
    }
}
