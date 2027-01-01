use anyhow::{bail, Context, Result};
use fs2::FileExt;
use fuckipv6_common::{
    validate_ipv4_cidr, validate_ipv6_cidr, BlacklistConfig, CoordinatorConfig, NetworkAllocation,
    NetworkAuthorizationRevocation,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// 黑名单持久化边界。
///
/// 实现必须在 `save` 返回成功后保证新状态已经持久化；失败时不得修改目标存储。
pub trait BlacklistStore: Send + Sync {
    fn load(&self) -> Result<BlacklistConfig>;
    fn save(&self, blacklist: &BlacklistConfig) -> Result<()>;

    /// 加载网络作用域地址分配。读取错误必须视为拒绝，不能退回内存默认值。
    fn load_network_allocation(&self) -> Result<NetworkAllocation> {
        bail!("当前持久化存储不支持网络地址分配")
    }

    /// 原子替换网络作用域地址分配；返回成功后新值必须已持久化。
    fn save_network_allocation(&self, _allocation: &NetworkAllocation) -> Result<()> {
        bail!("当前持久化存储不支持网络地址分配")
    }

    /// 是否实现网络作用域授权撤销。未实现的存储仍可用于黑名单，但会话注册
    /// 必须因缺少撤销目录而失败关闭。
    fn supports_authorization_revocations(&self) -> bool {
        false
    }

    /// 加载持久化撤销目录。调用方必须把读取错误视为拒绝，而不能当作空目录。
    fn load_authorization_revocations(&self) -> Result<Vec<NetworkAuthorizationRevocation>> {
        bail!("当前持久化存储不支持授权撤销目录")
    }

    /// 原子地新增一条网络作用域撤销记录。
    fn revoke_authorization(&self, _record: &NetworkAuthorizationRevocation) -> Result<bool> {
        bail!("当前持久化存储不支持授权撤销")
    }

    /// 原子地移除指定网络中的撤销记录。
    fn lift_authorization(
        &self,
        _network_id: &str,
        _client_id: &str,
        _public_key_fingerprint: &str,
    ) -> Result<bool> {
        bail!("当前持久化存储不支持授权撤销")
    }

    /// 返回当前协调器配置所属的持久网络作用域。
    ///
    /// 该方法必须成功初始化或读取稳定网络标识；不支持授权撤销的存储返回错误，
    /// 注册路径必须失败关闭。
    fn authorization_network_id(&self) -> Result<String> {
        bail!("当前持久化存储不支持稳定网络标识")
    }
}

/// 将协调端黑名单和授权撤销持久化到同一份 `CoordinatorConfig`。
///
/// 进程内使用 `update_lock` 串行化，进程间使用配置旁路锁文件的排他锁串行化
/// 完整读-改-写事务。写入由 `CoordinatorConfig::save_to_file` 原子替换。
#[derive(Debug, Clone)]
pub struct CoordinatorConfigBlacklistStore {
    path: PathBuf,
    default_config: CoordinatorConfig,
    update_lock: Arc<Mutex<()>>,
}

impl CoordinatorConfigBlacklistStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            default_config: CoordinatorConfig::default(),
            update_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn with_default_config(
        path: impl Into<PathBuf>,
        default_config: CoordinatorConfig,
    ) -> Self {
        Self {
            path: path.into(),
            default_config,
            update_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load the coordinator-owned address allocation from the same persistent
    /// configuration used for blacklist and authorization state.
    pub fn load_network_allocation(&self) -> Result<NetworkAllocation> {
        self.load_existing_config()
            .map(|config| config.network)
            .with_context(|| format!("读取协调端地址分配失败: {}", self.path.to_string_lossy()))
    }

    /// Atomically replace the persisted network allocation while holding the
    /// existing process-level and cross-process configuration locks.
    pub fn save_network_allocation(&self, allocation: &NetworkAllocation) -> Result<()> {
        if allocation.mode.is_ipv4_enabled() {
            validate_ipv4_cidr(&allocation.ipv4_pool, "network.ipv4_pool")
                .context("IPv4 地址池校验失败")?;
        }
        if allocation.mode.is_ipv6_enabled() {
            validate_ipv6_cidr(allocation.effective_ipv6_pool(), "network.ipv6_pool")
                .context("IPv6 地址池校验失败")?;
        }
        self.with_update_lock(|| {
            let (mut config, _) = self.initialize_network_identity_locked(false)?;
            if config.network == *allocation {
                return Ok(());
            }
            config.network = allocation.clone();
            self.save_config(&config)
                .context("持久化协调端地址分配失败")
        })
    }

    fn load_config_or_default(&self) -> Result<CoordinatorConfig> {
        match CoordinatorConfig::from_file(&self.path) {
            Ok(config) => Ok(config),
            Err(error) if is_not_found(&error) => Ok(self.default_config.clone()),
            Err(error) => Err(error).with_context(|| {
                format!("读取协调端持久配置失败: {}", self.path.to_string_lossy())
            }),
        }
    }

    fn load_existing_config(&self) -> Result<CoordinatorConfig> {
        match CoordinatorConfig::from_file(&self.path) {
            Ok(config) => Ok(config),
            Err(error) if is_not_found(&error) => bail!(
                "协调端持久配置不存在，拒绝访问授权撤销目录: {}",
                self.path.to_string_lossy()
            ),
            Err(error) => Err(error).with_context(|| {
                format!("读取协调端持久配置失败: {}", self.path.to_string_lossy())
            }),
        }
    }

    fn save_config(&self, config: &CoordinatorConfig) -> Result<()> {
        config.validate().context("持久协调端配置校验失败")?;
        if let Some(parent) = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建协调端配置目录失败: {}", parent.to_string_lossy()))?;
        }
        config
            .save_to_file(&self.path)
            .with_context(|| format!("写入协调端持久配置失败: {}", self.path.to_string_lossy()))
    }

    fn update_guard(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.update_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("协调端配置写入锁已损坏"))
    }

    fn lock_path(&self) -> PathBuf {
        let file_name = self
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "coordinator.toml".to_string());
        self.path
            .with_file_name(format!(".{file_name}.revocation.lock"))
    }

    fn open_lock_file(&self) -> Result<File> {
        if let Some(parent) = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建协调端配置目录失败: {}", parent.to_string_lossy()))?;
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(self.lock_path()).with_context(|| {
            format!(
                "打开协调端配置锁文件失败: {}",
                self.lock_path().to_string_lossy()
            )
        })
    }

    fn with_update_lock<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        let _process_guard = self.update_guard()?;
        let lock_file = self.open_lock_file()?;
        FileExt::lock_exclusive(&lock_file).with_context(|| {
            format!(
                "获取协调端配置排他锁失败: {}",
                self.lock_path().to_string_lossy()
            )
        })?;

        let result = operation();
        let unlock_result = FileExt::unlock(&lock_file);
        match (result, unlock_result) {
            (Ok(value), Ok(())) => Ok(value),
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error).with_context(|| {
                format!(
                    "释放协调端配置排他锁失败: {}",
                    self.lock_path().to_string_lossy()
                )
            }),
        }
    }

    /// 在配置排他锁内生成或读取稳定网络标识，并迁移旧版路径哈希记录。
    ///
    /// 旧实现把配置路径哈希写进撤销记录。若配置中只有一个旧标识，可安全地把
    /// 它迁移到新生成的随机稳定标识（配置移动后仍可兼容）；若存在多个旧标识，
    /// 仅迁移与当前路径精确匹配的标识，否则失败关闭，禁止把其他网络的撤销记录
    /// 合并进当前网络。
    fn initialize_network_identity_locked(
        &self,
        allow_missing: bool,
    ) -> Result<(CoordinatorConfig, String)> {
        let existed = self.path.exists();
        let mut config = if allow_missing && !existed {
            self.load_config_or_default()?
        } else {
            self.load_existing_config()?
        };
        let mut changed = false;

        if config.network_id.trim().is_empty() {
            config.network_id = generate_network_id()?;
            changed = true;
        }
        let stable_network_id = config.network_id.clone();

        // 只在首次引入稳定标识时迁移旧路径哈希。已经写入稳定标识的配置不再
        // 解释旧记录，避免后续把其他网络的旧数据纳入当前目录。
        if !existed || changed {
            let legacy_ids = config
                .authorization_revocations
                .iter()
                .filter(|record| is_legacy_path_network_id(&record.network_id))
                .map(|record| record.network_id.clone())
                .collect::<BTreeSet<_>>();

            if !legacy_ids.is_empty() {
                let current_path_legacy_id = legacy_path_network_id(&self.path);
                let migration_id = if legacy_ids.len() == 1 {
                    legacy_ids.iter().next().cloned()
                } else if legacy_ids.contains(&current_path_legacy_id) {
                    Some(current_path_legacy_id)
                } else {
                    bail!(
                        "协调端配置包含多个无法判定的旧网络标识，拒绝迁移授权撤销记录: {}",
                        self.path.to_string_lossy()
                    );
                };

                if let Some(migration_id) = migration_id {
                    for revocation in &mut config.authorization_revocations {
                        if revocation.network_id == migration_id {
                            revocation.network_id = stable_network_id.clone();
                            changed = true;
                        }
                    }
                }
            }
        }
        if changed {
            config.authorization_revocations.sort_by(|left, right| {
                (
                    &left.network_id,
                    &left.client_id,
                    &left.public_key_fingerprint,
                )
                    .cmp(&(
                        &right.network_id,
                        &right.client_id,
                        &right.public_key_fingerprint,
                    ))
            });
            config.authorization_revocations.dedup();
        }

        if changed || !existed {
            self.save_config(&config)
                .context("初始化协调端稳定网络标识失败")?;
        }
        Ok((config, stable_network_id))
    }

    fn initialize_network_identity(&self) -> Result<(CoordinatorConfig, String)> {
        self.with_update_lock(|| self.initialize_network_identity_locked(false))
    }
}

impl BlacklistStore for CoordinatorConfigBlacklistStore {
    fn supports_authorization_revocations(&self) -> bool {
        true
    }

    fn load(&self) -> Result<BlacklistConfig> {
        self.load_config_or_default()
            .map(|config| config.blacklist)
            .with_context(|| format!("读取协调端持久黑名单失败: {}", self.path.to_string_lossy()))
    }

    fn save(&self, blacklist: &BlacklistConfig) -> Result<()> {
        self.with_update_lock(|| {
            let (mut config, _) = self.initialize_network_identity_locked(true)?;
            if config.blacklist == *blacklist {
                return Ok(());
            }
            config.blacklist = blacklist.clone();
            self.save_config(&config).context("持久黑名单配置写入失败")
        })
    }

    fn load_network_allocation(&self) -> Result<NetworkAllocation> {
        CoordinatorConfigBlacklistStore::load_network_allocation(self)
    }

    fn save_network_allocation(&self, allocation: &NetworkAllocation) -> Result<()> {
        CoordinatorConfigBlacklistStore::save_network_allocation(self, allocation)
    }

    fn load_authorization_revocations(&self) -> Result<Vec<NetworkAuthorizationRevocation>> {
        self.load_existing_config()
            .map(|config| config.authorization_revocations)
            .with_context(|| {
                format!(
                    "读取协调端持久授权撤销目录失败: {}",
                    self.path.to_string_lossy()
                )
            })
    }

    fn revoke_authorization(&self, record: &NetworkAuthorizationRevocation) -> Result<bool> {
        record.validate()?;
        self.with_update_lock(|| {
            if !self.path.exists() {
                bail!(
                    "协调端持久配置不存在，拒绝写入授权撤销记录: {}",
                    self.path.to_string_lossy()
                );
            }
            let (mut config, _) = self.initialize_network_identity_locked(false)?;
            if record.network_id != config.network_id {
                bail!(
                    "拒绝把网络 {} 的授权撤销写入当前网络 {}",
                    record.network_id,
                    config.network_id
                );
            }
            let already_revoked = config.authorization_revocations.iter().any(|existing| {
                existing.network_id == record.network_id
                    && (existing.client_id == record.client_id
                        || existing.public_key_fingerprint == record.public_key_fingerprint)
            });
            if already_revoked {
                return Ok(false);
            }

            config.authorization_revocations.push(record.clone());
            config.authorization_revocations.sort_by(|left, right| {
                (
                    &left.network_id,
                    &left.client_id,
                    &left.public_key_fingerprint,
                )
                    .cmp(&(
                        &right.network_id,
                        &right.client_id,
                        &right.public_key_fingerprint,
                    ))
            });
            config.authorization_revocations.dedup();
            self.save_config(&config)
                .context("持久授权撤销目录写入失败")?;
            Ok(true)
        })
    }

    fn lift_authorization(
        &self,
        network_id: &str,
        client_id: &str,
        public_key_fingerprint: &str,
    ) -> Result<bool> {
        self.with_update_lock(|| {
            if !self.path.exists() {
                bail!(
                    "协调端持久配置不存在，拒绝移除授权撤销记录: {}",
                    self.path.to_string_lossy()
                );
            }
            let (mut config, _) = self.initialize_network_identity_locked(false)?;
            if network_id != config.network_id {
                bail!(
                    "拒绝移除其他网络 {} 的授权撤销记录（当前网络 {}）",
                    network_id,
                    config.network_id
                );
            }
            let original_len = config.authorization_revocations.len();
            config.authorization_revocations.retain(|record| {
                !(record.network_id == network_id
                    && (record.client_id == client_id
                        || record.public_key_fingerprint == public_key_fingerprint))
            });
            if config.authorization_revocations.len() == original_len {
                return Ok(false);
            }

            self.save_config(&config)
                .context("持久授权撤销目录写入失败")?;
            Ok(true)
        })
    }

    fn authorization_network_id(&self) -> Result<String> {
        self.initialize_network_identity().map(|(_, id)| id)
    }
}

fn generate_network_id() -> Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).context("生成协调器稳定网络标识失败")?;
    let encoded = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(format!("network-{encoded}"))
}

fn legacy_path_network_id(path: &Path) -> String {
    let digest = Sha256::digest(path.to_string_lossy().as_bytes());
    let encoded = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("coordinator-config:{encoded}")
}

fn is_legacy_path_network_id(network_id: &str) -> bool {
    network_id
        .strip_prefix("coordinator-config:")
        .is_some_and(|digest| {
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

fn is_not_found(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// 为需要共享同一存储实例的调用方提供类型擦除。
pub type SharedBlacklistStore = Arc<dyn BlacklistStore>;
