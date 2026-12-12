use anyhow::{bail, Context, Result};
use fuckipv6_common::{Identity, NetworkAuthorizationRevocation};
use std::sync::Arc;
use tokio::sync::RwLock;

use super::blacklist::SharedBlacklistStore;

/// 网络作用域内的持久授权撤销目录。
///
/// 查询直接从持久存储加载，任何读取或解析失败都会返回错误，调用方必须将其
/// 视为“已撤销”并拒绝注册。读操作可并发执行；撤销和解撤销串行执行。实际
/// 单条记录的原子替换由存储实现负责，避免多个协调器实例丢失更新。
#[derive(Clone)]
pub struct NetworkAuthorizationDirectory {
    network_id: String,
    store: SharedBlacklistStore,
    operation_gate: Arc<RwLock<()>>,
}

impl NetworkAuthorizationDirectory {
    pub fn new(network_id: impl Into<String>, store: SharedBlacklistStore) -> Result<Self> {
        let network_id = network_id.into();
        if network_id.trim().is_empty() {
            bail!("授权撤销目录网络标识不能为空");
        }
        Ok(Self {
            network_id,
            store,
            operation_gate: Arc::new(RwLock::new(())),
        })
    }

    pub fn network_id(&self) -> &str {
        &self.network_id
    }

    /// 精确查询当前网络内的撤销记录。
    ///
    /// 客户端 ID 或公钥指纹任一命中即视为已撤销。存储读取失败返回错误，绝不
    /// 降级为空目录；其他网络的记录不会参与当前网络的判定。
    pub async fn is_revoked(&self, client_id: &str, public_key: &[u8]) -> Result<bool> {
        let record = self.record_for(client_id, public_key)?;
        let _guard = self.operation_gate.read().await;
        let store = self.store.clone();
        let network_id = self.network_id.clone();
        tokio::task::spawn_blocking(move || {
            store.load_authorization_revocations().map(|revocations| {
                revocations.iter().any(|existing| {
                    existing.network_id == network_id
                        && (existing.client_id == record.client_id
                            || existing.public_key_fingerprint == record.public_key_fingerprint)
                })
            })
        })
        .await
        .context("等待授权撤销查询任务失败")?
    }

    /// 持久化一条当前网络的撤销记录。
    ///
    /// 返回 `true` 表示新增了撤销记录，`false` 表示该身份已处于撤销状态。
    pub async fn revoke(&self, client_id: &str, public_key: &[u8]) -> Result<bool> {
        let record = self.record_for(client_id, public_key)?;
        let _guard = self.operation_gate.write().await;
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.revoke_authorization(&record))
            .await
            .context("等待授权撤销写入任务失败")?
    }

    /// 移除当前网络中与客户端 ID 或公钥指纹匹配的撤销记录。
    pub async fn lift(&self, client_id: &str, public_key: &[u8]) -> Result<bool> {
        let record = self.record_for(client_id, public_key)?;
        let _guard = self.operation_gate.write().await;
        let store = self.store.clone();
        let network_id = self.network_id.clone();
        tokio::task::spawn_blocking(move || {
            store.lift_authorization(
                &network_id,
                &record.client_id,
                &record.public_key_fingerprint,
            )
        })
        .await
        .context("等待授权撤销移除任务失败")?
    }

    /// 返回当前网络的全部撤销记录；读取失败时返回错误。
    pub async fn list(&self) -> Result<Vec<NetworkAuthorizationRevocation>> {
        let _guard = self.operation_gate.read().await;
        let store = self.store.clone();
        let network_id = self.network_id.clone();
        tokio::task::spawn_blocking(move || {
            store.load_authorization_revocations().map(|revocations| {
                revocations
                    .into_iter()
                    .filter(|record| record.network_id == network_id)
                    .collect()
            })
        })
        .await
        .context("等待授权撤销列表任务失败")?
    }

    fn record_for(
        &self,
        client_id: &str,
        public_key: &[u8],
    ) -> Result<NetworkAuthorizationRevocation> {
        let client_id = client_id.trim();
        if client_id.is_empty() {
            bail!("节点 ID 不能为空");
        }
        if public_key.len() != 32 {
            bail!("节点公钥必须为 32 字节");
        }
        Ok(NetworkAuthorizationRevocation {
            network_id: self.network_id.clone(),
            client_id: client_id.to_string(),
            public_key_fingerprint: Identity::public_key_fingerprint(public_key),
        })
    }
}
