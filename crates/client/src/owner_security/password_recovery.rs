use super::audit::OwnerSecurityAudit;
use super::service::{generate_secret, secret_verifier, unix_time_ms};
use super::store::{OwnerLoad, OwnerPersistence};
use crate::config_manager::ConfigManager;
use anyhow::{Context, Result};
use fuckipv6_common::domain::{NodeId, RecoveryState};
use std::io::{self, Write};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(crate) async fn run_local_recovery() -> Result<()> {
    tokio::task::spawn_blocking(|| {
        let config = ConfigManager::new()?;
        let persistence = OwnerPersistence::new(config.config_dir().to_path_buf())?;
        let _lock = persistence.acquire_recovery_lock()?;
        let OwnerLoad::Complete(mut store) = persistence.load()? else {
            anyhow::bail!("无法读取已初始化的所有者记录");
        };
        let identity = config.load_node_identity()?;
        let node_id = NodeId::from_public_key(&identity.public_key_bytes());
        store.owner.validate_for_node(&node_id)?;
        let fingerprint = store.fingerprint()?;

        match &store.owner.recovery {
            RecoveryState::Configured { .. } | RecoveryState::RotationRequired { .. } => {
                let current = Zeroizing::new(rpassword::prompt_password("本机恢复码: ")?);
                if !persistence.verify_recovery_code(current.trim())? {
                    anyhow::bail!("恢复码无效");
                }
                let next = generate_secret()?;
                println!("新的恢复码（请离线保存）: {}", next.as_str());
                let confirmation = Zeroizing::new(rpassword::prompt_password(
                    "请重新输入新恢复码以确认已保存: ",
                )?);
                if confirmation.trim() != next.as_str() {
                    anyhow::bail!("恢复已取消，密码和会话未更改");
                }

                let audit = OwnerSecurityAudit::new(config.config_dir(), node_id)?;
                audit.record(
                    "local",
                    None,
                    "CLI",
                    "recover-owner",
                    None,
                    "password_recovery_authorized",
                )?;
                store.password_hash = None;
                store.sessions.clear();
                store.owner.sessions.clear();
                if let Some(secret_ref) = store.owner.recovery.secret_ref().cloned() {
                    store.owner.recovery = RecoveryState::Configured {
                        secret_ref,
                        configured_at_unix_ms: unix_time_ms()?,
                    };
                }
                persistence.replace_after_recovery(
                    &fingerprint,
                    &store,
                    &secret_verifier(&next),
                )?;
                audit
                    .record(
                        "local",
                        None,
                        "CLI",
                        "recover-owner",
                        None,
                        "password_recovery_completed",
                    )
                    .context("密码已清除，但恢复完成审计写入失败")?;
                println!("密码已清除，旧会话已失效。重新打开 WebUI 即可免密进入并在设置中重新配置密码。");
                Ok(())
            }
            RecoveryState::NotConfigured => {
                if store.password_hash.is_none() && store.sessions.is_empty() {
                    println!("当前节点未设置所有者密码且无活跃会话，无需恢复。");
                    return Ok(());
                }
                println!("节点 ID: {}", node_id.as_str());
                println!("配置目录: {}", config.config_dir().display());
                println!("此操作将清除当前节点的所有者密码，并使所有已登录 WebUI 会话立即失效。");
                print!("确认继续请输入 RESET: ");
                io::stdout().flush().context("刷新标准输出失败")?;
                let mut confirmation = String::new();
                io::stdin()
                    .read_line(&mut confirmation)
                    .context("读取恢复确认失败")?;
                if confirmation.trim() != "RESET" {
                    anyhow::bail!("恢复已取消，密码和会话未更改");
                }

                let audit = OwnerSecurityAudit::new(config.config_dir(), node_id)?;
                audit.record(
                    "local",
                    None,
                    "CLI",
                    "recover-owner",
                    None,
                    "password_recovery_authorized",
                )?;
                persistence.update(|current| {
                    let current_fingerprint = current.fingerprint()?;
                    if !bool::from(current_fingerprint.ct_eq(&fingerprint)) {
                        anyhow::bail!("恢复期间所有者状态已变化，请重新执行 recover-owner");
                    }
                    current.password_hash = None;
                    current.sessions.clear();
                    current.owner.sessions.clear();
                    Ok(())
                })?;
                audit
                    .record(
                        "local",
                        None,
                        "CLI",
                        "recover-owner",
                        None,
                        "password_recovery_completed",
                    )
                    .context("密码已清除，但恢复完成审计写入失败")?;
                println!("密码已清除，旧会话已失效。重新打开 WebUI 即可免密进入并在设置中重新配置密码。");
                Ok(())
            }
        }
    })
    .await
    .context("本机所有者恢复任务失败")?
}
