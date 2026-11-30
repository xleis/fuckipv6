use super::audit::OwnerSecurityAudit;
use super::service::{generate_secret, secret_verifier, unix_time_ms};
use super::store::{OwnerLoad, OwnerPersistence};
use crate::config_manager::ConfigManager;
use anyhow::{Context, Result};
use fuckipv6_common::domain::{NodeId, RecoveryState};
use zeroize::Zeroizing;

pub(crate) async fn run_local_recovery() -> Result<()> {
    tokio::task::spawn_blocking(|| {
        let config = ConfigManager::new()?;
        let current = Zeroizing::new(rpassword::prompt_password("本机恢复码: ")?);
        let persistence = OwnerPersistence::new(config.config_dir().to_path_buf())?;
        let _lock = persistence.acquire_recovery_lock()?;
        let OwnerLoad::Complete(mut store) = persistence.load()? else {
            anyhow::bail!("无法读取已初始化的所有者记录");
        };
        let identity = config.load_node_identity()?;
        let node_id = NodeId::from_public_key(&identity.public_key_bytes());
        store.owner.validate_for_node(&node_id)?;
        if !persistence.verify_recovery_code(current.trim())? {
            anyhow::bail!("恢复码无效");
        }
        let fingerprint = store.fingerprint()?;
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
        if let RecoveryState::Configured {
            configured_at_unix_ms,
            ..
        } = &mut store.owner.recovery
        {
            *configured_at_unix_ms = unix_time_ms()?;
        }
        persistence.replace_after_recovery(&fingerprint, &store, &secret_verifier(&next))?;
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
        println!("密码已清除，旧会话已失效。请从本机进入设置以设置新密码。");
        Ok(())
    })
    .await
    .context("本机所有者恢复任务失败")?
}
