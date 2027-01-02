use super::audit::{AuditExportBundle, AuditLedgerHealth, OwnerSecurityAudit};
use super::store::{OwnerLoad, OwnerPersistence, OwnerStore, SessionChannel, StoredSession};
use super::webauthn::OwnerWebauthn;
use crate::config_manager::ConfigManager;
use anyhow::{Context, Result};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use fuckipv6_common::domain::{AuditExportFilter, NodeId, PasskeyCredentialId, SessionRef};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use webauthn_rs::prelude::Url;
use zeroize::Zeroizing;

const OWNER_SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
const RECENT_AUTHENTICATION_TTL: Duration = Duration::from_secs(5 * 60);
const OWNER_SESSION_TOKEN_PREFIX: &str = "fv1_";
const MAX_BOOTSTRAP_FAILURES: u32 = 5;
const BOOTSTRAP_BACKOFF: Duration = Duration::from_secs(2);
const MAX_BOOTSTRAP_BACKOFF: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerBootstrapChannel {
    Local,
    Public,
}

impl OwnerBootstrapChannel {
    pub(crate) const fn audit_label(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Public => "public",
        }
    }
}

/// The HTTP fallback uses password sessions bound to the verified request
/// origin. WebAuthn and the existing HTTPS/local scopes keep their fixed origins.
#[derive(Clone, Copy)]
pub(crate) enum OwnerSessionScope<'a> {
    Channel(OwnerBootstrapChannel),
    PublicHttp(&'a Url),
}

impl OwnerSessionScope<'_> {
    fn channel(self) -> OwnerBootstrapChannel {
        match self {
            Self::Channel(channel) => channel,
            Self::PublicHttp(_) => OwnerBootstrapChannel::Public,
        }
    }
}

impl From<OwnerBootstrapChannel> for OwnerSessionScope<'_> {
    fn from(channel: OwnerBootstrapChannel) -> Self {
        Self::Channel(channel)
    }
}

#[derive(Error, Debug)]
#[allow(dead_code)] // Legacy Passkey error variants are test-only.
pub(crate) enum OwnerSecurityError {
    #[error("所有者已完成初始化")]
    AlreadyInitialized,
    #[error("初始化码无效")]
    InvalidBootstrapCode,
    #[error("初始化尝试过多，请稍后重试")]
    RateLimited,
    #[error("已有 Passkey 注册流程正在进行")]
    CeremonyInProgress,
    #[error("Passkey 注册流程已过期或不存在")]
    CeremonyMissing,
    #[error("Passkey 认证流程已过期或不存在")]
    AuthenticationCeremonyMissing,
    #[error("节点所有者尚未初始化")]
    NotInitialized,
    #[error("所有者会话无效或已过期")]
    InvalidSession,
    #[error("密码不正确")]
    IncorrectPassword,
    #[error("密码须为 8 至 128 字节，且不能全为空白")]
    InvalidPassword,
    #[error("该操作需要最近五分钟内确认所有者身份")]
    RecentAuthenticationRequired,
    #[error("导出安全审计前必须显式确认")]
    AuditExportConfirmationRequired,
    #[error("安全审计导出范围无效: {0}")]
    InvalidAuditExportFilter(String),
    #[error("Passkey 凭据不存在")]
    PasskeyNotFound,
    #[error("Passkey 凭据已存在，拒绝替换")]
    PasskeyAlreadyExists,
    #[error("Passkey 凭据已撤销")]
    PasskeyAlreadyRevoked,
    #[error("Passkey 数量已达到上限")]
    PasskeyLimitReached,
    #[error("Passkey 名称无效")]
    InvalidPasskeyLabel,
    #[error("不能撤销最后一个可用 Passkey")]
    LastPasskey,
    #[error("必须先确认已离线保存恢复码")]
    RecoveryNotConfirmed,
    #[error("所有者安全状态失败关闭")]
    CorruptState,
    #[error("所有者安全操作失败")]
    Internal(#[from] anyhow::Error),
}

type ServiceResult<T> = std::result::Result<T, OwnerSecurityError>;

struct AttemptState {
    failures: u32,
    blocked_until: Option<Instant>,
}

impl AttemptState {
    const fn new() -> Self {
        Self {
            failures: 0,
            blocked_until: None,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AuthenticatedOwnerSession {
    pub(crate) reference: SessionRef,
    pub(crate) credential_id: Option<PasskeyCredentialId>,
    pub(crate) channel: SessionChannel,
    pub(crate) expires_at_unix_ms: u64,
    pub(crate) last_authenticated_at_unix_ms: u64,
}

impl AuthenticatedOwnerSession {
    pub(crate) fn recently_authenticated(&self, now_unix_ms: u64) -> bool {
        now_unix_ms.saturating_sub(self.last_authenticated_at_unix_ms)
            <= RECENT_AUTHENTICATION_TTL.as_millis() as u64
    }
}

#[derive(Debug)]
pub(crate) struct IssuedOwnerSession {
    pub(crate) token: Zeroizing<String>,
    pub(crate) session: AuthenticatedOwnerSession,
}

pub(crate) struct OwnerSecurityService {
    persistence: OwnerPersistence,
    audit: Arc<OwnerSecurityAudit>,
    local_webauthn: OwnerWebauthn,
    public_webauthn: Option<OwnerWebauthn>,
    node_id: NodeId,
    password_attempts: [Mutex<AttemptState>; 2],
}

impl OwnerSecurityService {
    pub(crate) fn open(
        config: &ConfigManager,
        port: u16,
        public_origin: Option<&Url>,
        audit: Option<Arc<OwnerSecurityAudit>>,
    ) -> Result<Self> {
        let service = Self::new(config, port, public_origin, audit)?;
        if matches!(service.persistence.load()?, OwnerLoad::Uninitialized) {
            let display_name = config
                .node_display_name()?
                .unwrap_or_else(|| "本机所有者".into());
            let store = OwnerStore::without_password(service.node_id.clone(), display_name)?;
            service.persistence.commit_owner(&store, None)?;
        }
        service.load_complete()?;
        service.migrate_legacy_initial_password()?;
        if let Err(error) = service.persistence.consume_bootstrap_code() {
            tracing::warn!(%error, "无法清理旧的初始化码验证器");
        }
        Ok(service)
    }

    fn migrate_legacy_initial_password(&self) -> Result<()> {
        let password = match self.persistence.read_initial_password() {
            Ok(Some(password)) => password,
            Ok(None) => return Ok(()),
            Err(error) => {
                tracing::warn!(%error, "无法验证旧版首次登录密码，保留当前所有者密码");
                return Ok(());
            }
        };
        let current_hash = self.load_complete()?.password_hash;
        if let Some(expected_hash) = current_hash
            .as_deref()
            .filter(|hash| owner_password_matches_hash(password.as_str(), hash))
        {
            let expected_hash = expected_hash.to_owned();
            self.persistence.update(|store| {
                if store.password_hash.as_deref() == Some(expected_hash.as_str()) {
                    store.password_hash = None;
                    store.sessions.clear();
                    store.owner.sessions.clear();
                }
                Ok(())
            })?;
            tracing::info!("已迁移旧版自动生成的 WebUI 密码；当前节点未设置所有者密码");
        }
        if let Err(error) = self.persistence.remove_initial_password() {
            tracing::warn!(%error, "无法清理旧版首次登录密码文件");
        }
        Ok(())
    }

    fn new(
        config: &ConfigManager,
        port: u16,
        public_origin: Option<&Url>,
        audit: Option<Arc<OwnerSecurityAudit>>,
    ) -> Result<Self> {
        let identity = config.load_node_identity()?;
        let node_id = NodeId::from_public_key(&identity.public_key_bytes());
        let persistence = OwnerPersistence::new(config.config_dir().to_path_buf())?;
        let audit = match audit {
            Some(audit) => audit,
            None => Arc::new(OwnerSecurityAudit::new(
                config.config_dir(),
                node_id.clone(),
            )?),
        };
        let local_webauthn = OwnerWebauthn::new(port)?;
        let public_webauthn = public_origin.map(OwnerWebauthn::public).transpose()?;
        Ok(Self {
            persistence,
            audit,
            local_webauthn,
            public_webauthn,
            node_id,
            password_attempts: [const { Mutex::new(AttemptState::new()) }; 2],
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_bootstrap_audit(
        &self,
        channel: Option<OwnerBootstrapChannel>,
        source_ip: Option<IpAddr>,
        method: &str,
        path: &str,
        status: Option<u16>,
        outcome: &str,
    ) -> Result<()> {
        self.audit.record(
            channel.map_or("unknown", OwnerBootstrapChannel::audit_label),
            source_ip,
            method,
            path,
            status,
            outcome,
        )
    }

    pub(crate) fn audit_health(&self) -> AuditLedgerHealth {
        self.audit.health()
    }

    pub(crate) fn export_audit<'a>(
        &'a self,
        scope: impl Into<OwnerSessionScope<'a>>,
        session_token: &str,
        confirmed: bool,
        filter: &AuditExportFilter,
    ) -> ServiceResult<AuditExportBundle> {
        let now_unix_ms = unix_time_ms()?;
        let session = self.authenticate_session_at(scope.into(), session_token, now_unix_ms)?;
        if !session.recently_authenticated(now_unix_ms) {
            return Err(OwnerSecurityError::RecentAuthenticationRequired);
        }
        if !confirmed {
            return Err(OwnerSecurityError::AuditExportConfirmationRequired);
        }
        self.audit.export(filter).map_err(|error| {
            match error.downcast::<super::audit::AuditLedgerError>() {
                Ok(super::audit::AuditLedgerError::InvalidExportFilter(message)) => {
                    OwnerSecurityError::InvalidAuditExportFilter(message)
                }
                Ok(error) => OwnerSecurityError::Internal(error.into()),
                Err(error) => OwnerSecurityError::Internal(error),
            }
        })
    }

    pub(crate) fn origin_for<'a>(
        &'a self,
        scope: impl Into<OwnerSessionScope<'a>>,
    ) -> ServiceResult<&'a str> {
        self.session_binding(scope.into()).map(|(_, origin)| origin)
    }

    fn session_binding<'a>(
        &'a self,
        scope: OwnerSessionScope<'a>,
    ) -> ServiceResult<(&'a str, &'a str)> {
        match scope {
            OwnerSessionScope::Channel(channel) => {
                let webauthn = self.webauthn_for(channel)?;
                Ok((webauthn.rp_id(), webauthn.origin()))
            }
            OwnerSessionScope::PublicHttp(origin) => Ok((
                origin.host_str().ok_or(OwnerSecurityError::CorruptState)?,
                origin.as_str(),
            )),
        }
    }

    pub(crate) fn password_configured(&self) -> ServiceResult<bool> {
        Ok(self.load_complete()?.password_hash.is_some())
    }

    /// Issue a local owner session for the embedded desktop shell, which trusts
    /// the current OS user instead of prompting for the WebUI owner password.
    pub(crate) fn issue_local_os_owner_session(
        &self,
        previous_token: Option<&str>,
    ) -> ServiceResult<IssuedOwnerSession> {
        self.load_complete()?;
        let previous = previous_token
            .map(|token| self.authenticate_session(OwnerBootstrapChannel::Local, token))
            .transpose()?;
        let now = unix_time_ms()?;
        let (token, stored) = self.new_password_session(
            OwnerBootstrapChannel::Local.into(),
            now,
            previous.as_ref().map(|session| session.expires_at_unix_ms),
        )?;
        self.persistence
            .update(|store| {
                if let Some(previous) = &previous {
                    if now >= previous.expires_at_unix_ms
                        || !store.remove_session(&previous.reference)
                    {
                        return Err(OwnerSecurityError::InvalidSession.into());
                    }
                }
                store.prune_expired_sessions(now);
                store.insert_session_evicting_oldest(stored.clone())?;
                Ok(())
            })
            .map_err(map_owner_update_error)?;
        let session = authenticated_session(stored);
        Ok(IssuedOwnerSession { token, session })
    }

    fn new_password_session(
        &self,
        scope: OwnerSessionScope<'_>,
        now: u64,
        expires_at: Option<u64>,
    ) -> ServiceResult<(Zeroizing<String>, StoredSession)> {
        let (rp_id, origin) = self.session_binding(scope)?;
        let expires_at_unix_ms = expires_at.unwrap_or(
            now.checked_add(duration_millis(OWNER_SESSION_TTL)?)
                .context("所有者会话过期时间溢出")?,
        );
        let (token, reference) = generate_session_token()?;
        Ok((
            token,
            StoredSession {
                reference,
                credential_id: None,
                channel: session_channel(scope.channel()),
                rp_id: rp_id.to_string(),
                origin: origin.to_string(),
                created_at_unix_ms: now,
                expires_at_unix_ms,
                last_authenticated_at_unix_ms: now,
            },
        ))
    }

    pub(crate) fn authenticate_with_password<'a>(
        &'a self,
        scope: impl Into<OwnerSessionScope<'a>>,
        password: Option<&str>,
        previous_token: Option<&str>,
    ) -> ServiceResult<IssuedOwnerSession> {
        let scope = scope.into();
        let channel = scope.channel();
        let previous = previous_token
            .map(|token| self.authenticate_session(scope, token))
            .transpose()?;
        let hash = self.load_complete()?.password_hash;
        self.verify_password(channel, hash.as_deref(), password)?;
        let now = unix_time_ms()?;
        let (token, stored) = self.new_password_session(
            scope,
            now,
            previous.as_ref().map(|session| session.expires_at_unix_ms),
        )?;
        let session = authenticated_session(stored.clone());
        self.persistence
            .update(|store| {
                if store.password_hash != hash {
                    return Err(OwnerSecurityError::IncorrectPassword.into());
                }
                if let Some(previous) = &previous {
                    if now >= previous.expires_at_unix_ms
                        || !store.remove_session(&previous.reference)
                    {
                        return Err(OwnerSecurityError::InvalidSession.into());
                    }
                }
                store.prune_expired_sessions(now);
                if hash.is_none() && previous.is_none() {
                    store.insert_passwordless_session(stored)?;
                } else {
                    store.insert_session_evicting_oldest(stored)?;
                }
                Ok(())
            })
            .map_err(map_owner_update_error)?;
        Ok(IssuedOwnerSession { token, session })
    }

    pub(crate) fn set_password<'a>(
        &'a self,
        scope: impl Into<OwnerSessionScope<'a>>,
        session_token: &str,
        current_password: Option<&str>,
        new_password: Option<&str>,
    ) -> ServiceResult<IssuedOwnerSession> {
        let scope = scope.into();
        let channel = scope.channel();
        let previous = self.authenticate_session(scope, session_token)?;
        let hash = self.load_complete()?.password_hash;
        self.verify_password(channel, hash.as_deref(), current_password)?;
        let new_hash = new_password.map(hash_owner_password).transpose()?;
        let now = unix_time_ms()?;
        let (token, stored) =
            self.new_password_session(scope, now, Some(previous.expires_at_unix_ms))?;
        let session = authenticated_session(stored.clone());
        self.persistence
            .update(|store| {
                if now >= previous.expires_at_unix_ms
                    || store.session(&previous.reference).is_none()
                {
                    return Err(OwnerSecurityError::InvalidSession.into());
                }
                if store.password_hash != hash {
                    return Err(OwnerSecurityError::IncorrectPassword.into());
                }
                store.password_hash = new_hash;
                store.sessions.clear();
                store.owner.sessions.clear();
                store.insert_session(stored)?;
                Ok(())
            })
            .map_err(map_owner_update_error)?;
        if let Err(error) = self.persistence.remove_initial_password() {
            tracing::warn!(%error, "无法删除已经失效的首次登录密码文件");
        }
        Ok(IssuedOwnerSession { token, session })
    }

    fn verify_password(
        &self,
        channel: OwnerBootstrapChannel,
        hash: Option<&str>,
        password: Option<&str>,
    ) -> ServiceResult<()> {
        let Some(hash) = hash else {
            return Ok(());
        };
        let mut attempts = self.password_attempts
            [usize::from(channel == OwnerBootstrapChannel::Public)]
        .try_lock()
        .map_err(|_| OwnerSecurityError::RateLimited)?;
        if attempts
            .blocked_until
            .is_some_and(|until| until > Instant::now())
        {
            return Err(OwnerSecurityError::RateLimited);
        }
        let parsed = PasswordHash::new(hash).map_err(|_| OwnerSecurityError::CorruptState)?;
        if password.is_some_and(|value| {
            value.len() <= 128
                && Argon2::default()
                    .verify_password(value.as_bytes(), &parsed)
                    .is_ok()
        }) {
            attempts.failures = 0;
            attempts.blocked_until = None;
            return Ok(());
        }
        attempts.failures = attempts.failures.saturating_add(1);
        if attempts.failures >= MAX_BOOTSTRAP_FAILURES {
            let shift = (attempts.failures - MAX_BOOTSTRAP_FAILURES).min(8);
            attempts.blocked_until = Some(
                Instant::now() + (BOOTSTRAP_BACKOFF * (1 << shift)).min(MAX_BOOTSTRAP_BACKOFF),
            );
        }
        Err(OwnerSecurityError::IncorrectPassword)
    }

    pub(crate) fn authenticate_session<'a>(
        &'a self,
        scope: impl Into<OwnerSessionScope<'a>>,
        token: &str,
    ) -> ServiceResult<AuthenticatedOwnerSession> {
        self.authenticate_session_at(scope.into(), token, unix_time_ms()?)
    }

    fn authenticate_session_at<'a>(
        &'a self,
        scope: impl Into<OwnerSessionScope<'a>>,
        token: &str,
        now_unix_ms: u64,
    ) -> ServiceResult<AuthenticatedOwnerSession> {
        let reference =
            session_reference_from_token(token).map_err(|_| OwnerSecurityError::InvalidSession)?;
        let store = self.load_complete()?;
        let session = store
            .session(&reference)
            .cloned()
            .ok_or(OwnerSecurityError::InvalidSession)?;
        let scope = scope.into();
        if session.channel != session_channel(scope.channel())
            || now_unix_ms >= session.expires_at_unix_ms
        {
            if now_unix_ms >= session.expires_at_unix_ms {
                let expired = reference.clone();
                self.persistence
                    .update(|store| {
                        store.remove_session(&expired);
                        Ok(())
                    })
                    .map_err(OwnerSecurityError::Internal)?;
            }
            return Err(OwnerSecurityError::InvalidSession);
        }
        let (rp_id, origin) = self.session_binding(scope)?;
        if session.rp_id != rp_id || session.origin != origin {
            return Err(OwnerSecurityError::InvalidSession);
        }
        if session
            .credential_id
            .as_ref()
            .is_some_and(|id| store.active_credential(id).is_none())
        {
            return Err(OwnerSecurityError::InvalidSession);
        }
        Ok(authenticated_session(session))
    }

    pub(crate) fn logout<'a>(
        &'a self,
        scope: impl Into<OwnerSessionScope<'a>>,
        session_token: &str,
    ) -> ServiceResult<bool> {
        let reference = session_reference_from_token(session_token)
            .map_err(|_| OwnerSecurityError::InvalidSession)?;
        let store = self.load_complete()?;
        let Some(session) = store.session(&reference) else {
            return Ok(false);
        };
        let scope = scope.into();
        let (rp_id, origin) = self.session_binding(scope)?;
        if session.channel != session_channel(scope.channel())
            || session.rp_id != rp_id
            || session.origin != origin
        {
            return Ok(false);
        }
        self.persistence
            .update(|store| Ok(store.remove_session(&reference)))?;
        Ok(true)
    }

    fn load_complete(&self) -> ServiceResult<OwnerStore> {
        match self.persistence.load()? {
            OwnerLoad::Complete(store) => {
                validate_owner_node(&store, &self.node_id)?;
                Ok(store)
            }
            OwnerLoad::Uninitialized => Err(OwnerSecurityError::NotInitialized),
            OwnerLoad::Corrupt(_) => Err(OwnerSecurityError::CorruptState),
        }
    }

    fn webauthn_for(&self, channel: OwnerBootstrapChannel) -> ServiceResult<&OwnerWebauthn> {
        match channel {
            OwnerBootstrapChannel::Local => Ok(&self.local_webauthn),
            OwnerBootstrapChannel::Public => self
                .public_webauthn
                .as_ref()
                .ok_or(OwnerSecurityError::CorruptState),
        }
    }
}

fn validate_owner_node(store: &OwnerStore, expected: &NodeId) -> Result<()> {
    if &store.owner.node_id != expected {
        anyhow::bail!("所有者记录与当前节点身份不匹配");
    }
    Ok(())
}

fn owner_password_matches_hash(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|parsed| {
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    })
}

fn hash_owner_password(password: &str) -> ServiceResult<String> {
    if !(8..=128).contains(&password.len()) || password.trim().is_empty() {
        return Err(OwnerSecurityError::InvalidPassword);
    }
    Argon2::default()
        .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
        .map(|hash| hash.to_string())
        .map_err(|_| OwnerSecurityError::Internal(anyhow::anyhow!("owner password hashing failed")))
}

pub(super) fn generate_secret() -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).context("无法生成所有者安全凭据")?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_ref())))
}

pub(super) fn secret_verifier(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

pub(super) fn unix_time_ms() -> Result<u64> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("系统时间早于 Unix epoch")?
        .as_millis();
    u64::try_from(millis).context("系统时间超出范围")
}

fn duration_millis(duration: Duration) -> Result<u64> {
    u64::try_from(duration.as_millis()).context("时间间隔超出范围")
}

fn generate_session_token() -> Result<(Zeroizing<String>, SessionRef)> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).context("无法生成所有者会话令牌")?;
    let token = Zeroizing::new(format!(
        "{OWNER_SESSION_TOKEN_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(bytes.as_ref())
    ));
    let reference = session_reference_from_token(token.as_str())?;
    Ok((token, reference))
}

fn session_reference_from_token(token: &str) -> Result<SessionRef> {
    let encoded = token
        .strip_prefix(OWNER_SESSION_TOKEN_PREFIX)
        .ok_or_else(|| anyhow::anyhow!("所有者会话令牌格式无效"))?;
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .context("所有者会话令牌格式无效")?;
    if decoded.len() != 32 {
        anyhow::bail!("所有者会话令牌格式无效");
    }
    let mut digest = Sha256::new();
    digest.update(b"fuckipv6-owner-session-v1");
    digest.update(token.as_bytes());
    Ok(SessionRef::new(digest.finalize().into()))
}

fn session_channel(channel: OwnerBootstrapChannel) -> SessionChannel {
    match channel {
        OwnerBootstrapChannel::Local => SessionChannel::Local,
        OwnerBootstrapChannel::Public => SessionChannel::Public,
    }
}

fn authenticated_session(session: StoredSession) -> AuthenticatedOwnerSession {
    AuthenticatedOwnerSession {
        reference: session.reference,
        credential_id: session.credential_id,
        channel: session.channel,
        expires_at_unix_ms: session.expires_at_unix_ms,
        last_authenticated_at_unix_ms: session.last_authenticated_at_unix_ms,
    }
}

fn map_owner_update_error(error: anyhow::Error) -> OwnerSecurityError {
    match error.downcast::<OwnerSecurityError>() {
        Ok(error) => error,
        Err(error) => OwnerSecurityError::Internal(error),
    }
}
