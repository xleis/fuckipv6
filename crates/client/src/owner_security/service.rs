use super::audit::{AuditExportBundle, AuditLedgerHealth, OwnerSecurityAudit};
#[cfg(test)]
use super::store::CommitOutcome;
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
#[cfg(test)]
use fuckipv6_common::domain::PasskeyCredentialRef;
use fuckipv6_common::domain::{AuditExportFilter, NodeId, PasskeyCredentialId, SessionRef};
#[cfg(test)]
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
#[cfg(test)]
use subtle::ConstantTimeEq;
use thiserror::Error;
use webauthn_rs::prelude::Url;
#[cfg(test)]
use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, Passkey, PasskeyAuthentication,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse,
};
use zeroize::Zeroizing;

#[cfg(test)]
const CEREMONY_TTL: Duration = Duration::from_secs(5 * 60);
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

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BootstrapPhase {
    NoOwner,
    #[cfg(test)]
    AwaitingPasskey,
    AwaitingRecoveryConfirmation,
    Complete,
}

#[cfg(test)]
impl BootstrapPhase {
    pub(crate) fn is_initialized(self) -> bool {
        self == Self::Complete
    }
}

#[cfg(test)]
#[derive(Debug, Serialize)]
pub(crate) struct BootstrapStatus {
    pub(crate) phase: BootstrapPhase,
    pub(crate) initialized: bool,
    pub(crate) origin: String,
}

#[derive(Error, Debug)]
#[cfg_attr(not(test), allow(dead_code))] // Legacy Passkey error variants are test-only.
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

#[cfg(test)]
enum State {
    NoOwner,
    #[cfg(test)]
    AwaitingPasskey {
        registration: PasskeyRegistration,
        channel: OwnerBootstrapChannel,
        started_at: Instant,
    },
    AwaitingRecoveryConfirmation {
        candidate: OwnerStore,
        recovery_verifier: [u8; 32],
        channel: OwnerBootstrapChannel,
        started_at: Instant,
    },
    Complete,
}

#[cfg(test)]
enum AuthenticationPurpose {
    Login,
    Reauthenticate(SessionRef),
}

#[cfg(test)]
struct AuthenticationCeremony {
    authentication: PasskeyAuthentication,
    channel: OwnerBootstrapChannel,
    purpose: AuthenticationPurpose,
    started_at: Instant,
}

#[cfg(test)]
struct PasskeyRegistrationCeremony {
    registration: PasskeyRegistration,
    channel: OwnerBootstrapChannel,
    session_reference: SessionRef,
    label: String,
    started_at: Instant,
}

#[derive(Default)]
#[cfg(test)]
struct OwnerCeremonies {
    authentication: Option<AuthenticationCeremony>,
    passkey_registration: Option<PasskeyRegistrationCeremony>,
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

#[derive(Debug, Clone)]
#[cfg(test)]
pub(crate) struct IssuedPasskey {
    pub(crate) passkey: PasskeyCredentialRef,
}

pub(crate) struct OwnerSecurityService {
    persistence: OwnerPersistence,
    audit: Arc<OwnerSecurityAudit>,
    local_webauthn: OwnerWebauthn,
    public_webauthn: Option<OwnerWebauthn>,
    node_id: NodeId,
    #[cfg(test)]
    display_name: String,
    #[cfg(test)]
    state: Mutex<State>,
    #[cfg(test)]
    ceremonies: Mutex<OwnerCeremonies>,
    #[cfg(test)]
    attempts: Mutex<AttemptState>,
    password_attempts: [Mutex<AttemptState>; 2],
}

impl OwnerSecurityService {
    /// Initialize the owner bootstrap boundary for a running WebUI.
    ///
    /// When no owner exists, this rotates the one-time bootstrap verifier and
    /// returns the plaintext code for the caller to display once on the local
    /// terminal. Incomplete WebAuthn ceremonies never survive a process
    /// restart because registration state is held only in memory.
    #[cfg(test)]
    pub(crate) fn from_config(
        config: &ConfigManager,
        port: u16,
    ) -> Result<(Self, Option<Zeroizing<String>>)> {
        Self::from_config_with_public_origin(config, port, None)
    }

    /// Initialize the owner bootstrap boundary with both local and verified
    /// public WebAuthn origins. A public origin is optional and is only supplied
    /// after the surrounding exposure policy has validated it.
    #[cfg(test)]
    pub(crate) fn from_config_with_public_origin(
        config: &ConfigManager,
        port: u16,
        public_origin: Option<&Url>,
    ) -> Result<(Self, Option<Zeroizing<String>>)> {
        let service = Self::new(config, port, public_origin, None)?;
        let (state, bootstrap_code) = match service.persistence.load()? {
            OwnerLoad::Uninitialized => {
                let code = generate_secret()?;
                service.persistence.provision_bootstrap_code(&code)?;
                (State::NoOwner, Some(code))
            }
            OwnerLoad::Complete(store) => {
                validate_owner_node(&store, &service.node_id)?;
                (State::Complete, None)
            }
            OwnerLoad::Corrupt(reason) => anyhow::bail!("所有者安全状态损坏: {reason}"),
        };
        *service.state.lock().expect("owner state") = state;
        Ok((service, bootstrap_code))
    }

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
        #[cfg(test)]
        let display_name = config
            .node_display_name()?
            .unwrap_or_else(|| "本机所有者".to_string());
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
            #[cfg(test)]
            display_name,
            #[cfg(test)]
            state: Mutex::new(State::NoOwner),
            #[cfg(test)]
            ceremonies: Mutex::new(OwnerCeremonies::default()),
            #[cfg(test)]
            attempts: Mutex::new(AttemptState::new()),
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

    #[cfg(test)]
    pub(crate) fn audit_path(&self) -> std::path::PathBuf {
        self.audit.active_path()
    }

    #[cfg(test)]
    pub(crate) fn status(&self) -> ServiceResult<BootstrapStatus> {
        self.status_for(OwnerBootstrapChannel::Local)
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

    #[cfg(test)]
    pub(crate) fn status_for(
        &self,
        channel: OwnerBootstrapChannel,
    ) -> ServiceResult<BootstrapStatus> {
        let webauthn = self.webauthn_for(channel)?;
        let persisted = self
            .persistence
            .load()
            .map_err(OwnerSecurityError::Internal)?;
        let phase = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| OwnerSecurityError::CorruptState)?;
            match persisted {
                OwnerLoad::Uninitialized => {
                    // An owner that disappeared from disk must never be
                    // reopened as an uninitialized node in this process.
                    if matches!(*state, State::Complete) {
                        return Err(OwnerSecurityError::CorruptState);
                    }
                }
                OwnerLoad::Complete(store) => {
                    validate_owner_node(&store, &self.node_id)
                        .map_err(OwnerSecurityError::Internal)?;
                    *state = State::Complete;
                }
                OwnerLoad::Corrupt(_) => return Err(OwnerSecurityError::CorruptState),
            }
            expire_ceremony(&mut state, Instant::now());
            phase_of(&state)
        };
        Ok(BootstrapStatus {
            phase,
            initialized: phase.is_initialized(),
            origin: webauthn.origin().to_string(),
        })
    }

    #[cfg(test)]
    pub(crate) fn verify_bootstrap_code(&self, code: &str) -> ServiceResult<()> {
        self.verify_bootstrap_code_for(OwnerBootstrapChannel::Local, code)
    }

    #[cfg(test)]
    pub(crate) fn verify_bootstrap_code_for(
        &self,
        channel: OwnerBootstrapChannel,
        code: &str,
    ) -> ServiceResult<()> {
        self.webauthn_for(channel)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| OwnerSecurityError::CorruptState)?;
        expire_ceremony(&mut state, Instant::now());
        if matches!(*state, State::Complete) {
            return Err(OwnerSecurityError::AlreadyInitialized);
        }
        self.check_bootstrap_code_locked(code)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn start_registration(
        &self,
        code: &str,
    ) -> ServiceResult<CreationChallengeResponse> {
        self.start_registration_for(OwnerBootstrapChannel::Local, code)
    }

    #[cfg(test)]
    pub(crate) fn start_registration_for(
        &self,
        channel: OwnerBootstrapChannel,
        code: &str,
    ) -> ServiceResult<CreationChallengeResponse> {
        let webauthn = self.webauthn_for(channel)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| OwnerSecurityError::CorruptState)?;
        expire_ceremony(&mut state, Instant::now());
        match &*state {
            State::Complete => return Err(OwnerSecurityError::AlreadyInitialized),
            State::AwaitingPasskey { .. } | State::AwaitingRecoveryConfirmation { .. } => {
                return Err(OwnerSecurityError::CeremonyInProgress)
            }
            State::NoOwner => {}
        }

        // Another process may have completed initialization since this
        // process started. Never trust the in-memory state for ownership.
        match self.persistence.load()? {
            OwnerLoad::Uninitialized => {}
            OwnerLoad::Complete(store) => {
                validate_owner_node(&store, &self.node_id)?;
                *state = State::Complete;
                return Err(OwnerSecurityError::AlreadyInitialized);
            }
            OwnerLoad::Corrupt(_) => return Err(OwnerSecurityError::CorruptState),
        }
        self.check_bootstrap_code_locked(code)?;
        let (challenge, registration) =
            webauthn.start_registration(&self.node_id, &self.display_name, &[])?;
        *state = State::AwaitingPasskey {
            registration,
            channel,
            started_at: Instant::now(),
        };
        Ok(challenge)
    }

    #[cfg(test)]
    pub(crate) fn finish_registration_for(
        &self,
        channel: OwnerBootstrapChannel,
        response: &RegisterPublicKeyCredential,
    ) -> ServiceResult<String> {
        let registration = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| OwnerSecurityError::CorruptState)?;
            expire_ceremony(&mut state, Instant::now());
            let State::AwaitingPasskey {
                channel: ceremony_channel,
                ..
            } = &*state
            else {
                return Err(OwnerSecurityError::CeremonyMissing);
            };
            if *ceremony_channel != channel {
                return Err(OwnerSecurityError::CeremonyMissing);
            }
            let State::AwaitingPasskey { registration, .. } =
                std::mem::replace(&mut *state, State::NoOwner)
            else {
                unreachable!("ceremony channel was checked while holding the state lock");
            };
            registration
        };
        let passkey = self
            .webauthn_for(channel)?
            .finish_registration(response, &registration)?;
        self.finish_with_passkey(passkey, channel)
    }

    #[cfg(test)]
    fn finish_with_passkey(
        &self,
        passkey: Passkey,
        channel: OwnerBootstrapChannel,
    ) -> ServiceResult<String> {
        let created_at_unix_ms = unix_time_ms()?;
        let recovery_code = generate_secret()?;
        let recovery_verifier = secret_verifier(&recovery_code);
        let flags = passkey_flags(&passkey)?;
        let candidate = OwnerStore::new(
            self.node_id.clone(),
            self.display_name.clone(),
            passkey,
            flags.backup_eligible,
            flags.backup_state,
            created_at_unix_ms,
        )?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| OwnerSecurityError::CorruptState)?;
        *state = State::AwaitingRecoveryConfirmation {
            candidate,
            recovery_verifier,
            channel,
            started_at: Instant::now(),
        };
        Ok(recovery_code.to_string())
    }

    #[cfg(test)]
    pub(crate) fn confirm_recovery(&self, confirmed: bool) -> ServiceResult<()> {
        self.confirm_recovery_for(OwnerBootstrapChannel::Local, confirmed, None)
            .map(|_| ())
    }

    #[cfg(test)]
    pub(crate) fn confirm_recovery_for(
        &self,
        channel: OwnerBootstrapChannel,
        confirmed: bool,
        recovery_code: Option<&str>,
    ) -> ServiceResult<Option<IssuedOwnerSession>> {
        if !confirmed {
            return Err(OwnerSecurityError::RecoveryNotConfirmed);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| OwnerSecurityError::CorruptState)?;
        expire_ceremony(&mut state, Instant::now());
        let (candidate, recovery_verifier, ceremony_channel) = match &*state {
            State::AwaitingRecoveryConfirmation {
                candidate,
                recovery_verifier,
                channel,
                ..
            } => (candidate, recovery_verifier, *channel),
            State::Complete => return Err(OwnerSecurityError::AlreadyInitialized),
            _ => return Err(OwnerSecurityError::CeremonyMissing),
        };
        if ceremony_channel != channel
            || (candidate.passkeys.is_empty()
                && !recovery_code
                    .is_some_and(|code| bool::from(secret_verifier(code).ct_eq(recovery_verifier))))
        {
            return Err(OwnerSecurityError::CeremonyMissing);
        }

        // The successful public claimant needs one session to set the first
        // password. Unauthenticated public visitors cannot obtain a session.
        let mut candidate = candidate.clone();
        let issued = if candidate.passkeys.is_empty() && channel == OwnerBootstrapChannel::Public {
            let (token, stored) =
                self.new_password_session(channel.into(), unix_time_ms()?, None)?;
            let session = authenticated_session(stored.clone());
            candidate.insert_session(stored)?;
            Some(IssuedOwnerSession { token, session })
        } else {
            None
        };
        let outcome = self.persistence.commit(&candidate, recovery_verifier)?;

        // Once the owner record is durably committed, initialization must be
        // permanently closed in memory even if best-effort verifier cleanup
        // subsequently fails.
        *state = State::Complete;
        drop(state);

        if let Err(error) = self.persistence.consume_bootstrap_code() {
            return Err(OwnerSecurityError::Internal(error));
        }

        match outcome {
            CommitOutcome::Committed => Ok(issued),
            CommitOutcome::AlreadyInitialized => Err(OwnerSecurityError::AlreadyInitialized),
        }
    }

    #[cfg(test)]
    pub(crate) fn start_authentication(
        &self,
        channel: OwnerBootstrapChannel,
    ) -> ServiceResult<RequestChallengeResponse> {
        let webauthn = self.webauthn_for(channel)?;
        let store = self.load_complete()?;
        let credentials = store.active_credentials();
        let (challenge, authentication) = webauthn.start_authentication(&credentials)?;
        let mut ceremonies = self
            .ceremonies
            .lock()
            .map_err(|_| OwnerSecurityError::CorruptState)?;
        if ceremonies
            .authentication
            .as_ref()
            .is_some_and(|ceremony| ceremony.started_at.elapsed() < CEREMONY_TTL)
        {
            return Err(OwnerSecurityError::CeremonyInProgress);
        }
        ceremonies.authentication = Some(AuthenticationCeremony {
            authentication,
            channel,
            purpose: AuthenticationPurpose::Login,
            started_at: Instant::now(),
        });
        Ok(challenge)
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
                store.insert_session(stored.clone())?;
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
                    store.insert_session(stored)?;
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

    #[cfg(test)]
    pub(crate) fn start_reauthentication(
        &self,
        channel: OwnerBootstrapChannel,
        session_token: &str,
    ) -> ServiceResult<RequestChallengeResponse> {
        let now = unix_time_ms()?;
        let session = self.authenticate_session_at(channel, session_token, now)?;
        let webauthn = self.webauthn_for(channel)?;
        let store = self.load_complete()?;
        let credential = store
            .active_credential(
                session
                    .credential_id
                    .as_ref()
                    .ok_or(OwnerSecurityError::InvalidSession)?,
            )
            .ok_or(OwnerSecurityError::InvalidSession)?;
        let (challenge, authentication) =
            webauthn.start_authentication(std::slice::from_ref(&credential))?;
        let mut ceremonies = self
            .ceremonies
            .lock()
            .map_err(|_| OwnerSecurityError::CorruptState)?;
        if ceremonies
            .authentication
            .as_ref()
            .is_some_and(|ceremony| ceremony.started_at.elapsed() < CEREMONY_TTL)
        {
            return Err(OwnerSecurityError::CeremonyInProgress);
        }
        ceremonies.authentication = Some(AuthenticationCeremony {
            authentication,
            channel,
            purpose: AuthenticationPurpose::Reauthenticate(session.reference),
            started_at: Instant::now(),
        });
        Ok(challenge)
    }

    #[cfg(test)]
    pub(crate) fn finish_authentication(
        &self,
        channel: OwnerBootstrapChannel,
        response: &PublicKeyCredential,
    ) -> ServiceResult<IssuedOwnerSession> {
        let ceremony = {
            let mut ceremonies = self
                .ceremonies
                .lock()
                .map_err(|_| OwnerSecurityError::CorruptState)?;
            let Some(ceremony) = ceremonies.authentication.take() else {
                return Err(OwnerSecurityError::AuthenticationCeremonyMissing);
            };
            if ceremony.channel != channel || ceremony.started_at.elapsed() >= CEREMONY_TTL {
                return Err(OwnerSecurityError::AuthenticationCeremonyMissing);
            }
            ceremony
        };

        let result = self
            .webauthn_for(channel)?
            .finish_authentication(response, &ceremony.authentication)?;
        let now = unix_time_ms()?;
        let (token, reference) = generate_session_token()?;
        let webauthn = self.webauthn_for(channel)?;

        match ceremony.purpose {
            AuthenticationPurpose::Login => {
                let expires_at_unix_ms = now
                    .checked_add(duration_millis(OWNER_SESSION_TTL)?)
                    .context("所有者会话过期时间溢出")?;
                let stored = build_session(
                    reference.clone(),
                    &result,
                    channel,
                    webauthn,
                    now,
                    expires_at_unix_ms,
                )?;
                self.persistence.update(|store| {
                    store.record_authentication(&result, now)?;
                    store.insert_session(stored)?;
                    Ok(())
                })?;
                Ok(IssuedOwnerSession {
                    token,
                    session: AuthenticatedOwnerSession {
                        reference,
                        credential_id: Some(PasskeyCredentialId::from_public_key(result.cred_id())),
                        channel: session_channel(channel),
                        expires_at_unix_ms,
                        last_authenticated_at_unix_ms: now,
                    },
                })
            }
            AuthenticationPurpose::Reauthenticate(previous_reference) => {
                let store = self.load_complete()?;
                let previous = store
                    .session(&previous_reference)
                    .cloned()
                    .ok_or(OwnerSecurityError::InvalidSession)?;
                validate_session_in_store(
                    &store,
                    &previous,
                    channel,
                    webauthn.rp_id(),
                    webauthn.origin(),
                    now,
                )?;
                if previous.credential_id
                    != Some(PasskeyCredentialId::from_public_key(result.cred_id()))
                {
                    return Err(OwnerSecurityError::InvalidSession);
                }
                let rp_id = webauthn.rp_id().to_string();
                let origin = webauthn.origin().to_string();
                let stored = build_session(
                    reference.clone(),
                    &result,
                    channel,
                    webauthn,
                    now,
                    previous.expires_at_unix_ms,
                )?;
                self.persistence.update(|store| {
                    let current = store
                        .session(&previous_reference)
                        .cloned()
                        .ok_or(OwnerSecurityError::InvalidSession)?;
                    validate_session_in_store(store, &current, channel, &rp_id, &origin, now)?;
                    store.remove_session(&previous_reference);
                    store.record_authentication(&result, now)?;
                    store.insert_session(stored)?;
                    Ok(())
                })?;
                Ok(IssuedOwnerSession {
                    token,
                    session: AuthenticatedOwnerSession {
                        reference,
                        credential_id: Some(PasskeyCredentialId::from_public_key(result.cred_id())),
                        channel: session_channel(channel),
                        expires_at_unix_ms: previous.expires_at_unix_ms,
                        last_authenticated_at_unix_ms: now,
                    },
                })
            }
        }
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

    #[cfg(test)]
    pub(crate) fn list_passkeys(
        &self,
        channel: OwnerBootstrapChannel,
        session_token: &str,
    ) -> ServiceResult<Vec<PasskeyCredentialRef>> {
        self.authenticate_session(channel, session_token)?;
        let store = self.load_complete()?;
        Ok(store.owner.passkeys.clone())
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

    #[cfg(test)]
    pub(crate) fn start_passkey_registration(
        &self,
        channel: OwnerBootstrapChannel,
        session_token: &str,
        label: &str,
    ) -> ServiceResult<CreationChallengeResponse> {
        let label = label.trim();
        if label.is_empty() || label.len() > 80 {
            return Err(OwnerSecurityError::InvalidPasskeyLabel);
        }
        let now = unix_time_ms()?;
        let session = self.authenticate_session_at(channel, session_token, now)?;
        if !session.recently_authenticated(now) {
            return Err(OwnerSecurityError::RecentAuthenticationRequired);
        }
        let store = self.load_complete()?;
        let (challenge, registration) = self.webauthn_for(channel)?.start_registration(
            &self.node_id,
            &self.display_name,
            &store.all_credentials(),
        )?;
        let mut ceremonies = self
            .ceremonies
            .lock()
            .map_err(|_| OwnerSecurityError::CorruptState)?;
        if ceremonies
            .passkey_registration
            .as_ref()
            .is_some_and(|ceremony| ceremony.started_at.elapsed() < CEREMONY_TTL)
        {
            return Err(OwnerSecurityError::CeremonyInProgress);
        }
        ceremonies.passkey_registration = Some(PasskeyRegistrationCeremony {
            registration,
            channel,
            session_reference: session.reference,
            label: label.to_string(),
            started_at: Instant::now(),
        });
        Ok(challenge)
    }

    #[cfg(test)]
    pub(crate) fn finish_passkey_registration(
        &self,
        channel: OwnerBootstrapChannel,
        session_token: &str,
        response: &RegisterPublicKeyCredential,
    ) -> ServiceResult<IssuedPasskey> {
        let ceremony = {
            let mut ceremonies = self
                .ceremonies
                .lock()
                .map_err(|_| OwnerSecurityError::CorruptState)?;
            let Some(ceremony) = ceremonies.passkey_registration.take() else {
                return Err(OwnerSecurityError::CeremonyMissing);
            };
            if ceremony.channel != channel || ceremony.started_at.elapsed() >= CEREMONY_TTL {
                return Err(OwnerSecurityError::CeremonyMissing);
            }
            ceremony
        };
        let now = unix_time_ms()?;
        let session = self.authenticate_session_at(channel, session_token, now)?;
        if session.reference != ceremony.session_reference {
            return Err(OwnerSecurityError::InvalidSession);
        }
        let passkey = self
            .webauthn_for(channel)?
            .finish_registration(response, &ceremony.registration)?;
        let flags = passkey_flags(&passkey)?;
        let passkey_id = PasskeyCredentialId::from_public_key(passkey.cred_id());
        let passkey = self
            .persistence
            .update(|store| {
                if store.passkeys.len() >= 16 {
                    return Err(OwnerSecurityError::PasskeyLimitReached.into());
                }
                if store
                    .owner
                    .passkeys
                    .iter()
                    .any(|existing| existing.credential_id == passkey_id)
                {
                    return Err(OwnerSecurityError::PasskeyAlreadyExists.into());
                }
                let reference = store
                    .add_passkey(
                        passkey,
                        ceremony.label,
                        flags.backup_eligible,
                        flags.backup_state,
                        now,
                    )
                    .map_err(OwnerSecurityError::Internal)?;
                Ok(reference)
            })
            .map_err(map_owner_update_error)?;
        Ok(IssuedPasskey { passkey })
    }

    #[cfg(test)]
    pub(crate) fn revoke_passkey(
        &self,
        channel: OwnerBootstrapChannel,
        session_token: &str,
        credential_id: &PasskeyCredentialId,
    ) -> ServiceResult<(PasskeyCredentialRef, bool)> {
        let session_reference = session_reference_from_token(session_token)
            .map_err(|_| OwnerSecurityError::InvalidSession)?;
        let now = unix_time_ms()?;
        let webauthn = self.webauthn_for(channel)?;
        let rp_id = webauthn.rp_id().to_string();
        let origin = webauthn.origin().to_string();
        self.persistence
            .update(|store| {
                let session = store
                    .session(&session_reference)
                    .cloned()
                    .ok_or(OwnerSecurityError::InvalidSession)?;
                validate_session_in_store(store, &session, channel, &rp_id, &origin, now)?;
                if !session.recently_authenticated(now) {
                    return Err(OwnerSecurityError::RecentAuthenticationRequired.into());
                }
                let existing = store
                    .owner
                    .passkeys
                    .iter()
                    .find(|passkey| &passkey.credential_id == credential_id)
                    .ok_or(OwnerSecurityError::PasskeyNotFound)?;
                if !existing.is_active() {
                    return Err(OwnerSecurityError::PasskeyAlreadyRevoked.into());
                }
                if store
                    .owner
                    .passkeys
                    .iter()
                    .filter(|passkey| passkey.is_active())
                    .count()
                    <= 1
                {
                    return Err(OwnerSecurityError::LastPasskey.into());
                }
                let current_revoked = session.credential_id.as_ref() == Some(credential_id);
                let passkey = store
                    .revoke_passkey(credential_id, now)
                    .map_err(OwnerSecurityError::Internal)?;
                Ok((passkey, current_revoked))
            })
            .map_err(map_owner_update_error)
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

    #[cfg(test)]
    fn check_bootstrap_code_locked(&self, code: &str) -> ServiceResult<()> {
        let now = Instant::now();
        {
            let mut attempts = self
                .attempts
                .lock()
                .map_err(|_| OwnerSecurityError::CorruptState)?;
            if attempts.blocked_until.is_some_and(|until| until > now) {
                return Err(OwnerSecurityError::RateLimited);
            }
            if attempts.blocked_until.is_some_and(|until| until <= now) {
                attempts.blocked_until = None;
            }
        }

        if self.persistence.verify_bootstrap_code(code)? {
            let mut attempts = self
                .attempts
                .lock()
                .map_err(|_| OwnerSecurityError::CorruptState)?;
            attempts.failures = 0;
            attempts.blocked_until = None;
            return Ok(());
        }

        let mut attempts = self
            .attempts
            .lock()
            .map_err(|_| OwnerSecurityError::CorruptState)?;
        attempts.failures = attempts.failures.saturating_add(1);
        if attempts.failures >= MAX_BOOTSTRAP_FAILURES {
            let exponent = attempts
                .failures
                .saturating_sub(MAX_BOOTSTRAP_FAILURES)
                .min(8);
            let multiplier = 1_u32.checked_shl(exponent).unwrap_or(u32::MAX);
            let backoff = BOOTSTRAP_BACKOFF
                .saturating_mul(multiplier)
                .min(MAX_BOOTSTRAP_BACKOFF);
            attempts.blocked_until = Some(now + backoff);
        }
        Err(OwnerSecurityError::InvalidBootstrapCode)
    }

    #[cfg(test)]
    pub(crate) fn finish_registration_for_test(&self, passkey: Passkey) -> ServiceResult<String> {
        let channel = {
            let state = self
                .state
                .lock()
                .map_err(|_| OwnerSecurityError::CorruptState)?;
            let State::AwaitingPasskey { channel, .. } = &*state else {
                return Err(OwnerSecurityError::CeremonyMissing);
            };
            *channel
        };
        self.finish_registration_for_test_channel(channel, passkey)
    }

    #[cfg(test)]
    pub(crate) fn finish_registration_for_test_channel(
        &self,
        requested_channel: OwnerBootstrapChannel,
        passkey: Passkey,
    ) -> ServiceResult<String> {
        let channel = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| OwnerSecurityError::CorruptState)?;
            let State::AwaitingPasskey { channel, .. } = &*state else {
                return Err(OwnerSecurityError::CeremonyMissing);
            };
            if *channel != requested_channel {
                return Err(OwnerSecurityError::CeremonyMissing);
            }
            let channel = *channel;
            *state = State::NoOwner;
            channel
        };
        self.finish_with_passkey(passkey, channel)
    }

    /// Issue a valid owner session without a hardware WebAuthn ceremony.
    /// This is test-only setup for route middleware; production tokens can only
    /// be minted after a successful Passkey authentication.
    #[cfg(test)]
    pub(crate) fn issue_session_for_test(
        &self,
        channel: OwnerBootstrapChannel,
    ) -> ServiceResult<IssuedOwnerSession> {
        let store = self.load_complete()?;
        let credential = store
            .active_credentials()
            .into_iter()
            .next()
            .ok_or(OwnerSecurityError::NotInitialized)?;
        let credential_id = PasskeyCredentialId::from_public_key(credential.cred_id());
        let webauthn = self.webauthn_for(channel)?;
        let created_at_unix_ms = unix_time_ms()?;
        let expires_at_unix_ms = created_at_unix_ms
            .checked_add(duration_millis(OWNER_SESSION_TTL)?)
            .context("所有者会话过期时间溢出")?;
        let (token, reference) = generate_session_token()?;
        let stored = StoredSession {
            reference: reference.clone(),
            credential_id: Some(credential_id.clone()),
            channel: session_channel(channel),
            rp_id: webauthn.rp_id().to_string(),
            origin: webauthn.origin().to_string(),
            created_at_unix_ms,
            expires_at_unix_ms,
            last_authenticated_at_unix_ms: created_at_unix_ms,
        };
        self.persistence
            .update(|store| store.insert_session(stored))?;
        Ok(IssuedOwnerSession {
            token,
            session: AuthenticatedOwnerSession {
                reference,
                credential_id: Some(credential_id),
                channel: session_channel(channel),
                expires_at_unix_ms,
                last_authenticated_at_unix_ms: created_at_unix_ms,
            },
        })
    }

    /// Age an owner session's last Passkey authentication without weakening
    /// production time handling. WebUI middleware tests use this to exercise
    /// the five-minute recent-authentication boundary deterministically.
    #[cfg(test)]
    pub(crate) fn age_session_for_test(
        &self,
        token: &str,
        age: std::time::Duration,
    ) -> ServiceResult<()> {
        let reference =
            session_reference_from_token(token).map_err(|_| OwnerSecurityError::InvalidSession)?;
        let age_ms = duration_millis(age)?;
        Ok(self.persistence.update(|store| {
            let session = store
                .sessions
                .iter_mut()
                .find(|session| session.reference == reference)
                .ok_or(OwnerSecurityError::InvalidSession)?;
            session.last_authenticated_at_unix_ms = unix_time_ms()?.saturating_sub(age_ms);
            session.created_at_unix_ms = session
                .created_at_unix_ms
                .min(session.last_authenticated_at_unix_ms);
            Ok(())
        })?)
    }

    #[cfg(test)]
    fn expire_ceremony_for_test(&self) {
        let mut state = self.state.lock().expect("owner service state");
        let expired = Instant::now()
            .checked_sub(CEREMONY_TTL + Duration::from_secs(1))
            .expect("test clock");
        match &mut *state {
            State::AwaitingPasskey { started_at, .. }
            | State::AwaitingRecoveryConfirmation { started_at, .. } => *started_at = expired,
            _ => {}
        }
    }
}

#[cfg(test)]
struct PasskeyFlags {
    backup_eligible: bool,
    backup_state: bool,
}

#[cfg(test)]
fn passkey_flags(passkey: &Passkey) -> Result<PasskeyFlags> {
    let value = serde_json::to_value(passkey).context("无法读取 Passkey 安全属性")?;
    let credential = value.get("cred").unwrap_or(&value);
    Ok(PasskeyFlags {
        backup_eligible: credential
            .get("backup_eligible")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        backup_state: credential
            .get("backup_state")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    })
}

fn validate_owner_node(store: &OwnerStore, expected: &NodeId) -> Result<()> {
    if &store.owner.node_id != expected {
        anyhow::bail!("所有者记录与当前节点身份不匹配");
    }
    Ok(())
}

#[cfg(test)]
fn phase_of(state: &State) -> BootstrapPhase {
    match state {
        State::NoOwner => BootstrapPhase::NoOwner,
        #[cfg(test)]
        State::AwaitingPasskey { .. } => BootstrapPhase::AwaitingPasskey,
        State::AwaitingRecoveryConfirmation { .. } => BootstrapPhase::AwaitingRecoveryConfirmation,
        State::Complete => BootstrapPhase::Complete,
    }
}

#[cfg(test)]
fn expire_ceremony(state: &mut State, now: Instant) {
    let started_at = match &*state {
        #[cfg(test)]
        State::AwaitingPasskey { started_at, .. } => started_at,
        State::AwaitingRecoveryConfirmation { started_at, .. } => started_at,
        _ => return,
    };
    if now.saturating_duration_since(*started_at) >= CEREMONY_TTL {
        *state = State::NoOwner;
    }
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

#[cfg(test)]
fn build_session(
    reference: SessionRef,
    result: &AuthenticationResult,
    channel: OwnerBootstrapChannel,
    webauthn: &OwnerWebauthn,
    created_at_unix_ms: u64,
    expires_at_unix_ms: u64,
) -> Result<StoredSession> {
    if !result.user_verified() {
        anyhow::bail!("Passkey 认证未完成用户验证");
    }
    if expires_at_unix_ms <= created_at_unix_ms {
        anyhow::bail!("所有者会话过期时间无效");
    }
    Ok(StoredSession {
        reference,
        credential_id: Some(PasskeyCredentialId::from_public_key(result.cred_id())),
        channel: session_channel(channel),
        rp_id: webauthn.rp_id().to_string(),
        origin: webauthn.origin().to_string(),
        created_at_unix_ms,
        expires_at_unix_ms,
        last_authenticated_at_unix_ms: created_at_unix_ms,
    })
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

#[cfg(test)]
fn validate_session_in_store(
    store: &OwnerStore,
    session: &StoredSession,
    channel: OwnerBootstrapChannel,
    rp_id: &str,
    origin: &str,
    now_unix_ms: u64,
) -> ServiceResult<()> {
    if session.channel != session_channel(channel)
        || session.rp_id != rp_id
        || session.origin != origin
        || now_unix_ms >= session.expires_at_unix_ms
        || session
            .credential_id
            .as_ref()
            .is_some_and(|id| store.active_credential(id).is_none())
    {
        return Err(OwnerSecurityError::InvalidSession);
    }
    Ok(())
}

fn map_owner_update_error(error: anyhow::Error) -> OwnerSecurityError {
    match error.downcast::<OwnerSecurityError>() {
        Ok(error) => error,
        Err(error) => OwnerSecurityError::Internal(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_security::store::MAX_OWNER_SESSIONS;
    use crate::owner_security::store::{fixture_passkey, fixture_passkey_with_id};
    use fuckipv6_common::Identity;
    use std::path::PathBuf;
    use std::sync::{Arc, Barrier};

    fn service(suffix: &str) -> Result<(OwnerSecurityService, Zeroizing<String>, PathBuf)> {
        let dir = std::env::temp_dir().join(format!(
            "fuckipv6-owner-service-{suffix}-{}-{:x}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let persistence = OwnerPersistence::new(dir.clone())?;
        let code = generate_secret()?;
        persistence.provision_bootstrap_code(&code)?;
        let service = OwnerSecurityService {
            persistence,
            audit: Arc::new(OwnerSecurityAudit::new(
                &dir,
                NodeId::from_public_key(b"owner-service-test"),
            )?),
            local_webauthn: OwnerWebauthn::new(8080)?,
            public_webauthn: None,
            node_id: NodeId::from_public_key(b"owner-service-test"),
            display_name: "Owner".to_string(),
            state: Mutex::new(State::NoOwner),
            #[cfg(test)]
            ceremonies: Mutex::new(OwnerCeremonies::default()),
            attempts: Mutex::new(AttemptState {
                failures: 0,
                blocked_until: None,
            }),
            password_attempts: [const { Mutex::new(AttemptState::new()) }; 2],
        };
        Ok((service, code, dir))
    }

    fn initialized_service(suffix: &str) -> Result<(OwnerSecurityService, PathBuf)> {
        let (service, code, dir) = service(suffix)?;
        service.start_registration(&code)?;
        service.finish_registration_for_test(fixture_passkey())?;
        service.confirm_recovery(true)?;
        Ok((service, dir))
    }

    fn reopen_service(dir: &std::path::Path) -> Result<OwnerSecurityService> {
        Ok(OwnerSecurityService {
            persistence: OwnerPersistence::new(dir.to_path_buf())?,
            audit: Arc::new(OwnerSecurityAudit::new(
                dir,
                NodeId::from_public_key(b"owner-service-test"),
            )?),
            local_webauthn: OwnerWebauthn::new(8080)?,
            public_webauthn: None,
            node_id: NodeId::from_public_key(b"owner-service-test"),
            display_name: "Owner".to_string(),
            state: Mutex::new(State::NoOwner),
            #[cfg(test)]
            ceremonies: Mutex::new(OwnerCeremonies::default()),
            attempts: Mutex::new(AttemptState {
                failures: 0,
                blocked_until: None,
            }),
            password_attempts: [const { Mutex::new(AttemptState::new()) }; 2],
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_manual_session(
        service: &OwnerSecurityService,
        token: &str,
        channel: SessionChannel,
        rp_id: &str,
        origin: &str,
        created_at_unix_ms: u64,
        expires_at_unix_ms: u64,
        last_authenticated_at_unix_ms: u64,
    ) -> Result<SessionRef> {
        let reference = session_reference_from_token(token)?;
        let credential_id = service.load_complete()?.owner.passkeys[0]
            .credential_id
            .clone();
        service.persistence.update(|store| {
            store.insert_session(StoredSession {
                reference: reference.clone(),
                credential_id: Some(credential_id),
                channel,
                rp_id: rp_id.to_string(),
                origin: origin.to_string(),
                created_at_unix_ms,
                expires_at_unix_ms,
                last_authenticated_at_unix_ms,
            })?;
            Ok(())
        })?;
        Ok(reference)
    }

    #[test]
    fn owner_passwordless_initialization_and_password_lifecycle() -> Result<()> {
        let (_, _, dir) = service("password-lifecycle")?;
        let config = ConfigManager::new_for_dir(dir.clone())?;
        let local = OwnerBootstrapChannel::Local;
        let public = OwnerBootstrapChannel::Public;
        let public_origin = Url::parse("https://node.example.com")?;
        let service = OwnerSecurityService::open(&config, 8080, Some(&public_origin), None)?;
        assert!(!service.persistence.bootstrap_verifier_path().exists());
        assert!(!dir.join("owner/recovery.verifier").exists());
        assert!(!dir.join("owner/webui-initial-password").exists());
        assert!(!service.password_configured()?);
        assert!(service.load_complete()?.passkeys.is_empty());
        let public_session = service.authenticate_with_password(public, None, None)?;
        assert!(service
            .authenticate_session(public, &public_session.token)
            .is_ok());
        let local_session = service.authenticate_with_password(local, None, None)?;
        assert!(local_session.session.credential_id.is_none());

        let initial_password = "first testing password";
        let changed_password = "second testing password";
        let renewed =
            service.set_password(local, &local_session.token, None, Some(initial_password))?;
        assert!(service
            .authenticate_session(public, &public_session.token)
            .is_err());
        assert!(service
            .authenticate_session(local, &local_session.token)
            .is_err());
        assert!(service
            .load_complete()?
            .password_hash
            .unwrap()
            .starts_with("$argon2id$"));
        assert!(matches!(
            service.authenticate_with_password(local, None, None),
            Err(OwnerSecurityError::IncorrectPassword)
        ));
        assert!(matches!(
            service.authenticate_with_password(public, Some("incorrect"), None),
            Err(OwnerSecurityError::IncorrectPassword)
        ));
        let login = service.authenticate_with_password(public, Some(initial_password), None)?;
        assert!(service.authenticate_session(local, &login.token).is_err());
        let reauth = service.authenticate_with_password(
            public,
            Some(initial_password),
            Some(&login.token),
        )?;
        assert!(service.authenticate_session(public, &login.token).is_err());
        assert_eq!(
            login.session.expires_at_unix_ms,
            reauth.session.expires_at_unix_ms
        );
        assert!(matches!(
            service.set_password(local, &renewed.token, Some("incorrect"), None),
            Err(OwnerSecurityError::IncorrectPassword)
        ));
        let changed = service.set_password(
            local,
            &renewed.token,
            Some(initial_password),
            Some(changed_password),
        )?;
        assert!(service.authenticate_session(public, &reauth.token).is_err());
        assert!(service
            .authenticate_with_password(public, Some(initial_password), None)
            .is_err());
        let reopened = OwnerSecurityService::open(&config, 8080, Some(&public_origin), None)?;
        assert!(reopened.password_configured()?);
        assert!(reopened.authenticate_session(local, &changed.token).is_ok());
        let public_login =
            service.authenticate_with_password(public, Some(changed_password), None)?;
        let cleared =
            service.set_password(public, &public_login.token, Some(changed_password), None)?;
        assert!(service.authenticate_session(public, &cleared.token).is_ok());
        assert!(service
            .authenticate_session(public, &public_login.token)
            .is_err());
        let reopened = OwnerSecurityService::open(&config, 8080, Some(&public_origin), None)?;
        assert!(!reopened.password_configured()?);
        assert!(reopened
            .authenticate_with_password(local, None, None)
            .is_ok());
        assert!(reopened
            .authenticate_with_password(public, None, None)
            .is_ok());
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn legacy_generated_password_is_removed_but_user_password_is_preserved() -> Result<()> {
        let (_, _, dir) = service("legacy-password-migration")?;
        let config = ConfigManager::new_for_dir(dir.clone())?;
        let public_origin = Url::parse("https://node.example.com")?;
        let service = OwnerSecurityService::open(&config, 8080, Some(&public_origin), None)?;
        let initial_password = "legacy generated password";
        let prior_session =
            service.authenticate_with_password(OwnerBootstrapChannel::Public, None, None)?;
        service.persistence.update(|store| {
            store.password_hash = Some(hash_owner_password(initial_password)?);
            Ok(())
        })?;
        let legacy_path = dir.join("owner/webui-initial-password");
        std::fs::write(&legacy_path, initial_password)?;

        let migrated = OwnerSecurityService::open(&config, 8080, Some(&public_origin), None)?;
        assert!(!migrated.password_configured()?);
        assert!(!legacy_path.exists());
        assert!(migrated
            .authenticate_session(OwnerBootstrapChannel::Public, &prior_session.token)
            .is_err());
        assert!(migrated
            .authenticate_with_password(OwnerBootstrapChannel::Public, None, None)
            .is_ok());

        let session =
            migrated.authenticate_with_password(OwnerBootstrapChannel::Local, None, None)?;
        let chosen_password = "user chosen password";
        migrated.set_password(
            OwnerBootstrapChannel::Local,
            &session.token,
            None,
            Some(chosen_password),
        )?;
        std::fs::write(&legacy_path, initial_password)?;

        let reopened = OwnerSecurityService::open(&config, 8080, Some(&public_origin), None)?;
        assert!(reopened.password_configured()?);
        assert!(!legacy_path.exists());
        assert!(reopened
            .authenticate_with_password(OwnerBootstrapChannel::Public, Some(chosen_password), None,)
            .is_ok());
        assert!(
            reopened
                .authenticate_with_password(
                    OwnerBootstrapChannel::Public,
                    Some(initial_password),
                    None,
                )
                .is_err()
        );
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn passwordless_http_login_replaces_the_oldest_session_at_capacity() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let config = ConfigManager::new_for_dir(directory.path().to_path_buf())?;
        let service = OwnerSecurityService::open(&config, 41868, None, None)?;
        let origin = Url::parse("http://192.0.2.10:41868")?;
        let scope = OwnerSessionScope::PublicHttp(&origin);
        let oldest = service.authenticate_with_password(scope, None, None)?;
        let second = service.authenticate_with_password(scope, None, None)?;
        for _ in 2..MAX_OWNER_SESSIONS {
            service.authenticate_with_password(scope, None, None)?;
        }

        let fresh = service.authenticate_with_password(scope, None, None)?;
        assert_eq!(service.load_complete()?.sessions.len(), MAX_OWNER_SESSIONS);
        assert!(matches!(
            service.authenticate_session(scope, &oldest.token),
            Err(OwnerSecurityError::InvalidSession)
        ));
        service.authenticate_session(scope, &second.token)?;
        service.authenticate_session(scope, &fresh.token)?;
        assert!(!service.password_configured()?);
        Ok(())
    }

    #[test]
    fn full_local_bootstrap_is_atomic_and_recovery_is_single_use() -> Result<()> {
        let (service, code, dir) = service("complete")?;
        assert!(matches!(
            service.verify_bootstrap_code("wrong"),
            Err(OwnerSecurityError::InvalidBootstrapCode)
        ));
        service
            .verify_bootstrap_code(&code)
            .expect("correct bootstrap code");
        service
            .start_registration(&code)
            .expect("registration challenge");
        assert_eq!(
            service.status().expect("status").phase,
            BootstrapPhase::AwaitingPasskey
        );

        let recovery_code = service
            .finish_registration_for_test(fixture_passkey())
            .expect("recovery code");
        assert!(!recovery_code.is_empty());
        assert_eq!(
            service.status().expect("status").phase,
            BootstrapPhase::AwaitingRecoveryConfirmation
        );
        assert!(matches!(
            service.finish_registration_for_test(fixture_passkey()),
            Err(OwnerSecurityError::CeremonyMissing)
        ));
        assert!(matches!(
            service.confirm_recovery(false),
            Err(OwnerSecurityError::RecoveryNotConfirmed)
        ));
        service.confirm_recovery(true).expect("commit owner");
        assert_eq!(
            service.status().expect("status").phase,
            BootstrapPhase::Complete
        );
        assert!(matches!(
            service.start_registration(&code),
            Err(OwnerSecurityError::AlreadyInitialized)
        ));

        let loaded = OwnerPersistence::new(dir.clone())?.load()?;
        assert!(matches!(loaded, OwnerLoad::Complete(_)));
        for entry in walkdir_files(&dir) {
            let bytes = std::fs::read(&entry)?;
            assert!(
                !contains_subslice(&bytes, recovery_code.as_bytes()),
                "recovery code was persisted in {}",
                entry.display()
            );
            assert!(
                !contains_subslice(&bytes, code.as_bytes()),
                "bootstrap code was persisted in {}",
                entry.display()
            );
        }
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn session_token_is_not_persisted_and_survives_restart() -> Result<()> {
        let (service, dir) = initialized_service("session-restart")?;
        let (token, _) = generate_session_token()?;
        let now = unix_time_ms()?;
        insert_manual_session(
            &service,
            token.as_str(),
            SessionChannel::Local,
            "localhost",
            "http://localhost:8080",
            now,
            now + 60_000,
            now,
        )?;

        let session = service.authenticate_session(OwnerBootstrapChannel::Local, token.as_str())?;
        assert_eq!(session.channel, SessionChannel::Local);
        for entry in walkdir_files(&dir) {
            let bytes = std::fs::read(&entry)?;
            assert!(
                !contains_subslice(&bytes, token.as_bytes()),
                "owner session token was persisted in {}",
                entry.display()
            );
        }

        drop(service);
        let reopened = reopen_service(&dir)?;
        reopened.authenticate_session(OwnerBootstrapChannel::Local, token.as_str())?;
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn expired_and_misbound_sessions_fail_closed() -> Result<()> {
        let (service, dir) = initialized_service("session-binding")?;
        let now = unix_time_ms()?;

        let (expired_token, _) = generate_session_token()?;
        insert_manual_session(
            &service,
            expired_token.as_str(),
            SessionChannel::Local,
            "localhost",
            "http://localhost:8080",
            now.saturating_sub(2_000),
            now.saturating_sub(1_000),
            now.saturating_sub(2_000),
        )?;
        assert!(matches!(
            service.authenticate_session(OwnerBootstrapChannel::Local, expired_token.as_str()),
            Err(OwnerSecurityError::InvalidSession)
        ));
        assert!(service.load_complete()?.sessions.is_empty());

        let (wrong_rp_token, _) = generate_session_token()?;
        insert_manual_session(
            &service,
            wrong_rp_token.as_str(),
            SessionChannel::Local,
            "other.example",
            "http://localhost:8080",
            now,
            now + 60_000,
            now,
        )?;
        assert!(matches!(
            service.authenticate_session(OwnerBootstrapChannel::Local, wrong_rp_token.as_str()),
            Err(OwnerSecurityError::InvalidSession)
        ));

        let (wrong_channel_token, _) = generate_session_token()?;
        insert_manual_session(
            &service,
            wrong_channel_token.as_str(),
            SessionChannel::Public,
            "localhost",
            "http://localhost:8080",
            now,
            now + 60_000,
            now,
        )?;
        assert!(matches!(
            service
                .authenticate_session(OwnerBootstrapChannel::Local, wrong_channel_token.as_str()),
            Err(OwnerSecurityError::InvalidSession)
        ));

        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn passkey_management_requires_recent_auth_and_revokes_bound_sessions() -> Result<()> {
        let (service, dir) = initialized_service("passkey-revoke")?;
        let first_id = service.load_complete()?.owner.passkeys[0]
            .credential_id
            .clone();
        service.persistence.update(|store| {
            store.add_passkey(
                fixture_passkey_with_id(b"service-secondary-passkey"),
                "备用 Passkey".to_string(),
                false,
                false,
                unix_time_ms()?,
            )?;
            Ok(())
        })?;

        let now = unix_time_ms()?;
        let six_minutes_ago = now.saturating_sub(6 * 60 * 1000);
        let (stale_token, _) = generate_session_token()?;
        insert_manual_session(
            &service,
            stale_token.as_str(),
            SessionChannel::Local,
            "localhost",
            "http://localhost:8080",
            six_minutes_ago,
            now + 60_000,
            six_minutes_ago,
        )?;
        assert!(matches!(
            service.revoke_passkey(
                OwnerBootstrapChannel::Local,
                stale_token.as_str(),
                &first_id
            ),
            Err(OwnerSecurityError::RecentAuthenticationRequired)
        ));
        assert!(matches!(
            service.start_passkey_registration(
                OwnerBootstrapChannel::Local,
                stale_token.as_str(),
                "另一个 Passkey"
            ),
            Err(OwnerSecurityError::RecentAuthenticationRequired)
        ));

        let (fresh_token, _) = generate_session_token()?;
        insert_manual_session(
            &service,
            fresh_token.as_str(),
            SessionChannel::Local,
            "localhost",
            "http://localhost:8080",
            now,
            now + 60_000,
            now,
        )?;
        let (revoked, current_session_revoked) = service.revoke_passkey(
            OwnerBootstrapChannel::Local,
            fresh_token.as_str(),
            &first_id,
        )?;
        assert_eq!(revoked.credential_id, first_id);
        assert!(current_session_revoked);
        assert!(matches!(
            service.authenticate_session(OwnerBootstrapChannel::Local, fresh_token.as_str()),
            Err(OwnerSecurityError::InvalidSession)
        ));
        let store = service.load_complete()?;
        assert_eq!(store.passkeys.len(), 2);
        assert_eq!(
            store
                .passkeys
                .iter()
                .filter(|passkey| passkey.reference.is_active())
                .count(),
            1
        );
        assert!(store.sessions.is_empty());

        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn interrupted_or_expired_ceremonies_do_not_create_an_owner() -> Result<()> {
        let (service, code, dir) = service("interrupted")?;
        service
            .start_registration(&code)
            .expect("registration challenge");
        service.expire_ceremony_for_test();
        assert_eq!(
            service.status().expect("status").phase,
            BootstrapPhase::NoOwner
        );
        assert!(matches!(
            service.finish_registration_for_test(fixture_passkey()),
            Err(OwnerSecurityError::CeremonyMissing)
        ));
        service
            .start_registration(&code)
            .expect("retry after expiry");
        drop(service);

        let persistence = OwnerPersistence::new(dir.clone())?;
        assert!(matches!(persistence.load()?, OwnerLoad::Uninitialized));
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn completed_owner_survives_restart_and_permanently_closes_initialization() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "fuckipv6-owner-restart-{}-{:x}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let config = ConfigManager::new_for_dir(dir.clone())?;
        let (service, code) = OwnerSecurityService::from_config(&config, 8080)?;
        let code = code.expect("initial bootstrap code");
        service.start_registration(&code)?;
        service.finish_registration_for_test(fixture_passkey())?;
        service.confirm_recovery(true)?;
        drop(service);

        let (reopened, bootstrap_code) = OwnerSecurityService::from_config(&config, 8080)?;
        assert!(bootstrap_code.is_none());
        assert_eq!(reopened.status()?.phase, BootstrapPhase::Complete);
        assert!(matches!(
            reopened.start_registration(&code),
            Err(OwnerSecurityError::AlreadyInitialized)
        ));
        match OwnerPersistence::new(dir.clone())?.load()? {
            OwnerLoad::Complete(store) => assert_eq!(store.passkeys.len(), 1),
            _ => panic!("committed owner must survive restart"),
        }
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn owner_bound_to_a_different_node_fails_closed() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "fuckipv6-owner-identity-{}-{:x}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let config = ConfigManager::new_for_dir(dir.clone())?;
        let first_identity = config.load_node_identity()?;
        let first_node = NodeId::from_public_key(&first_identity.public_key_bytes());
        let store = OwnerStore::new(
            first_node,
            "Owner".to_string(),
            fixture_passkey(),
            false,
            false,
            1_700_000_000_000,
        )?;
        OwnerPersistence::new(dir.clone())?.commit(&store, &[7u8; 32])?;

        let second_identity = Identity::generate()?;
        second_identity.save_to_file(config.node_identity_path())?;
        let error = OwnerSecurityService::from_config(&config, 8080)
            .err()
            .expect("owner bound to another node must not load");
        assert!(error.to_string().contains("身份不匹配"));
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn concurrent_recovery_confirmation_commits_exactly_once() -> Result<()> {
        let (service, code, dir) = service("concurrent-confirm")?;
        service.start_registration(&code)?;
        service.finish_registration_for_test(fixture_passkey())?;
        let service = Arc::new(service);
        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let service = service.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    service.confirm_recovery(true)
                })
            })
            .collect();
        let outcomes: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().expect("confirmation thread"))
            .collect();
        assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter(|result| matches!(result, Err(OwnerSecurityError::AlreadyInitialized)))
                .count(),
            1
        );
        assert_eq!(service.status()?.phase, BootstrapPhase::Complete);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn concurrent_local_and_public_claim_has_exactly_one_registration_winner() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "fuckipv6-owner-channel-race-{}-{:x}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let config = ConfigManager::new_for_dir(dir.clone())?;
        let public_origin = Url::parse("https://relay.xlei.cc")?;
        let (service, code) = OwnerSecurityService::from_config_with_public_origin(
            &config,
            8080,
            Some(&public_origin),
        )?;
        let code = Arc::new(code.expect("initial bootstrap code"));
        let service = Arc::new(service);
        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = [OwnerBootstrapChannel::Local, OwnerBootstrapChannel::Public]
            .into_iter()
            .map(|channel| {
                let service = service.clone();
                let barrier = barrier.clone();
                let code = code.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let outcome = service
                        .start_registration_for(channel, code.as_str())
                        .map(|_| ());
                    (channel, outcome)
                })
            })
            .collect();
        let outcomes: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().expect("registration thread"))
            .collect();

        let winners: Vec<_> = outcomes
            .iter()
            .filter(|(_, outcome)| outcome.is_ok())
            .collect();
        assert_eq!(winners.len(), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter(|(_, outcome)| {
                    matches!(outcome, Err(OwnerSecurityError::CeremonyInProgress))
                })
                .count(),
            1
        );

        let winner = winners[0].0;
        let loser = match winner {
            OwnerBootstrapChannel::Local => OwnerBootstrapChannel::Public,
            OwnerBootstrapChannel::Public => OwnerBootstrapChannel::Local,
        };
        assert!(matches!(
            service.finish_registration_for_test_channel(loser, fixture_passkey()),
            Err(OwnerSecurityError::CeremonyMissing)
        ));
        let recovery_code =
            service.finish_registration_for_test_channel(winner, fixture_passkey())?;
        assert!(!recovery_code.is_empty());

        drop(service);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn verifier_cleanup_failure_cannot_reopen_initialization() -> Result<()> {
        let (service, code, dir) = service("cleanup-failure")?;
        service.start_registration(&code)?;
        service.finish_registration_for_test(fixture_passkey())?;
        let verifier_path = service.persistence.bootstrap_verifier_path();
        std::fs::remove_file(&verifier_path)?;
        std::fs::create_dir(&verifier_path)?;

        assert!(matches!(
            service.confirm_recovery(true),
            Err(OwnerSecurityError::Internal(_))
        ));
        assert_eq!(service.status()?.phase, BootstrapPhase::Complete);
        assert!(matches!(
            service.start_registration(&code),
            Err(OwnerSecurityError::AlreadyInitialized)
        ));
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    fn walkdir_files(root: &std::path::Path) -> Vec<PathBuf> {
        let mut output = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(path) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(path) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.is_file() {
                    output.push(path);
                }
            }
        }
        output
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty()
            && haystack
                .windows(needle.len())
                .any(|window| window == needle)
    }
}
