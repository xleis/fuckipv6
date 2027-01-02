use anyhow::{Context, Result};
use fuckipv6_common::CoordinatorAuthConfig;
use fuckipv6_coordinator::auth::jwt::{Claims, JwtManager};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// WebUI 必须监听双栈对外地址，不允许在任何模式下仅监听回环地址。
pub const DEFAULT_WEBUI_BIND: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
pub const DEFAULT_WEBUI_PORT: u16 = 41868;
pub const ENV_WEBUI_BIND: &str = "FUCKIPV6_WEBUI_BIND";
pub const ENV_WEBUI_ALLOW_REMOTE: &str = "FUCKIPV6_WEBUI_ALLOW_REMOTE";
pub const ENV_WEBUI_USERNAME: &str = "FUCKIPV6_WEBUI_USERNAME";
pub const ENV_WEBUI_PASSWORD: &str = "FUCKIPV6_WEBUI_PASSWORD";
pub const ENV_WEBUI_JWT_SECRET: &str = "FUCKIPV6_WEBUI_JWT_SECRET";

const MIN_JWT_SECRET_BYTES: usize = 32;
const MIN_JWT_SECRET_ENTROPY_BITS: f64 = 128.0;
const LOGIN_MAX_FAILURES: u32 = 5;
const LOGIN_BASE_BACKOFF: Duration = Duration::from_secs(1);
const LOGIN_MAX_BACKOFF: Duration = Duration::from_secs(5 * 60);
const LOGIN_ENTRY_TTL: Duration = Duration::from_secs(15 * 60);
const LOGIN_MAX_ENTRIES: usize = 4_096;
const MUTATION_BURST: u32 = 20;
const MUTATION_REFILL_INTERVAL: Duration = Duration::from_millis(200);
const MUTATION_ENTRY_TTL: Duration = Duration::from_secs(15 * 60);
const MUTATION_MAX_ENTRIES: usize = 4_096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LoginThrottlePolicy {
    max_failures: u32,
    base_backoff: Duration,
    max_backoff: Duration,
    entry_ttl: Duration,
    max_entries: usize,
}

impl Default for LoginThrottlePolicy {
    fn default() -> Self {
        Self {
            max_failures: LOGIN_MAX_FAILURES,
            base_backoff: LOGIN_BASE_BACKOFF,
            max_backoff: LOGIN_MAX_BACKOFF,
            entry_ttl: LOGIN_ENTRY_TTL,
            max_entries: LOGIN_MAX_ENTRIES,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebUiLoginError {
    InvalidCredentials,
    RateLimited { retry_after: Duration },
    Internal,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LoginKey {
    source_ip: IpAddr,
    username_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug)]
struct LoginAttemptState {
    failures: u32,
    last_seen: Instant,
    blocked_until: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
enum LoginThrottleError {
    InvalidCredentials,
    RateLimited(Duration),
    Unavailable,
}

#[derive(Debug)]
struct LoginThrottle {
    policy: LoginThrottlePolicy,
    entries: Mutex<BTreeMap<LoginKey, LoginAttemptState>>,
}

impl LoginThrottle {
    fn new(policy: LoginThrottlePolicy) -> Self {
        Self {
            policy,
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    fn evaluate(
        &self,
        key: LoginKey,
        verify_credentials: impl FnOnce() -> bool,
    ) -> std::result::Result<(), LoginThrottleError> {
        self.evaluate_at(key, Instant::now(), verify_credentials)
    }

    fn evaluate_at(
        &self,
        key: LoginKey,
        now: Instant,
        verify_credentials: impl FnOnce() -> bool,
    ) -> std::result::Result<(), LoginThrottleError> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| LoginThrottleError::Unavailable)?;
        self.prune_expired_at(&mut entries, now);

        if let Some(state) = entries.get(&key) {
            if let Some(blocked_until) = state.blocked_until {
                if blocked_until > now {
                    return Err(LoginThrottleError::RateLimited(
                        blocked_until.duration_since(now),
                    ));
                }
            }
        }

        if verify_credentials() {
            entries.remove(&key);
            return Ok(());
        }

        if entries.len() >= self.policy.max_entries.max(1) && !entries.contains_key(&key) {
            if let Some(oldest_key) = entries
                .iter()
                .filter(|(_, state)| {
                    state
                        .blocked_until
                        .is_none_or(|blocked_until| blocked_until <= now)
                })
                .min_by_key(|(_, state)| state.last_seen)
                .map(|(key, _)| key.clone())
            {
                entries.remove(&oldest_key);
            } else {
                // Never evict an active backoff entry. Otherwise an attacker
                // could reset a target key by flooding the bounded table with
                // unique usernames.
                return Err(LoginThrottleError::RateLimited(Duration::from_secs(1)));
            }
        }

        let state = entries.entry(key).or_insert(LoginAttemptState {
            failures: 0,
            last_seen: now,
            blocked_until: None,
        });
        state.failures = state.failures.saturating_add(1);
        state.last_seen = now;
        state.blocked_until = None;
        if state.failures >= self.policy.max_failures.max(1) {
            let exponent = state
                .failures
                .saturating_sub(self.policy.max_failures.max(1))
                .min(31);
            let multiplier = 1_u32.checked_shl(exponent).unwrap_or(u32::MAX);
            let backoff = self
                .policy
                .base_backoff
                .saturating_mul(multiplier)
                .min(self.policy.max_backoff);
            state.blocked_until = now.checked_add(backoff);
        }

        Err(LoginThrottleError::InvalidCredentials)
    }

    fn prune_expired_at(&self, entries: &mut BTreeMap<LoginKey, LoginAttemptState>, now: Instant) {
        let ttl = self.policy.entry_ttl;
        entries.retain(|_, state| {
            now.checked_duration_since(state.last_seen)
                .is_none_or(|age| age < ttl)
        });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MutationRateLimitPolicy {
    burst: u32,
    refill_interval: Duration,
    entry_ttl: Duration,
    max_entries: usize,
}

impl Default for MutationRateLimitPolicy {
    fn default() -> Self {
        Self {
            burst: MUTATION_BURST,
            refill_interval: MUTATION_REFILL_INTERVAL,
            entry_ttl: MUTATION_ENTRY_TTL,
            max_entries: MUTATION_MAX_ENTRIES,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct MutationRateState {
    tokens: u32,
    last_refill: Instant,
    last_seen: Instant,
}

/// Bounded per-source token bucket for authenticated state-changing requests.
///
/// Login failures have their own username-aware throttle. This limiter is
/// deliberately separate so a valid session cannot bypass command backpressure
/// and a command flood cannot consume login retry state.
#[derive(Debug)]
pub(crate) struct MutationRateLimiter {
    policy: MutationRateLimitPolicy,
    entries: Mutex<BTreeMap<IpAddr, MutationRateState>>,
}

impl Default for MutationRateLimiter {
    fn default() -> Self {
        Self::new(MutationRateLimitPolicy::default())
    }
}

impl MutationRateLimiter {
    fn new(policy: MutationRateLimitPolicy) -> Self {
        Self {
            policy,
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    pub(crate) fn check(&self, source_ip: IpAddr) -> std::result::Result<(), Duration> {
        self.check_at(source_ip, Instant::now())
    }

    fn check_at(&self, source_ip: IpAddr, now: Instant) -> std::result::Result<(), Duration> {
        let mut entries = self.entries.lock().expect("mutation rate limiter state");
        self.prune_expired_at(&mut entries, now);

        if !entries.contains_key(&source_ip) && entries.len() >= self.policy.max_entries.max(1) {
            // Never evict a live source entry. Eviction under a source-IP flood
            // would let an attacker reset another source's bucket and bypass
            // command backpressure. Expired entries are already pruned above.
            return Err(Duration::from_secs(1));
        }

        let burst = self.policy.burst.max(1);
        let refill_interval = self.policy.refill_interval.max(Duration::from_millis(1));
        let state = entries.entry(source_ip).or_insert(MutationRateState {
            tokens: burst,
            last_refill: now,
            last_seen: now,
        });
        state.last_seen = now;

        let elapsed = now.saturating_duration_since(state.last_refill);
        let refill_count = (elapsed.as_millis() / refill_interval.as_millis().max(1)) as u32;
        if refill_count > 0 {
            state.tokens = state.tokens.saturating_add(refill_count).min(burst);
            state.last_refill = now;
        }

        if state.tokens == 0 {
            let elapsed = now.saturating_duration_since(state.last_refill);
            return Err(refill_interval.saturating_sub(elapsed));
        }

        state.tokens -= 1;
        Ok(())
    }

    fn prune_expired_at(&self, entries: &mut BTreeMap<IpAddr, MutationRateState>, now: Instant) {
        let entry_ttl = self.policy.entry_ttl.max(Duration::from_secs(1));
        entries.retain(|_, state| now.saturating_duration_since(state.last_seen) < entry_ttl);
    }
}

#[derive(Clone)]
pub struct WebUiAuth {
    config: CoordinatorAuthConfig,
    jwt_manager: Arc<JwtManager>,
    login_throttle: Arc<LoginThrottle>,
}

impl WebUiAuth {
    pub fn disabled() -> Self {
        Self::new(CoordinatorAuthConfig::default())
            .expect("disabled WebUI authentication configuration must be valid")
    }

    pub fn new(config: CoordinatorAuthConfig) -> Result<Self> {
        Self::new_inner(config, LoginThrottlePolicy::default(), true)
    }

    fn new_inner(
        config: CoordinatorAuthConfig,
        login_policy: LoginThrottlePolicy,
        enforce_secret_strength: bool,
    ) -> Result<Self> {
        if config.is_auth_required()
            && config
                .admin_password
                .as_deref()
                .is_none_or(|password| password.is_empty())
        {
            anyhow::bail!("WebUI 认证已启用但没有配置非空管理员密码");
        }

        let secret = match config.jwt_secret.clone() {
            Some(secret) if !secret.is_empty() => {
                if config.is_auth_required() && enforce_secret_strength {
                    validate_explicit_jwt_secret(&secret)?;
                }
                secret
            }
            Some(_) => anyhow::bail!("{ENV_WEBUI_JWT_SECRET} 不能为空"),
            None if config.is_auth_required() => ephemeral_secret()?,
            None => "fuckipv6-webui-authentication-disabled".to_string(),
        };
        let jwt_manager = Arc::new(JwtManager::new(
            secret.into_bytes(),
            config.jwt_expiration_secs.max(1),
        ));
        Ok(Self {
            config,
            jwt_manager,
            login_throttle: Arc::new(LoginThrottle::new(login_policy)),
        })
    }

    pub fn from_process_env() -> Result<Self> {
        let password = optional_env(ENV_WEBUI_PASSWORD)?;
        let username = optional_env(ENV_WEBUI_USERNAME)?
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "admin".to_string());
        let jwt_secret = optional_env(ENV_WEBUI_JWT_SECRET)?;
        Self::new(CoordinatorAuthConfig {
            enabled: password.is_some(),
            admin_username: username,
            admin_password: password,
            jwt_secret,
            ..CoordinatorAuthConfig::default()
        })
    }

    pub fn is_required(&self) -> bool {
        self.config.is_auth_required()
    }

    pub fn admin_username(&self) -> &str {
        &self.config.admin_username
    }

    pub fn expiration_secs(&self) -> u64 {
        self.config.jwt_expiration_secs.max(1)
    }

    pub fn login_from(
        &self,
        source_ip: IpAddr,
        username: &str,
        password: &str,
    ) -> std::result::Result<String, WebUiLoginError> {
        if !self.is_required() {
            return Ok("anonymous".to_string());
        }

        let key = LoginKey {
            source_ip,
            username_hash: *blake3::hash(username.as_bytes()).as_bytes(),
        };
        self.login_throttle
            .evaluate(key, || self.credentials_match(username, password))
            .map_err(|error| match error {
                LoginThrottleError::InvalidCredentials => WebUiLoginError::InvalidCredentials,
                LoginThrottleError::RateLimited(retry_after) => {
                    WebUiLoginError::RateLimited { retry_after }
                }
                LoginThrottleError::Unavailable => WebUiLoginError::Internal,
            })?;

        self.jwt_manager
            .sign(username, "admin")
            .map_err(|_| WebUiLoginError::Internal)
    }

    pub fn verify(&self, token: &str) -> Result<Claims> {
        if !self.is_required() {
            return Ok(Claims {
                sub: "anonymous".to_string(),
                role: "admin".to_string(),
                exp: u64::MAX,
                iat: 0,
            });
        }
        self.jwt_manager.verify(token)
    }

    fn credentials_match(&self, username: &str, password: &str) -> bool {
        let username_matches =
            constant_time_eq(self.admin_username().as_bytes(), username.as_bytes());
        let password_matches = self
            .config
            .admin_password
            .as_deref()
            .is_some_and(|expected| constant_time_eq(expected.as_bytes(), password.as_bytes()));
        username_matches && password_matches
    }
}

impl fmt::Debug for WebUiAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebUiAuth")
            .field("required", &self.is_required())
            .field("admin_username", &self.admin_username())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct WebUiConfig {
    bind: IpAddr,
    port: u16,
    allow_remote: bool,
    owner_session_required: bool,
    auth: WebUiAuth,
}

impl WebUiConfig {
    pub fn from_process_env(port: u16) -> Result<Self> {
        Self::from_process_env_with_exposure(port, DEFAULT_WEBUI_BIND, true)
    }

    pub(super) fn from_process_env_with_exposure(
        port: u16,
        default_bind: IpAddr,
        owner_session_required: bool,
    ) -> Result<Self> {
        let bind = match std::env::var(ENV_WEBUI_BIND) {
            Ok(value) if value.is_empty() => anyhow::bail!("{ENV_WEBUI_BIND} 不能为空"),
            Ok(value) => value
                .parse::<IpAddr>()
                .with_context(|| format!("{ENV_WEBUI_BIND} 不是有效 IP 地址: {value}"))?,
            Err(std::env::VarError::NotPresent) => default_bind,
            Err(std::env::VarError::NotUnicode(_)) => {
                anyhow::bail!("{ENV_WEBUI_BIND} 必须是有效的 UTF-8")
            }
        };
        let allow_remote = parse_bool_env(ENV_WEBUI_ALLOW_REMOTE, owner_session_required)?;
        Self::new_inner(
            bind,
            port,
            allow_remote,
            owner_session_required,
            WebUiAuth::from_process_env()?,
        )
    }

    pub fn from_env(bind: IpAddr, port: u16, allow_remote: bool) -> Result<Self> {
        Self::new(bind, port, allow_remote, WebUiAuth::from_process_env()?)
    }

    pub fn new(bind: IpAddr, port: u16, allow_remote: bool, auth: WebUiAuth) -> Result<Self> {
        Self::new_inner(bind, port, allow_remote, false, auth)
    }

    fn new_inner(
        bind: IpAddr,
        port: u16,
        allow_remote: bool,
        owner_session_required: bool,
        auth: WebUiAuth,
    ) -> Result<Self> {
        if bind.is_loopback() {
            anyhow::bail!(
                "WebUI/API 禁止监听回环地址 {bind}:{port}；WebUI 必须绑定对外地址或由桌面服务通过受账户限制的本地套接字提供"
            );
        }
        if !allow_remote {
            anyhow::bail!(
                "拒绝监听对外地址 {bind}:{port}；WebUI/API 不存在回环监听例外，必须允许对外访问并设置 {ENV_WEBUI_ALLOW_REMOTE}=1"
            );
        }
        if !auth.is_required() && !owner_session_required {
            anyhow::bail!(
                "拒绝启动 WebUI/API：{bind}:{port} 未配置所有者会话或密码认证；请设置 {ENV_WEBUI_PASSWORD}（可选 {ENV_WEBUI_USERNAME}）"
            );
        }
        Ok(Self {
            bind,
            port,
            allow_remote,
            owner_session_required,
            auth,
        })
    }

    /// 桌面系统服务经 Unix socket 或 Windows 命名管道提供 WebUI，不绑定任何 TCP
    /// 端口；这里的回环地址只作为 ConnectInfo 的内部来源标记，用来让桌面壳的
    /// 所有者请求走本机通道。不要把此配置用于 TcpListener。
    pub(super) fn desktop_socket(port: u16) -> Self {
        Self {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            allow_remote: false,
            owner_session_required: false,
            auth: WebUiAuth::disabled(),
        }
    }

    pub fn bind(&self) -> IpAddr {
        self.bind
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.bind, self.port)
    }

    pub fn auth(&self) -> &WebUiAuth {
        &self.auth
    }

    pub fn is_remote(&self) -> bool {
        !self.bind.is_loopback()
    }

    pub fn url(&self) -> String {
        http_url(SocketAddr::new(self.bind, self.port))
    }

    pub fn validate_runtime_exposure(&self) -> Result<()> {
        let addr = self.socket_addr();
        if self.bind.is_loopback() {
            anyhow::bail!("WebUI/API 禁止监听回环地址 {addr}");
        }
        if !self.allow_remote {
            anyhow::bail!("WebUI/API 缺少对外监听开关，拒绝启动");
        }
        if !self.auth.is_required() && !self.owner_session_required {
            anyhow::bail!("WebUI/API 未配置所有者会话或密码认证，拒绝启动");
        }
        tracing::warn!(
            listen = %addr,
            authentication = if self.auth.is_required() { "required" } else { "owner_session_optional_password" },
            owner_session_required = self.owner_session_required,
            "WebUI/API 正在监听对外地址"
        );
        Ok(())
    }
}

impl Default for WebUiConfig {
    fn default() -> Self {
        Self {
            bind: DEFAULT_WEBUI_BIND,
            port: DEFAULT_WEBUI_PORT,
            allow_remote: true,
            owner_session_required: true,
            auth: WebUiAuth::disabled(),
        }
    }
}

impl fmt::Debug for WebUiConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebUiConfig")
            .field("bind", &self.bind)
            .field("port", &self.port)
            .field("allow_remote", &self.allow_remote)
            .field("owner_session_required", &self.owner_session_required)
            .field("auth", &self.auth)
            .finish()
    }
}

pub(crate) fn http_url(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(ip) => format!("http://{ip}:{}", addr.port()),
        IpAddr::V6(ip) => format!("http://[{ip}]:{}", addr.port()),
    }
}

fn optional_env(name: &str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) if value.is_empty() => anyhow::bail!("{name} 不能为空"),
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("{name} 必须是有效的 UTF-8")
        }
    }
}

fn parse_bool_env(name: &str, default: bool) -> Result<bool> {
    match std::env::var(name) {
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => anyhow::bail!("{name} 必须是 1/true/yes/on 或 0/false/no/off"),
        },
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("{name} 必须是有效的 UTF-8")
        }
    }
}

fn ephemeral_secret() -> Result<String> {
    let mut secret = [0_u8; 32];
    getrandom::fill(&mut secret).context("无法为 WebUI JWT 生成安全随机密钥")?;
    Ok(secret.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn validate_explicit_jwt_secret(secret: &str) -> Result<()> {
    let bytes = secret.as_bytes();
    if bytes.len() < MIN_JWT_SECRET_BYTES {
        anyhow::bail!(
            "认证开启时显式配置的 {ENV_WEBUI_JWT_SECRET} 至少需要 {MIN_JWT_SECRET_BYTES} 字节"
        );
    }

    let entropy_bits = estimated_entropy_bits(bytes);
    if entropy_bits < MIN_JWT_SECRET_ENTROPY_BITS {
        anyhow::bail!(
            "认证开启时显式配置的 {ENV_WEBUI_JWT_SECRET} 估计熵不足 {MIN_JWT_SECRET_ENTROPY_BITS:.0} bit；请使用密码学随机生成的长密钥"
        );
    }
    Ok(())
}

fn estimated_entropy_bits(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0_usize; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    let length = bytes.len() as f64;
    counts
        .into_iter()
        .filter(|count| *count > 0)
        .map(|count| {
            let probability = count as f64 / length;
            -probability * probability.log2()
        })
        .sum::<f64>()
        * length
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        let lhs = left.get(index).copied().unwrap_or(0);
        let rhs = right.get(index).copied().unwrap_or(0);
        difference |= usize::from(lhs ^ rhs);
    }
    difference == 0
}
