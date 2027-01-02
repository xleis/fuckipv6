//! ACME HTTP-01 for the direct WebUI, with an on-disk certificate cache.
use super::{public_claim, tls, PublicClaimConfig};
use crate::owner_security::store::write_private_secret;
use anyhow::{ensure, Context, Result};
use axum::{extract::State, routing::get, Router};
use axum_server::tls_rustls::RustlsConfig;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

const EXPLICIT_STARTUP_TIMEOUT: Duration = Duration::from_secs(25);
const INFERRED_STARTUP_TIMEOUT: Duration = Duration::from_secs(12);
const DNS_PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(3);
const RENEWAL_TIMEOUT: Duration = Duration::from_secs(90);
const RENEW_BEFORE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const RETRY_DELAY: Duration = Duration::from_secs(6 * 60 * 60);

const NON_PUBLIC_HOST_SUFFIXES: &[&str] = &[
    ".local",
    ".localhost",
    ".localdomain",
    ".invalid",
    ".test",
    ".example",
    ".internal",
    ".novalocal",
    ".lan",
    ".home",
    ".home.arpa",
    ".corp",
    ".intranet",
    ".localnet",
    ".private",
];

pub(super) struct AutomaticTls {
    pub claim: PublicClaimConfig,
    bind: IpAddr,
    directory: PathBuf,
    explicit_origin: bool,
}

#[derive(Deserialize, Serialize)]
struct Certificate {
    chain: String,
    key: Zeroizing<String>,
}

impl AutomaticTls {
    pub(super) fn discover(bind: SocketAddr, config_dir: &Path) -> Result<Option<Self>> {
        let (host, explicit_origin) =
            match public_claim::optional_env(public_claim::ENV_WEBUI_PUBLIC_ORIGIN)? {
                Some(origin) => {
                    let (url, _, _) = public_claim::parse_origin(&origin)?;
                    ensure!(
                        url.port_or_known_default() == Some(bind.port()),
                        "公网 origin 端口与 WebUI 监听端口不同"
                    );
                    (
                        url.host_str().context("公网 origin 缺少域名")?.to_owned(),
                        true,
                    )
                }
                None => match hostname::get()?.into_string() {
                    Ok(host) if host.contains('.') => (host, false),
                    _ => return Ok(None),
                },
            };
        let host = host.trim_end_matches('.');
        let lower = host.to_ascii_lowercase();
        if !host.contains('.')
            || lower == "localhost.localdomain"
            || NON_PUBLIC_HOST_SUFFIXES
                .iter()
                .any(|suffix| lower.ends_with(suffix))
            || host.parse::<IpAddr>().is_ok()
        {
            return Ok(None);
        }
        let claim = PublicClaimConfig::new_automatic_tls(host, bind.port())?;
        let directory = config_dir.join("webui-acme");
        Ok(Some(Self {
            claim,
            bind: bind.ip(),
            directory,
            explicit_origin,
        }))
    }

    pub(super) async fn load_or_issue(&self) -> Result<(RustlsConfig, SystemTime)> {
        let certificate = self.directory.join("certificate.json");
        if let Ok(bytes) = std::fs::read(&certificate) {
            let bytes = Zeroizing::new(bytes);
            match serde_json::from_slice::<Certificate>(&bytes)
                .context("自动 TLS 证书缓存格式无效")
                .and_then(|cached| self.validate(&cached))
            {
                Ok(valid) => return Ok(valid),
                Err(error) => tracing::warn!(%error, "自动 TLS 证书缓存不可用"),
            }
        }
        let startup_timeout = if self.explicit_origin {
            EXPLICIT_STARTUP_TIMEOUT
        } else {
            INFERRED_STARTUP_TIMEOUT
        };
        tokio::time::timeout(startup_timeout, self.issue())
            .await
            .context("自动 TLS 签发启动超时")?
    }

    pub(super) async fn renew(&self, live: RustlsConfig, mut expires: SystemTime) {
        let mut delay = expires
            .duration_since(SystemTime::now())
            .unwrap_or_default()
            .saturating_sub(RENEW_BEFORE);
        loop {
            tokio::time::sleep(delay).await;
            loop {
                let remaining = expires
                    .duration_since(SystemTime::now())
                    .unwrap_or_default();
                if remaining.is_zero() {
                    return;
                }
                match tokio::time::timeout(remaining.min(RENEWAL_TIMEOUT), self.issue()).await {
                    Ok(Ok((next, next_expiry))) => {
                        live.reload_from_config(next.get_inner());
                        expires = next_expiry;
                        let remaining = expires
                            .duration_since(SystemTime::now())
                            .unwrap_or_default();
                        delay = remaining
                            .saturating_sub(RENEW_BEFORE)
                            .max((remaining / 2).min(RETRY_DELAY));
                        tracing::info!(host = self.claim.host(), "WebUI 自动 TLS 证书已续期");
                        break;
                    }
                    Ok(Err(error)) => tracing::warn!(%error, "WebUI 自动 TLS 续期失败"),
                    Err(_) => tracing::warn!("WebUI 自动 TLS 续期超时"),
                }
                let remaining = expires
                    .duration_since(SystemTime::now())
                    .unwrap_or_default();
                if remaining.is_zero() {
                    return;
                }
                tokio::time::sleep(remaining.min(RETRY_DELAY)).await;
            }
        }
    }

    fn validate(&self, cert: &Certificate) -> Result<(RustlsConfig, SystemTime)> {
        tls::config_from_pem(
            cert.chain.as_bytes(),
            cert.key.as_bytes(),
            self.claim.host(),
        )
    }

    async fn issue(&self) -> Result<(RustlsConfig, SystemTime)> {
        let listener = super::bind_dual_stack_tcp(
            SocketAddr::new(self.bind, 80),
            self.bind == IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        )
        .context("ACME HTTP-01 无法监听 TCP 80")?;
        // 发起 ACME 订单前先快速确认域名能解析到至少一个公网地址，
        // 避免云主机默认内网 FQDN 每次启动都向 Let's Encrypt 无效请求并阻塞超时。
        let resolved = tokio::time::timeout(
            DNS_PREFLIGHT_TIMEOUT,
            tokio::net::lookup_host((self.claim.host(), 80)),
        )
        .await
        .context("自动 TLS 域名 DNS 预检超时")?
        .context("自动 TLS 域名无法解析")?;
        ensure!(
            resolved.into_iter().any(|addr| is_globally_routable(addr.ip())),
            "自动 TLS 域名未解析到公网地址，跳过 ACME 签发"
        );
        std::fs::create_dir_all(&self.directory)?;
        let account_path = self.directory.join("account.json");
        let builder = Account::builder()?;
        let account = match std::fs::read(&account_path) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                let credentials = serde_json::from_slice::<AccountCredentials>(&bytes)?;
                builder.from_credentials(credentials).await?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let (account, credentials) = builder
                    .create(
                        &NewAccount {
                            contact: &[],
                            terms_of_service_agreed: true,
                            only_return_existing: false,
                        },
                        LetsEncrypt::Production.url().to_owned(),
                        None,
                    )
                    .await?;
                write_private_secret(
                    &account_path,
                    &Zeroizing::new(serde_json::to_vec(&credentials)?),
                )?;
                account
            }
            Err(error) => return Err(error).context("无法读取 ACME 账户"),
        };
        let mut order = account
            .new_order(&NewOrder::new(&[Identifier::Dns(
                self.claim.host().to_owned(),
            )]))
            .await?;
        let mut auths = order.authorizations();
        let mut challenge_server = tokio::task::JoinSet::new();
        {
            let mut auth = auths.next().await.context("ACME 未返回域名授权")??;
            match auth.status {
                AuthorizationStatus::Valid => {}
                AuthorizationStatus::Pending => {
                    let mut challenge = auth
                        .challenge(ChallengeType::Http01)
                        .context("ACME 未提供 HTTP-01 challenge")?;
                    ensure!(
                        !challenge.token.is_empty()
                            && challenge
                                .token
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
                        "ACME challenge token 无效"
                    );
                    let app =
                        challenge_router(&challenge.token, challenge.key_authorization().as_str());
                    challenge_server.spawn(async move { axum::serve(listener, app).await });
                    challenge.set_ready().await?;
                }
                status => anyhow::bail!("ACME 授权状态无效: {status:?}"),
            }
        }
        ensure!(auths.next().await.is_none(), "ACME 返回意外的额外授权");
        let status = order.poll_ready(&RetryPolicy::default()).await?;
        drop(challenge_server);
        ensure!(
            status == OrderStatus::Ready,
            "ACME order 状态无效: {status:?}"
        );
        let key = Zeroizing::new(order.finalize().await?);
        let chain = order.poll_certificate(&RetryPolicy::default()).await?;
        let cert = Certificate { chain, key };
        let valid = self.validate(&cert)?;
        write_private_secret(
            &self.directory.join("certificate.json"),
            &Zeroizing::new(serde_json::to_vec(&cert)?),
        )?;
        Ok(valid)
    }
}

fn is_globally_routable(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64))
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local())
        }
    }
}

fn challenge_router(token: &str, authorization: &str) -> Router {
    Router::new()
        .route(
            &format!("/.well-known/acme-challenge/{token}"),
            get(|State(authorization): State<String>| async move { authorization }),
        )
        .with_state(authorization.to_owned())
}
