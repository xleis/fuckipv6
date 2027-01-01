//! 协调服务器域名解析缓存与启动引导。
//!
//! 隧道接管系统 DNS 后，节点进程启动时仍需要通过系统解析器解析协调服务器域名。
//! 缓存最近一次成功解析的地址后，即使系统解析器暂时不可用（例如上次异常退出留下的
//! DNS 接管配置尚未恢复），节点也能回退到缓存地址完成启动，避免陷入
//! “DNS 未接管 → 无法解析协调服务器 → 隧道无法启动”的循环。

use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use crate::config_manager::ConfigManager;

const CACHE_FILE_NAME: &str = "coordinator-endpoints.json";
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct CoordinatorEndpointCache {
    #[serde(default)]
    entries: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolveSource {
    /// 由系统解析器（或直接字面量 IP）解析得到。
    System,
    /// 系统解析器失败，回退到上次成功解析的缓存地址。
    Cache,
}

pub(crate) fn websocket_host_port(url: &str) -> Result<(String, u16)> {
    let url = url.trim();
    let (scheme, rest) = url
        .split_once("://")
        .with_context(|| format!("协调服务器 URL 缺少协议: {url}"))?;
    let default_port = match scheme.to_ascii_lowercase().as_str() {
        "ws" => 80,
        "wss" => 443,
        other => anyhow::bail!("不支持的协调服务器协议: {other}"),
    };
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .filter(|authority| !authority.is_empty())
        .with_context(|| format!("协调服务器 URL 缺少主机: {url}"))?;

    if let Some(authority) = authority.strip_prefix('[') {
        let (host, suffix) = authority
            .split_once(']')
            .with_context(|| format!("IPv6 协调服务器 URL 缺少右方括号: {url}"))?;
        let port = if suffix.is_empty() {
            default_port
        } else {
            suffix
                .strip_prefix(':')
                .and_then(|value| value.parse().ok())
                .with_context(|| format!("协调服务器 URL 端口无效: {url}"))?
        };
        return Ok((host.to_string(), port));
    }

    if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            anyhow::bail!("IPv6 协调服务器地址必须使用方括号: {url}");
        }
        let port = port
            .parse()
            .with_context(|| format!("协调服务器 URL 端口无效: {url}"))?;
        if host.is_empty() {
            anyhow::bail!("协调服务器 URL 缺少主机: {url}");
        }
        return Ok((host.to_string(), port));
    }

    Ok((authority.to_string(), default_port))
}

/// 解析协调服务器地址。系统解析失败时回退到上次成功解析并缓存的地址。
pub(crate) async fn resolve_coordinator_endpoints(url: &str) -> Result<Vec<SocketAddr>> {
    let (endpoints, _) = resolve_with_source(url).await?;
    Ok(endpoints)
}

/// 返回连接协调服务器时使用的 URL。
///
/// 系统解析正常时保留原域名；只有回退到缓存地址时才把明文 `ws://` URL 的主机
/// 替换为缓存 IP（`wss://` 需要保留域名用于 TLS 校验，不改写）。
pub(crate) async fn coordinator_connect_url(url: &str) -> String {
    let Ok((host, port)) = websocket_host_port(url) else {
        return url.to_string();
    };
    if host.parse::<IpAddr>().is_ok() {
        return url.to_string();
    }
    match resolve_with_source(url).await {
        Ok((_, ResolveSource::System)) => url.to_string(),
        Ok((endpoints, ResolveSource::Cache)) => {
            let is_plain_ws = url
                .trim_start()
                .split_once("://")
                .map(|(scheme, _)| scheme.eq_ignore_ascii_case("ws"))
                .unwrap_or(false);
            if !is_plain_ws {
                return url.to_string();
            }
            let ip = endpoints
                .iter()
                .find(|addr| addr.is_ipv4())
                .or_else(|| endpoints.first())
                .map(|addr| addr.ip());
            match ip {
                Some(ip) => replace_url_host(url, ip, port),
                None => url.to_string(),
            }
        }
        Err(_) => url.to_string(),
    }
}

async fn resolve_with_source(url: &str) -> Result<(Vec<SocketAddr>, ResolveSource)> {
    let (host, port) = websocket_host_port(url)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok((vec![SocketAddr::new(ip, port)], ResolveSource::System));
    }
    let lookup = tokio::time::timeout(
        RESOLVE_TIMEOUT,
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await;
    match lookup {
        Ok(Ok(iter)) => {
            let mut endpoints: Vec<SocketAddr> = iter.collect();
            endpoints.sort_unstable();
            endpoints.dedup();
            if !endpoints.is_empty() {
                store_cached_endpoints(&host, port, &endpoints);
                return Ok((endpoints, ResolveSource::System));
            }
            tracing::warn!(host = %host, port, "协调服务器域名未解析到任何 IP");
        }
        Ok(Err(error)) => {
            tracing::warn!(host = %host, port, %error, "解析协调服务器域名失败");
        }
        Err(_) => {
            tracing::warn!(host = %host, port, "解析协调服务器域名超时");
        }
    }
    if let Some(cached) = load_cached_endpoints(&host, port) {
        tracing::warn!(
            host = %host,
            port,
            endpoints = ?cached,
            "系统 DNS 暂不可用，使用上次成功解析的协调服务器地址"
        );
        return Ok((cached, ResolveSource::Cache));
    }
    anyhow::bail!("无法解析协调服务器地址 {host}:{port}")
}

fn cache_key(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn cache_path() -> Option<PathBuf> {
    ConfigManager::new()
        .ok()
        .map(|manager| manager.config_dir().join(CACHE_FILE_NAME))
}

fn load_cache() -> CoordinatorEndpointCache {
    let Some(path) = cache_path() else {
        return CoordinatorEndpointCache::default();
    };
    let Ok(contents) = std::fs::read(&path) else {
        return CoordinatorEndpointCache::default();
    };
    serde_json::from_slice(&contents).unwrap_or_default()
}

fn store_cached_endpoints(host: &str, port: u16, endpoints: &[SocketAddr]) {
    let Some(path) = cache_path() else {
        return;
    };
    let mut cache = load_cache();
    cache.entries.insert(
        cache_key(host, port),
        endpoints.iter().map(|addr| addr.to_string()).collect(),
    );
    // 只保留最近使用的若干条记录，避免缓存文件无限增长。
    while cache.entries.len() > 32 {
        let Some(first) = cache.entries.keys().next().cloned() else {
            break;
        };
        cache.entries.remove(&first);
    }
    let Ok(contents) = serde_json::to_vec_pretty(&cache) else {
        return;
    };
    let temp = path.with_file_name(format!(".{CACHE_FILE_NAME}.tmp-{}", std::process::id()));
    if let Err(error) = std::fs::write(&temp, &contents).and_then(|_| std::fs::rename(&temp, &path)) {
        let _ = std::fs::remove_file(&temp);
        tracing::debug!(%error, "写入协调服务器地址缓存失败");
    }
}

fn load_cached_endpoints(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    let cache = load_cache();
    let key = cache_key(host, port);
    let cached: Vec<SocketAddr> = cache
        .entries
        .get(&key)?
        .iter()
        .filter_map(|value| value.parse::<SocketAddr>().ok())
        .collect();
    if cached.is_empty() {
        None
    } else {
        Some(cached)
    }
}

fn replace_url_host(url: &str, ip: IpAddr, port: u16) -> String {
    let trimmed = url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return url.to_string();
    };
    let tail_start = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (_, tail) = rest.split_at(tail_start);
    let host = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    format!("{scheme}://{host}:{port}{tail}")
}
