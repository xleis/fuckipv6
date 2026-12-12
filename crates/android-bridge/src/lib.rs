//! Android embedded node host and JNI bridge.
//!
//! Owns a Tokio runtime, an authoritative [`EmbeddedNodeRuntime`], an
//! [`AndroidEmbeddedPlatform`] wired to `VpnService`, and a bearer-authenticated
//! loopback HTTP Control + File API server so the Android Compose UI speaks the
//! exact shared node protocol directly to the in-process Rust node.

pub mod http_server;
#[cfg(target_os = "android")]
pub mod jni_api;
pub mod platform;
pub mod settings;
pub mod tun_pump;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fuckipv6_client::embedded::{EmbeddedNodeConfig, EmbeddedNodeRuntime};
use fuckipv6_client::node::{NodeProblem, NodeProblemCode};
use tokio::runtime::Runtime;
use tokio::sync::RwLock;

use crate::http_server::{AndroidTelemetry, LoopbackHttpServer};
use crate::platform::{AndroidEmbeddedPlatform, AndroidHostCallbacks};

pub struct AndroidNodeHandle {
    tokio: Runtime,
    runtime: Arc<RwLock<Option<EmbeddedNodeRuntime>>>,
    platform: Arc<AndroidEmbeddedPlatform>,
    server: Option<LoopbackHttpServer>,
    api_url: String,
    api_token: String,
    node_id: String,
    started_at: Instant,
}

impl AndroidNodeHandle {
    pub fn start(
        storage_root: PathBuf,
        callbacks: Arc<dyn AndroidHostCallbacks>,
    ) -> Result<Self, NodeProblem> {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .try_init();

        if !storage_root.is_absolute() {
            return Err(NodeProblem::new(
                NodeProblemCode::InvalidRequest,
                "Android storage_root must be absolute",
            ));
        }
        std::fs::create_dir_all(&storage_root).map_err(|error| {
            NodeProblem::new(
                NodeProblemCode::Unavailable,
                format!("failed to create Android node storage dir: {error}"),
            )
        })?;

        let tokio = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .thread_name("fv6-android")
            .build()
            .map_err(|error| {
                NodeProblem::new(
                    NodeProblemCode::Internal,
                    format!("failed to build Android Tokio runtime: {error}"),
                )
            })?;

        let platform = AndroidEmbeddedPlatform::new(callbacks, tokio.handle().clone());
        let config = EmbeddedNodeConfig {
            storage_root,
            dns_servers: Vec::new(),
        };
        let started_at = Instant::now();

        let (embedded, node_id) = tokio.block_on(async {
            let embedded = EmbeddedNodeRuntime::start(config, platform.clone()).await?;
            let snapshot = embedded.snapshot().await?;
            let node_id = snapshot
                .identity
                .as_ref()
                .map(|id| id.node_id.clone())
                .unwrap_or_default();
            Ok::<_, NodeProblem>((embedded, node_id))
        })?;

        let runtime_cell = Arc::new(RwLock::new(Some(embedded)));
        let server = tokio
            .block_on(LoopbackHttpServer::start(
                runtime_cell.clone(),
                platform.clone(),
                started_at,
            ))
            .map_err(|error| {
                // Clean up the embedded node if binding the loopback HTTP API failed.
                tokio.block_on(async {
                    if let Some(mut node) = runtime_cell.write().await.take() {
                        let _ = node.stop().await;
                    }
                });
                NodeProblem::new(
                    NodeProblemCode::Unavailable,
                    format!("failed to start Android loopback HTTP server: {error}"),
                )
            })?;

        let api_url = server.api_url();
        let api_token = server.token.clone();

        Ok(Self {
            tokio,
            runtime: runtime_cell,
            platform,
            server: Some(server),
            api_url,
            api_token,
            node_id,
            started_at,
        })
    }

    pub fn api_url(&self) -> &str {
        &self.api_url
    }

    pub fn api_token(&self) -> &str {
        &self.api_token
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn notify_network_path_changed(&self) -> Result<(), NodeProblem> {
        let cell = self.runtime.clone();
        self.tokio.block_on(async move {
            let guard = cell.read().await;
            let Some(node) = guard.as_ref() else {
                return Err(NodeProblem::new(
                    NodeProblemCode::Unavailable,
                    "embedded node is stopped",
                ));
            };
            node.network_path_changed().await
        })
    }

    pub fn telemetry(&self) -> AndroidTelemetry {
        AndroidTelemetry {
            uptime_secs: self.started_at.elapsed().as_secs(),
            active_tunnel_sessions: self.platform.active_session_count(),
            counters: self.platform.counters_snapshot(),
        }
    }

    pub fn stop(mut self) -> Result<(), NodeProblem> {
        let server = self.server.take();
        let runtime_cell = self.runtime.clone();
        let result = self.tokio.block_on(async move {
            if let Some(server) = server {
                server.stop().await;
            }
            if let Some(mut node) = runtime_cell.write().await.take() {
                node.stop().await
            } else {
                Ok(())
            }
        });
        self.tokio.shutdown_timeout(Duration::from_secs(3));
        result
    }
}
