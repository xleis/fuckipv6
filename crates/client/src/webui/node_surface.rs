//! Embedded React browser surface for the shared node HTTP contract.
//!
//! The browser is a renderer and input adapter only. It fetches the canonical
//! `NodeUiManifest` and `NodeSnapshot`, and submits versioned
//! `NodeCommandHttpRequest` DTOs through the same adapter used by desktop and
//! programmatic clients.

pub(super) const NODE_APP_HTML: &str = include_str!("dist/index.html");
pub(super) const NODE_APP_JS: &str = include_str!("dist/assets/app.js");
pub(super) const NODE_SNAPSHOT_WORKER_JS: &str = include_str!("dist/assets/snapshot-worker.js");
pub(super) const NODE_TOPOLOGY_WORKER_JS: &str =
    include_str!("dist/assets/topology-layout-worker.js");
pub(super) const NODE_APP_CSS: &str = include_str!("dist/assets/app.css");
