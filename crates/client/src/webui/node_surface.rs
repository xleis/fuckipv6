//! Embedded React browser surface for the shared node HTTP contract.
//!
//! The browser is a renderer and input adapter only. It fetches the canonical
//! `NodeUiManifest` and `NodeSnapshot`, and submits versioned
//! `NodeCommandHttpRequest` DTOs through the same adapter used by desktop and
//! programmatic clients.

pub(super) const NODE_APP_HTML: &str = include_str!("dist/index.html");
pub(super) const NODE_APP_JS: &str = include_str!("dist/assets/app.js");
pub(super) const NODE_SNAPSHOT_WORKER_JS: &str = include_str!("dist/assets/snapshot-worker.js");
pub(super) const NODE_AUDIO_WORKLET_JS: &str = include_str!("dist/assets/audio-worklet.js");
pub(super) const NODE_APP_CSS: &str = include_str!("dist/assets/app.css");

pub(super) fn embedded_flag_svg(name: &str) -> Option<&'static str> {
    match name {
        "br.svg" => Some(include_str!("dist/assets/br.svg")),
        "cy.svg" => Some(include_str!("dist/assets/cy.svg")),
        "eg.svg" => Some(include_str!("dist/assets/eg.svg")),
        "es.svg" => Some(include_str!("dist/assets/es.svg")),
        "hr.svg" => Some(include_str!("dist/assets/hr.svg")),
        "kh.svg" => Some(include_str!("dist/assets/kh.svg")),
        "kz.svg" => Some(include_str!("dist/assets/kz.svg")),
        "lk.svg" => Some(include_str!("dist/assets/lk.svg")),
        "mt.svg" => Some(include_str!("dist/assets/mt.svg")),
        "mx.svg" => Some(include_str!("dist/assets/mx.svg")),
        "pt.svg" => Some(include_str!("dist/assets/pt.svg")),
        "rs.svg" => Some(include_str!("dist/assets/rs.svg")),
        "sa.svg" => Some(include_str!("dist/assets/sa.svg")),
        _ => None,
    }
}
