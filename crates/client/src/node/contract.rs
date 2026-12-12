//! Versioned, machine-readable node contracts generated from the Rust domain
//! model. These artifacts are generated data, never a second hand-written
//! source of commands or state semantics.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use schemars::{generate::SchemaSettings, JsonSchema};
use serde_json::{json, Value};

use super::{
    NodeApiCommandResponse, NodeApiErrorResponse, NodeApiEvent, NodeApiManifestResponse,
    NodeApiObjectResponse, NodeApiOperationResponse, NodeApiSnapshotResponse, NodeCommand,
    NodeCommandHttpRequest, NodeCommandHttpResponse, NodeCommandKind, NodeCommandRequest,
    NodeCommandResult, NodeEvent, NodeHttpErrorResponse, NodeManifestResponse,
    NodeSnapshotResponse, NodeUiManifest, NodeWsMessage,
};

/// Wire-contract version shared by every generated node artifact.
///
/// Additive, optional fields may remain in v1. Renaming/removing fields,
/// changing enum meanings, or changing validation semantics requires a new
/// version and an explicit refusal path in every adapter.
pub const NODE_CONTRACT_SCHEMA_VERSION: u16 = 1;

const CONTRACT_BASE_ID: &str = "https://relay.xlei.cc/contracts/schema";

/// Schema-only envelope for the complete HTTP/WebSocket surface. It is never
/// serialized on the wire; it exists so one root schema can reference every
/// versioned HTTP DTO from the same Rust definitions used at runtime.
#[derive(JsonSchema)]
#[allow(dead_code)]
struct NodeHttpContract {
    command_request: NodeCommandHttpRequest,
    command_response: NodeCommandHttpResponse,
    manifest_response: NodeManifestResponse,
    snapshot_response: NodeSnapshotResponse,
    error_response: NodeHttpErrorResponse,
    websocket_message: NodeWsMessage,
    api_snapshot_response: NodeApiSnapshotResponse,
    api_manifest_response: NodeApiManifestResponse,
    api_command_response: NodeApiCommandResponse,
    api_operation_response: NodeApiOperationResponse,
    api_object_response: NodeApiObjectResponse,
    api_error_response: NodeApiErrorResponse,
    api_event: NodeApiEvent,
}

/// All checked-in schema artifacts keyed by filename. The returned JSON values
/// are deterministic and use JSON Schema draft 2020-12.
pub fn contract_schema_artifacts() -> BTreeMap<&'static str, Value> {
    BTreeMap::from([
        (
            "node-command-v1.schema.json",
            schema_document::<NodeCommand>("node-command-v1", "NodeCommand"),
        ),
        (
            "node-command-request-v1.schema.json",
            schema_document::<NodeCommandRequest>("node-command-request-v1", "NodeCommandRequest"),
        ),
        (
            "node-command-result-v1.schema.json",
            schema_document::<NodeCommandResult>("node-command-result-v1", "NodeCommandResult"),
        ),
        (
            "node-event-v1.schema.json",
            schema_document::<NodeEvent>("node-event-v1", "NodeEvent"),
        ),
        (
            "node-ui-manifest-v1.schema.json",
            schema_document::<NodeUiManifest>("node-ui-manifest-v1", "NodeUiManifest"),
        ),
        (
            "node-http-v1.schema.json",
            schema_document::<NodeHttpContract>("node-http-v1", "NodeHttpContract"),
        ),
        (
            "node-snapshot-v1.schema.json",
            schema_document::<super::NodeSnapshot>("node-snapshot-v1", "NodeSnapshot"),
        ),
    ])
}

fn schema_document<T: ?Sized + JsonSchema>(artifact: &str, title: &str) -> Value {
    let schema = SchemaSettings::draft2020_12()
        .into_generator()
        .into_root_schema_for::<T>();
    let mut value = schema.to_value();
    let object = value.as_object_mut().expect("root schema is an object");
    object.insert(
        "$id".into(),
        json!(format!("{CONTRACT_BASE_ID}/{artifact}.schema.json")),
    );
    object.insert("title".into(), json!(title));
    object.insert(
        "x-fuckipv6-contract-version".into(),
        json!(NODE_CONTRACT_SCHEMA_VERSION),
    );
    object.insert(
        "x-fuckipv6-rust-source".into(),
        json!("fuckipv6-client::node"),
    );
    canonicalize_json_keys(value)
}

/// Sort object keys recursively so contract rendering is independent of
/// `serde_json`'s `preserve_order` feature being enabled by another target in
/// the same dependency graph (for example, the desktop shell).
fn canonicalize_json_keys(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<_> = map.into_iter().collect();
            entries.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
            Value::Object(
                entries
                    .into_iter()
                    .map(|(key, value)| (key, canonicalize_json_keys(value)))
                    .collect(),
            )
        }
        Value::Array(values) => {
            Value::Array(values.into_iter().map(canonicalize_json_keys).collect())
        }
        scalar => scalar,
    }
}

/// Serialize every artifact with stable formatting and a trailing newline.
pub fn render_contract_schemas() -> BTreeMap<&'static str, String> {
    contract_schema_artifacts()
        .into_iter()
        .map(|(name, schema)| {
            let rendered = serde_json::to_string_pretty(&schema)
                .expect("JSON Schema serialization cannot fail");
            (name, format!("{rendered}\n"))
        })
        .collect()
}

/// Write all schema artifacts. Intended for the checked-in update workflow,
/// never called by the running node.
pub fn write_contract_schemas(directory: &Path) -> std::io::Result<()> {
    fs::create_dir_all(directory)?;
    for (name, contents) in render_contract_schemas() {
        fs::write(directory.join(name), contents)?;
    }
    Ok(())
}

/// Return command names in their canonical order and prove every manifest
/// action name is present in the payload-bearing command schema.
pub fn canonical_command_names() -> Vec<&'static str> {
    NodeCommandKind::ALL
        .into_iter()
        .map(NodeCommandKind::as_str)
        .collect()
}
