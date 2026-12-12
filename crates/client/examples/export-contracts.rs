use std::path::Path;

fn main() -> std::io::Result<()> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/schema");
    fuckipv6_client::node::contract::write_contract_schemas(&directory)
}
