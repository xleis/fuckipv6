#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

cargo run --locked -p fuckipv6-client --no-default-features --example export-contracts
python3 scripts/generate_contract_bindings.py
