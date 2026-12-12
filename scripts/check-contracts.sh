#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

python3 scripts/generate_contract_bindings.py --check
npm run check --prefix contracts/typescript

mkdir -p target/contract-java
javac --release 8 -d target/contract-java \
  contracts/android/src/main/java/cc/xlei/fuckipv6/contract/NodeContractV1.java
