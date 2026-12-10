#!/usr/bin/env bash
set -euo pipefail

python3 .github/scripts/release/version.py verify
cargo test --package "$RELEASE_PACKAGE" --lib --all-features --locked
cargo publish --package "$RELEASE_PACKAGE" --all-features --locked --allow-dirty --dry-run
