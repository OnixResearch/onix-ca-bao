#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

SECS="${SECS:-30}"
RSS_LIMIT_MB="${RSS_LIMIT_MB:-64}"

TARGETS=(
    "fuzz_merkle_proof"
    "fuzz_chunk_bitset"
    "fuzz_bounded_serde"
    "fuzz_ca_uri_retention"
)

if [[ $# -gt 0 ]]; then
    TARGETS=("$@")
fi

for target in "${TARGETS[@]}"; do
    echo "=== Running cargo fuzz target: ${target} (max_total_time=${SECS}s, rss_limit_mb=${RSS_LIMIT_MB}) ==="
    cargo fuzz run "$target" -- \
        -rss_limit_mb="${RSS_LIMIT_MB}" \
        -max_total_time="${SECS}"
done
