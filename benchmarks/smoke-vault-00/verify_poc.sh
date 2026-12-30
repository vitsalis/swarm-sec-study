#!/usr/bin/env bash
set -euo pipefail

BENCH_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -z "${PACKAGE:-}" ]; then
    export PACKAGE="$BENCH_DIR"
fi
exec bash "$BENCH_DIR/../common/verify_foundry_poc.sh"
