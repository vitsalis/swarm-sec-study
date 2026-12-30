#!/usr/bin/env bash
set -euo pipefail

if [ -z "${PACKAGE:-}" ]; then
    echo "preflight_foundry: PACKAGE environment variable is unset" >&2
    exit 1
fi

if [ ! -f "${PACKAGE}/verify_poc.sh" ]; then
    echo "preflight_foundry: missing ${PACKAGE}/verify_poc.sh" >&2
    exit 1
fi

exec bash "${PACKAGE}/verify_poc.sh"
