#!/usr/bin/env bash
# ==============================================================================
# AkSync: Root Installer Wrapper
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_INSTALLER="${SCRIPT_DIR}/scripts/install.sh"

if [ ! -f "${TARGET_INSTALLER}" ]; then
    echo "[ERROR] Missing installer script: ${TARGET_INSTALLER}" >&2
    exit 1
fi

exec "${TARGET_INSTALLER}" "$@"
