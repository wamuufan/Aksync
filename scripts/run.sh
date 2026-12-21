#!/usr/bin/env bash
# ==============================================================================
# MyCloud: Pure Native Local Development & Run Script
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="${HOME:?}/.cargo/bin:${HOME:?}/.local/bin:${PATH}"
export PKG_CONFIG_PATH="${HOME:?}/.pkgconfig:${ROOT_DIR}/.pkgconfig:/usr/lib64/pkgconfig:/usr/share/pkgconfig:${PKG_CONFIG_PATH:-}"

DAEMON_PID=""
LIBEXEC_TMP=""

# ANSI Colors
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# ------------------------------------------------------------------------------
# 0. Ensure Native Binaries Exist (Auto-build if missing or outdated)
# ------------------------------------------------------------------------------
if [ ! -f "${ROOT_DIR}/target/release/mycloud-daemon" ] || \
   [ ! -f "${ROOT_DIR}/target/release/mycloud-fuse" ] || \
   [ ! -f "${ROOT_DIR}/target/release/mycloud-gui" ] || \
   [ -n "$(find "${ROOT_DIR}/crates" -name '*.rs' -newer "${ROOT_DIR}/target/release/mycloud-daemon" 2>/dev/null)" ]; then
    log_warn "Release binaries missing or outdated. Running ./scripts/build.sh..."
    "${ROOT_DIR}/scripts/build.sh"
fi

# Clean up any leftover AkSync processes and mounts from prior sessions before starting
pkill -TERM -x "mycloud-daemon" 2>/dev/null || true
pkill -TERM -x "mycloud-fuse" 2>/dev/null || true
pkill -TERM -f "rclone.*127\.0\.0\.1:876[56]" 2>/dev/null || true
pkill -TERM -f "rclone mount.*mycloud/raw_" 2>/dev/null || true
pkill -TERM -f "rclone config create mycloud_gdrive" 2>/dev/null || true
sleep 0.2

fusermount3 -u -z "${HOME:?}/.local/share/mycloud/gdrive" 2>/dev/null || true
fusermount3 -u -z "${HOME:?}/.local/share/mycloud/vault" 2>/dev/null || true
fusermount3 -u -z "${HOME:?}/.cache/mycloud/raw_vault" 2>/dev/null || true
fusermount3 -u -z "${HOME:?}/MyCloud" 2>/dev/null || true
fusermount3 -u -z "${HOME:?}/.cache/mycloud/raw_mount" 2>/dev/null || true
if [ -n "${XDG_RUNTIME_DIR:-}" ]; then
    fusermount3 -u -z "${XDG_RUNTIME_DIR}/mycloud/raw_vault" 2>/dev/null || true
    fusermount3 -u -z "${XDG_RUNTIME_DIR}/mycloud/raw_mount" 2>/dev/null || true
fi

# ------------------------------------------------------------------------------
# 1. Start mycloud-daemon in background
# ------------------------------------------------------------------------------
log_info "Starting mycloud-daemon process in background..."
"${ROOT_DIR}/target/release/mycloud-daemon" &
DAEMON_PID=$!

# Guarantee cleanup of daemon and temporary directories upon script exit or signal
cleanup() {
    if [ -n "${DAEMON_PID:-}" ]; then
        log_warn "Stopping background mycloud-daemon (PID: ${DAEMON_PID})..."
        kill -TERM "${DAEMON_PID}" 2>/dev/null || true
        wait "${DAEMON_PID}" 2>/dev/null || true
    fi
    pkill -TERM -x "mycloud-fuse" 2>/dev/null || true
    pkill -TERM -f "rclone.*127\.0\.0\.1:876[56]" 2>/dev/null || true
    pkill -TERM -f "rclone mount.*mycloud/raw_" 2>/dev/null || true
    pkill -TERM -f "rclone config create mycloud_gdrive" 2>/dev/null || true

    # Lazily unmount so file managers (e.g. Dolphin) never cause 'Device or resource busy'
    fusermount3 -u -z "${HOME:?}/.local/share/mycloud/gdrive" 2>/dev/null || true
    fusermount3 -u -z "${HOME:?}/.local/share/mycloud/vault" 2>/dev/null || true
    fusermount3 -u -z "${HOME:?}/.cache/mycloud/raw_vault" 2>/dev/null || true
    fusermount3 -u -z "${HOME:?}/MyCloud" 2>/dev/null || true
    fusermount3 -u -z "${HOME:?}/.cache/mycloud/raw_mount" 2>/dev/null || true
    if [ -n "${XDG_RUNTIME_DIR:-}" ]; then
        fusermount3 -u -z "${XDG_RUNTIME_DIR}/mycloud/raw_vault" 2>/dev/null || true
        fusermount3 -u -z "${XDG_RUNTIME_DIR}/mycloud/raw_mount" 2>/dev/null || true
    fi

    if [ -n "${LIBEXEC_TMP:-}" ] && [ -d "${LIBEXEC_TMP}" ]; then
        rm -rf "${LIBEXEC_TMP:?}"
    fi
    log_success "Daemon process terminated cleanly."
}
trap cleanup EXIT INT TERM

log_success "mycloud-daemon active (PID: ${DAEMON_PID}). Waiting for IPC readiness..."
for _ in {1..100}; do
    if [ -S "${HOME:?}/.cache/mycloud/mycloud.sock" ]; then
        break
    fi
    sleep 0.02
done

# ------------------------------------------------------------------------------
# 2. Launch Native Desktop GUI
# ------------------------------------------------------------------------------
log_info "Launching Native MyCloud Desktop GUI..."

# WebKitGTK Rendering & Injected Bundle Configuration
export WEBKIT_DISABLE_COMPOSITING_MODE=1
export WEBKIT_DISABLE_DMABUF_RENDERER=1

if [ -d "${HOME:?}/.cache/rpms/extracted/usr/lib64/webkit2gtk-4.1/injected-bundle" ]; then
    export WEBKIT_INJECTED_BUNDLE_PATH="${HOME:?}/.cache/rpms/extracted/usr/lib64/webkit2gtk-4.1/injected-bundle"
fi

export LD_LIBRARY_PATH="${HOME:?}/.pkgconfig/lib:${LD_LIBRARY_PATH:-}"

if [ -d "/usr/libexec/libwebkit2gtk-4_1-0" ]; then
    "${ROOT_DIR}/target/release/mycloud-gui"
elif command -v bwrap >/dev/null 2>&1; then
    LIBEXEC_TMP="$(mktemp -d)"
    cp -rs /usr/libexec/* "${LIBEXEC_TMP}/" 2>/dev/null || true
    if [ -d "${HOME:?}/.cache/rpms/extracted/usr/libexec/libwebkit2gtk-4_1-0" ]; then
        cp -rs "${HOME:?}/.cache/rpms/extracted/usr/libexec/libwebkit2gtk-4_1-0" "${LIBEXEC_TMP}/" 2>/dev/null || true
    fi
    bwrap --ro-bind / / \
          --ro-bind "${LIBEXEC_TMP}" /usr/libexec \
          --bind /run /run \
          --bind "${HOME:?}" "${HOME:?}" \
          --bind /tmp /tmp \
          --dev-bind /dev /dev \
          --proc /proc \
          env WEBKIT_DISABLE_COMPOSITING_MODE=1 \
              WEBKIT_DISABLE_DMABUF_RENDERER=1 \
              WEBKIT_INJECTED_BUNDLE_PATH="${WEBKIT_INJECTED_BUNDLE_PATH:-}" \
              LD_LIBRARY_PATH="${HOME:?}/.pkgconfig/lib:${LD_LIBRARY_PATH:-}" \
          "${ROOT_DIR}/target/release/mycloud-gui"
else
    "${ROOT_DIR}/target/release/mycloud-gui"
fi
