#!/usr/bin/env bash
# ==============================================================================
# AkSync: Unified Application Launcher & Lifecycle Wrapper
# ==============================================================================
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
BIN_DIR="$(dirname "${SCRIPT_PATH}")"

SOCK_PATH="${HOME:?}/.cache/mycloud/mycloud.sock"
FUSE_MOUNT="${HOME:?}/.local/share/mycloud/vault"
CACHE_RAW_MOUNT="${HOME:?}/.cache/mycloud/raw_vault"
RUNTIME_RAW_MOUNT=""
if [ -n "${XDG_RUNTIME_DIR:-}" ]; then
    RUNTIME_RAW_MOUNT="${XDG_RUNTIME_DIR}/mycloud/raw_vault"
fi

STARTED_DAEMON=0
DAEMON_PID=""
CLEANED_UP=0

unmount_fuse_mounts() {
    fusermount3 -u -z "${FUSE_MOUNT}" >/dev/null 2>&1 || true
    fusermount3 -u -z "${CACHE_RAW_MOUNT}" >/dev/null 2>&1 || true
    if [ -n "${RUNTIME_RAW_MOUNT}" ]; then
        fusermount3 -u -z "${RUNTIME_RAW_MOUNT}" >/dev/null 2>&1 || true
    fi
}

# Only this user's processes: another user on the same computer may run AkSync too
OWN_UID="$(id -u)"

signal_aksync_procs() {
    local sig="$1"
    pkill "-${sig}" -u "${OWN_UID}" -x "mycloud-daemon" >/dev/null 2>&1 || true
    pkill "-${sig}" -u "${OWN_UID}" -x "mycloud-fuse" >/dev/null 2>&1 || true
    pkill "-${sig}" -u "${OWN_UID}" -f "rclone serve webdav.*127\.0\.0\.1:876[56]" >/dev/null 2>&1 || true
    pkill "-${sig}" -u "${OWN_UID}" -f "rclone mount.*mycloud/raw_" >/dev/null 2>&1 || true
}

aksync_procs_running() {
    pgrep -u "${OWN_UID}" -x "mycloud-daemon" >/dev/null 2>&1 \
        || pgrep -u "${OWN_UID}" -x "mycloud-fuse" >/dev/null 2>&1 \
        || pgrep -u "${OWN_UID}" -f "rclone serve webdav.*127\.0\.0\.1:876[56]" >/dev/null 2>&1 \
        || pgrep -u "${OWN_UID}" -f "rclone mount.*mycloud/raw_" >/dev/null 2>&1
}

cleanup() {
    if [ "${CLEANED_UP}" -eq 1 ]; then
        return
    fi
    CLEANED_UP=1

    # Another AkSync window still uses the daemon; the last one to close stops it
    if pgrep -u "${OWN_UID}" -x "mycloud-gui" >/dev/null 2>&1; then
        return
    fi

    if [ "${STARTED_DAEMON}" -eq 1 ] || pgrep -u "${OWN_UID}" -x "mycloud-daemon" >/dev/null 2>&1; then
        # Signal only the daemon: it stops FUSE before rclone and gives rclone up to 10s to finish writing.
        pkill -TERM -u "${OWN_UID}" -x "mycloud-daemon" >/dev/null 2>&1 || true

        # The daemon's own shutdown takes up to ~21s in the worst case, usually well under a second
        local i=0
        while [ "${i}" -lt 250 ] && pgrep -u "${OWN_UID}" -x "mycloud-daemon" >/dev/null 2>&1; do
            sleep 0.1
            i=$((i + 1))
        done

        # Stop anything the daemon left behind
        if aksync_procs_running; then
            signal_aksync_procs TERM
            i=0
            while [ "${i}" -lt 30 ] && aksync_procs_running; do
                sleep 0.1
                i=$((i + 1))
            done
        fi

        # Force kill any remaining stubborn AkSync processes
        signal_aksync_procs KILL

        unmount_fuse_mounts
    fi
}

trap cleanup INT TERM

# Start daemon if it is not already running
if ! pgrep -u "${OWN_UID}" -x "mycloud-daemon" >/dev/null 2>&1; then
    # Clean up any stale or hanging FUSE mounts before starting
    unmount_fuse_mounts

    "${BIN_DIR}/mycloud-daemon" >/dev/null 2>&1 &
    DAEMON_PID=$!
    STARTED_DAEMON=1

    # Wait up to 5 seconds (50 * 0.1s) for the daemon IPC socket to appear
    waited=0
    while [ "${waited}" -lt 50 ]; do
        if [ -S "${SOCK_PATH}" ]; then
            break
        fi
        if ! kill -0 "${DAEMON_PID}" >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
fi

# Launch the desktop GUI in the foreground
"${BIN_DIR}/mycloud-gui" || true

# Clean up daemon, FUSE, and rclone processes when the GUI exits
cleanup
