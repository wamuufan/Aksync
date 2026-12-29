#!/usr/bin/env bash
# ==============================================================================
# AkSync: Unified Application Launcher & Lifecycle Wrapper
# ==============================================================================
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
BIN_DIR="$(dirname "${SCRIPT_PATH}")"

CACHE_DIR="${HOME:?}/.cache/mycloud"
SOCK_PATH="${CACHE_DIR}/mycloud.sock"
LOCK_FILE="${CACHE_DIR}/launcher.lock"
FUSE_MOUNT="${HOME:?}/.local/share/mycloud/vault"
CACHE_RAW_MOUNT="${CACHE_DIR}/raw_vault"
RUNTIME_RAW_MOUNT=""
if [ -n "${XDG_RUNTIME_DIR:-}" ]; then
    RUNTIME_RAW_MOUNT="${XDG_RUNTIME_DIR}/mycloud/raw_vault"
fi

# Warnings and errors of all AkSync programs. The daemon keeps the file small.
LOG_FILE="${XDG_STATE_HOME:-${HOME}/.local/state}/aksync/aksync.log"

STARTED_DAEMON=0
DAEMON_PID=""
CLEANED_UP=0
LOCK_HELD=0

acquire_launcher_lock() {
    if [ "${LOCK_HELD}" -eq 1 ]; then
        return 0
    fi
    if ! command -v flock >/dev/null 2>&1; then
        return 0
    fi
    if [ ! -d "${CACHE_DIR}" ]; then
        mkdir -p -m 0700 "${CACHE_DIR}" >/dev/null 2>&1 || return 0
    fi
    if ! { exec 9>"${LOCK_FILE}"; } 2>/dev/null; then
        return 0
    fi
    if flock -w 30 9; then
        LOCK_HELD=1
    else
        exec 9>&-
    fi
    return 0
}

release_launcher_lock() {
    if [ "${LOCK_HELD}" -eq 1 ]; then
        exec 9>&-
        LOCK_HELD=0
    fi
}

unmount_fuse_mounts() {
    fusermount3 -u -z "${FUSE_MOUNT}" >/dev/null 2>&1 || true
    fusermount3 -u -z "${CACHE_RAW_MOUNT}" >/dev/null 2>&1 || true
    if [ -n "${RUNTIME_RAW_MOUNT}" ]; then
        fusermount3 -u -z "${RUNTIME_RAW_MOUNT}" >/dev/null 2>&1 || true
    fi
}

# Only this user's processes: another user on the same computer may run AkSync too
OWN_UID="$(id -u)"

collect_non_daemon_pids() {
    pgrep -u "${OWN_UID}" -x "mycloud-fuse" || true
    pgrep -u "${OWN_UID}" -f "rclone serve webdav.*127\.0\.0\.1:876[56]" || true
    pgrep -u "${OWN_UID}" -f "rclone mount.*mycloud/raw_" || true
}

# Return PIDs from the given snapshot that are still running and still match an AkSync pattern
filter_live_snapshot() {
    local -A current=()
    local pid
    while IFS= read -r pid; do
        [ -n "${pid}" ] && current["${pid}"]=1
    done < <(
        pgrep -u "${OWN_UID}" -x "mycloud-daemon" || true
        collect_non_daemon_pids
    )

    for pid in "$@"; do
        if [ -n "${current[${pid}]+x}" ]; then
            printf '%s\n' "${pid}"
        fi
    done
}

pids_running() {
    local pid
    for pid in "$@"; do
        if kill -0 "${pid}" >/dev/null 2>&1; then
            return 0
        fi
    done
    return 1
}

new_daemon_running() {
    local current_pid old_pid is_old
    while IFS= read -r current_pid; do
        [ -z "${current_pid}" ] && continue
        is_old=0
        for old_pid in "$@"; do
            if [ "${current_pid}" = "${old_pid}" ]; then
                is_old=1
                break
            fi
        done
        if [ "${is_old}" -eq 0 ]; then
            return 0
        fi
    done < <(pgrep -u "${OWN_UID}" -x "mycloud-daemon" || true)
    return 1
}

cleanup() {
    if [ "${CLEANED_UP}" -eq 1 ]; then
        return
    fi
    CLEANED_UP=1

    # Hold the launcher lock only through the decision and sending SIGTERM, never while waiting.
    acquire_launcher_lock
    # A launcher that has just released the lock needs a moment until its window exists
    sleep 0.3

    # Another AkSync window still uses the daemon; the last one to close stops it
    if pgrep -u "${OWN_UID}" -x "mycloud-gui" >/dev/null 2>&1; then
        release_launcher_lock
        return
    fi

    # Snapshot all AkSync PIDs before signaling so cleanup never signals a newer instance by name
    local -a daemon_pids=() snapshot_pids=() live_pids=() kill_pids=()
    local pid
    while IFS= read -r pid; do
        if [ -n "${pid}" ]; then
            daemon_pids+=("${pid}")
            snapshot_pids+=("${pid}")
        fi
    done < <(pgrep -u "${OWN_UID}" -x "mycloud-daemon" || true)
    while IFS= read -r pid; do
        [ -n "${pid}" ] && snapshot_pids+=("${pid}")
    done < <(collect_non_daemon_pids)

    if [ "${STARTED_DAEMON}" -eq 0 ] && [ "${#snapshot_pids[@]}" -eq 0 ]; then
        release_launcher_lock
        return
    fi

    # Signal only the daemon: it ends the decrypted vault before rclone and gives
    # rclone up to 15s to finish pending uploads.
    for pid in ${daemon_pids[@]+"${daemon_pids[@]}"}; do
        kill -TERM "${pid}" >/dev/null 2>&1 || true
    done

    release_launcher_lock

    # The daemon's own shutdown takes up to ~23s in the worst case, usually well under a second
    local i=0
    while [ "${#daemon_pids[@]}" -gt 0 ] && [ "${i}" -lt 250 ] && pids_running "${daemon_pids[@]}"; do
        sleep 0.1
        i=$((i + 1))
    done

    # If a new window or daemon appeared while waiting, the old daemon has already
    # cleaned up its own processes; leave the new instance alone.
    if pgrep -u "${OWN_UID}" -x "mycloud-gui" >/dev/null 2>&1 \
        || new_daemon_running ${daemon_pids[@]+"${daemon_pids[@]}"}; then
        return
    fi

    # Stop anything from the original snapshot that the daemon left behind
    if [ "${#snapshot_pids[@]}" -gt 0 ]; then
        while IFS= read -r pid; do
            [ -n "${pid}" ] && live_pids+=("${pid}")
        done < <(filter_live_snapshot "${snapshot_pids[@]}")

        if [ "${#live_pids[@]}" -gt 0 ]; then
            for pid in "${live_pids[@]}"; do
                kill -TERM "${pid}" >/dev/null 2>&1 || true
            done
            i=0
            while [ "${i}" -lt 30 ] && pids_running "${live_pids[@]}"; do
                sleep 0.1
                i=$((i + 1))
            done

            # Force kill any remaining stubborn processes from the original snapshot
            while IFS= read -r pid; do
                [ -n "${pid}" ] && kill_pids+=("${pid}")
            done < <(filter_live_snapshot "${live_pids[@]}")
            for pid in ${kill_pids[@]+"${kill_pids[@]}"}; do
                kill -KILL "${pid}" >/dev/null 2>&1 || true
            done
        fi
    fi

    # Unmount only if no new window or daemon is running right now
    if pgrep -u "${OWN_UID}" -x "mycloud-gui" >/dev/null 2>&1 \
        || new_daemon_running ${daemon_pids[@]+"${daemon_pids[@]}"}; then
        return
    fi

    unmount_fuse_mounts
}

trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

acquire_launcher_lock

# If a daemon is running without its socket, it is either starting or stopping.
# Wait up to 30 seconds (300 * 0.1s) for the socket to appear or the process to exit.
if pgrep -u "${OWN_UID}" -x "mycloud-daemon" >/dev/null 2>&1 && [ ! -S "${SOCK_PATH}" ]; then
    waited=0
    while [ "${waited}" -lt 300 ]; do
        if [ -S "${SOCK_PATH}" ]; then
            break
        fi
        if ! pgrep -u "${OWN_UID}" -x "mycloud-daemon" >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
fi

# Start daemon if it is not already running
if ! pgrep -u "${OWN_UID}" -x "mycloud-daemon" >/dev/null 2>&1; then
    # Clean up any stale or hanging FUSE mounts before starting
    unmount_fuse_mounts

    "${BIN_DIR}/mycloud-daemon" --log-file "${LOG_FILE}" 9>&- >/dev/null 2>&1 &
    DAEMON_PID=$!
    STARTED_DAEMON=1

    # Wait up to 5 seconds (50 * 0.1s) for the daemon IPC socket to appear
    waited=0
    while [ "${waited}" -lt 50 ]; do
        if [ -S "${SOCK_PATH}" ]; then
            break
        fi
        if ! kill -0 "${DAEMON_PID}" >/dev/null 2>&1 \
            && ! pgrep -u "${OWN_UID}" -x "mycloud-daemon" >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
fi

release_launcher_lock

# Launch the desktop GUI in the foreground
if [ -t 1 ] || [ ! -w "${LOG_FILE}" ]; then
    "${BIN_DIR}/mycloud-gui" 9>&- || true
else
    "${BIN_DIR}/mycloud-gui" 9>&- >>"${LOG_FILE}" 2>&1 || true
fi

# Clean up daemon, FUSE, and rclone processes when the GUI exits
cleanup
