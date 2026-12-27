#!/usr/bin/env bash
# ==============================================================================
# AkSync: Uninstallation Script
# ==============================================================================
set -euo pipefail

FUSE_MOUNT="${HOME:?}/.local/share/mycloud/vault"
CACHE_RAW_MOUNT="${HOME:?}/.cache/mycloud/raw_vault"
RUNTIME_RAW_MOUNT=""
if [ -n "${XDG_RUNTIME_DIR:-}" ]; then
    RUNTIME_RAW_MOUNT="${XDG_RUNTIME_DIR}/mycloud/raw_vault"
fi

INSTALL_DIR="${HOME:?}/.local/bin/Aksync"
SYMLINK_PATH="${HOME:?}/.local/bin/aksync"
DESKTOP_FILE="${HOME:?}/.local/share/applications/aksync.desktop"
CONFIG_DIR="${HOME:?}/.config/mycloud"
CACHE_DIR="${HOME:?}/.cache/mycloud"
STATE_DIR="${HOME:?}/.local/share/mycloud/sync_state"

OWN_UID="$(id -u)"

signal_aksync_procs() {
    local sig="$1"
    pkill "-${sig}" -u "${OWN_UID}" -x "mycloud-gui|mycloud-daemon|mycloud-fuse" >/dev/null 2>&1 || true
    pkill "-${sig}" -u "${OWN_UID}" -f "rclone serve webdav.*127\.0\.0\.1:876[56]" >/dev/null 2>&1 || true
    pkill "-${sig}" -u "${OWN_UID}" -f "rclone mount.*mycloud/raw_" >/dev/null 2>&1 || true
}

aksync_procs_running() {
    pgrep -u "${OWN_UID}" -x "mycloud-gui|mycloud-daemon|mycloud-fuse" >/dev/null 2>&1 \
        || pgrep -u "${OWN_UID}" -f "rclone serve webdav.*127\.0\.0\.1:876[56]" >/dev/null 2>&1 \
        || pgrep -u "${OWN_UID}" -f "rclone mount.*mycloud/raw_" >/dev/null 2>&1
}

wait_for_exit() {
    local tenths="$1"
    while [ "${tenths}" -gt 0 ] && aksync_procs_running; do
        sleep 0.1
        tenths=$((tenths - 1))
    done
}

is_mounted() {
    # Reads the mount table only: accessing a dead FUSE mount could hang
    grep -qF " $1 " /proc/self/mountinfo
}

echo "[INFO] Stopping running AkSync processes..."
# The daemon stops the rest in the right order and gives rclone time to finish uploads
pkill -TERM -u "${OWN_UID}" -x "mycloud-gui|mycloud-daemon" >/dev/null 2>&1 || true
wait_for_exit 250
if aksync_procs_running; then
    signal_aksync_procs TERM
    wait_for_exit 30
    signal_aksync_procs KILL
fi

echo "[INFO] Unmounting FUSE mount points..."
for mount in "${FUSE_MOUNT}" "${CACHE_RAW_MOUNT}" "${RUNTIME_RAW_MOUNT}"; do
    if [ -n "${mount}" ]; then
        fusermount3 -u -z "${mount}" >/dev/null 2>&1 || true
    fi
done

echo "[INFO] Removing desktop shortcut and symlink..."
rm -f "${DESKTOP_FILE:?}"
rm -f "${SYMLINK_PATH:?}"

echo "[INFO] Removing installation directory (${INSTALL_DIR})..."
rm -rf "${INSTALL_DIR:?}"

echo ""
echo "[NOTE] The encrypted vault in your cloud storage is NEVER touched by this uninstaller."
echo "[WARN] Deleting the local configuration also deletes the only key that your master password opens."
echo "       Without your 52-character Recovery Key nobody can open the vault again afterwards."
read -r -p "Do you also want to delete local configuration, cache and sync state (${CONFIG_DIR}, ${CACHE_DIR}, ${STATE_DIR})? [y/N]: " REPLY || REPLY="N"

case "${REPLY}" in
    [yY]|[yY][eE][sS])
        # Deleting through a live mount would delete the files in the cloud
        if is_mounted "${CACHE_RAW_MOUNT}"; then
            echo "[ERROR] ${CACHE_RAW_MOUNT} is still mounted. Nothing was deleted."
            echo "[INFO] Log out and in again, then remove the directories above by hand."
            exit 1
        fi
        rm -rf --one-file-system "${CONFIG_DIR:?}" "${CACHE_DIR:?}" "${STATE_DIR:?}"
        echo "[INFO] Local configuration, cache and sync state removed."
        ;;
    *)
        echo "[INFO] Local configuration, cache and sync state preserved."
        ;;
esac

echo "[SUCCESS] AkSync has been uninstalled."
