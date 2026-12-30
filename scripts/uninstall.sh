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
# Where rclone keeps the encrypted files of the vault, next to those of the user's own rclone programs
RCLONE_CACHE_DIR="${RCLONE_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME:?}/.cache}/rclone}"
LOG_DIR="${XDG_STATE_HOME:-${HOME:?}/.local/state}/aksync"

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

# Prints the caches of rclone below the cache directory that hold files which are not uploaded yet
caches_with_uploads() {
    local meta
    find "${CACHE_DIR}" -xdev -type d -name vfsMeta -prune -print0 2>/dev/null \
        | while IFS= read -r -d '' meta; do
            # rclone notes "Dirty": true for a file until its upload is finished
            if grep -rqsE '"Dirty": *true' "${meta}"; then
                printf '%s\0' "$(dirname "${meta}")"
            fi
        done
}

# Whether a file of a vault waits in the cache that rclone shares with other programs. Only the names of vault files
# look like this: Base32 with at least 66 characters, or a hash after AKS_LN_.
vault_uploads_in_rclone_cache() {
    # Without -q, which would end the pipe early and make the first command fail
    { grep -rlsE '"Dirty": *true' "${RCLONE_CACHE_DIR}/vfsMeta" || true; } \
        | grep -E '/([A-Z2-7]{66,}|AKS_LN_[A-Z2-7]+)$' >/dev/null
}

# Deletes the cache directory except for the given caches in it
remove_cache_except() {
    local entry kept is_kept
    find "${CACHE_DIR:?}" -xdev -mindepth 1 -maxdepth 1 -print0 | while IFS= read -r -d '' entry; do
        is_kept=0
        for kept in "$@"; do
            case "${kept}/" in
                "${entry}/"*) is_kept=1 ;;
            esac
        done
        if [ "${is_kept}" -eq 0 ]; then
            rm -rf --one-file-system "${entry:?}"
        fi
    done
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
        rm -f "${LOG_DIR:?}/aksync.log" "${LOG_DIR:?}/aksync.log.1"
        rmdir "${LOG_DIR:?}" 2>/dev/null || true
        # Deleting through a live mount would delete the files in the cloud
        if is_mounted "${CACHE_RAW_MOUNT}"; then
            echo "[ERROR] ${CACHE_RAW_MOUNT} is still mounted. Nothing was deleted."
            echo "[INFO] Log out and in again, then remove the directories above by hand."
            exit 1
        fi
        UNFINISHED=()
        while IFS= read -r -d '' cache; do
            UNFINISHED+=("${cache}")
        done < <(caches_with_uploads)
        KEEP_CONFIG=0
        if vault_uploads_in_rclone_cache; then
            UNFINISHED+=("${RCLONE_CACHE_DIR}")
            KEEP_CONFIG=1
        fi
        if [ "${#UNFINISHED[@]}" -eq 0 ]; then
            rm -rf --one-file-system "${CONFIG_DIR:?}" "${CACHE_DIR:?}" "${STATE_DIR:?}"
            echo "[INFO] Local configuration, cache and sync state removed."
            echo "[NOTE] If automatic unlock was enabled, remove the \"AkSync\" entry from your desktop key store (the configuration part was deleted, so that entry alone cannot open the vault)."
        else
            echo "[WARN] Some files were not uploaded to the cloud yet. The only copy may be in these caches, which are kept:"
            for cache in "${UNFINISHED[@]}"; do
                echo "         ${cache}"
                case "${cache##*/}" in
                    # Encrypted files, which are worth nothing without the key and the name of the cache
                    rclone_vault_*) KEEP_CONFIG=1 ;;
                esac
            done
            remove_cache_except "${UNFINISHED[@]}"
            rm -rf --one-file-system "${STATE_DIR:?}"
            if [ "${KEEP_CONFIG}" -eq 1 ]; then
                echo "[WARN] ${CONFIG_DIR} is kept as well, because it holds the key for them."
                echo "[INFO] Install AkSync again and unlock the vault to finish the uploads."
            else
                rm -rf --one-file-system "${CONFIG_DIR:?}"
                echo "[NOTE] If automatic unlock was enabled, remove the \"AkSync\" entry from your desktop key store (the configuration part was deleted, so that entry alone cannot open the vault)."
                echo "[INFO] The files themselves are in the folder 'vfs' there. Copy them, then delete the caches by hand."
            fi
            echo "[INFO] Everything else was removed."
        fi
        ;;
    *)
        echo "[INFO] Local configuration, cache and sync state preserved."
        ;;
esac

echo "[SUCCESS] AkSync has been uninstalled."
