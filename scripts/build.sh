#!/usr/bin/env bash
# ==============================================================================
# MyCloud: Pure Native Production Build Script
# ==============================================================================
set -euo pipefail

export PATH="${HOME}/.cargo/bin:${HOME}/.local/bin:${PATH}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cleanup() {
    rm -rf "${ROOT_DIR:?}/target/dist-pkg"
}
trap cleanup EXIT

# ANSI Colors
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

# ------------------------------------------------------------------------------
# 1. Compile Leptos WASM Frontend via Trunk
# ------------------------------------------------------------------------------
log_info "Step 1/3: Compiling Leptos WASM frontend via Trunk..."
cd "${ROOT_DIR}/crates/mycloud-gui"
trunk build --config Trunk.toml --release

# ------------------------------------------------------------------------------
# 2. Compile Workspace & Native GUI Binary
# ------------------------------------------------------------------------------
log_info "Step 2/3: Compiling workspace and Native Desktop GUI binaries..."
cd "${ROOT_DIR}"
# Trunk has built the frontend already; as a Linux binary it would be useless
cargo build --workspace --exclude mycloud-gui-frontend --release --locked

# ------------------------------------------------------------------------------
# 3. Package Standalone Release Archive (aksync-linux-x86_64.tar.gz)
# ------------------------------------------------------------------------------
log_info "Step 3/3: Packaging standalone release archive (aksync-linux-x86_64.tar.gz)..."
PKG_NAME="aksync-linux-x86_64"
PKG_STAGE="${ROOT_DIR:?}/target/dist-pkg/${PKG_NAME}"
rm -rf "${ROOT_DIR:?}/target/dist-pkg"
mkdir -p "${PKG_STAGE}/Aksync-bin"

cp "${ROOT_DIR}/target/release/mycloud-daemon" "${PKG_STAGE}/Aksync-bin/"
cp "${ROOT_DIR}/target/release/mycloud-fuse"   "${PKG_STAGE}/Aksync-bin/"
cp "${ROOT_DIR}/target/release/mycloud-gui"    "${PKG_STAGE}/Aksync-bin/"
cp "${ROOT_DIR}/scripts/aksync-launch.sh"      "${PKG_STAGE}/Aksync-bin/"
cp "${ROOT_DIR}/scripts/uninstall.sh"          "${PKG_STAGE}/Aksync-bin/"
cp "${ROOT_DIR}/scripts/install.sh"            "${PKG_STAGE}/install.sh"
chmod 755 "${PKG_STAGE}/install.sh" "${PKG_STAGE}/Aksync-bin/"*

for doc in LICENSE README.md INSTALLATION.md; do
    if [ -f "${ROOT_DIR}/${doc}" ]; then
        cp "${ROOT_DIR}/${doc}" "${PKG_STAGE}/"
    fi
done

tar -czf "${ROOT_DIR}/${PKG_NAME}.tar.gz" -C "${ROOT_DIR}/target/dist-pkg" "${PKG_NAME}"
# Relative name (we are in ROOT_DIR), so that `sha256sum -c` works wherever the files are downloaded to
sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256"
rm -rf "${ROOT_DIR:?}/target/dist-pkg"

log_success "Build and packaging complete!"
log_info "  - Daemon:  ${ROOT_DIR}/target/release/mycloud-daemon"
log_info "  - FUSE:    ${ROOT_DIR}/target/release/mycloud-fuse"
log_info "  - GUI:     ${ROOT_DIR}/target/release/mycloud-gui"
log_info "  - Archive: ${ROOT_DIR}/${PKG_NAME}.tar.gz"
log_info "  - SHA256:  ${ROOT_DIR}/${PKG_NAME}.tar.gz.sha256"
