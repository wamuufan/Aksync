# Installation (`INSTALLATION.md`)

## 1. Runtime Dependencies

AkSync requires the following runtime packages on your system:
- `rclone` 1.68 or newer (`rclone version`). Some distributions ship an older one, for example Ubuntu 24.04; get a current package from [rclone.org](https://rclone.org/downloads/) there.
- `fuse3`
- `libwebkit2gtk-4_1-0`
- `libayatana-appindicator3-1`

### openSUSE Tumbleweed
```bash
sudo zypper install -y rclone fuse3 libwebkit2gtk-4_1-0 libayatana-appindicator3-1
```

No system configuration is needed. In particular, `user_allow_other` in `/etc/fuse.conf`, which earlier versions asked for, can stay off: the vault is mounted for your own user only.

---

## A. Prebuilt Release Package

### 1. Quick Installation
1. Download `aksync-linux-x86_64.tar.gz` from the [GitHub Releases](../../releases) page.
2. Extract the archive, enter the directory, and run `install.sh`:

```bash
tar -xzvf aksync-linux-x86_64.tar.gz
cd aksync-linux-x86_64
chmod +x install.sh
./install.sh
```

---

## B. Build from Source

### 1. Build Dependencies

Install the native build dependencies and `rustup` on **openSUSE Tumbleweed**:
```bash
sudo zypper install -y \
  gcc gcc-c++ make pkg-config curl git \
  fuse3-devel fuse3 rclone libopenssl-devel \
  gtk3-devel 'pkgconfig(webkit2gtk-4.1)' libayatana-appindicator3-devel librsvg-devel \
  rustup
```

`pkgconfig(webkit2gtk-4.1)` selects the package that provides WebKitGTK 4.1, whatever its current name is.

Initialize the Rust toolchain, add the WebAssembly target, and install `trunk`:
```bash
rustup default stable
rustup target add wasm32-unknown-unknown
cargo install --locked trunk
```

### 2. Compilation

Clone the repository and run the build script (which compiles the binaries and generates `aksync-linux-x86_64.tar.gz`):
```bash
git clone https://github.com/wamuufan/Aksync.git
cd Aksync
chmod +x scripts/build.sh
./scripts/build.sh
```

### 3. Extract and Install the Built Package

Extract the generated `aksync-linux-x86_64.tar.gz` archive to `/tmp` and run the installer:
```bash
mkdir -p /tmp/aksync-install
tar -xzvf aksync-linux-x86_64.tar.gz -C /tmp/aksync-install
cd /tmp/aksync-install/aksync-linux-x86_64
./install.sh
```

`install.sh` closes a running AkSync before updating it.

---

## Building and Releasing with GitHub Actions

The *Build and Release* workflow never publishes anything on its own:

- **Test build:** every push to `main` builds and tests the project. The package is attached to that run on the *Actions* page for 14 days; no release is created.
- **Release:**
  1. Raise the first number of `version` in the root `Cargo.toml` (`7.0.0` -> `8.0.0`), run `cargo check` so that `Cargo.lock` follows, then commit and push.
  2. *Actions* -> *Build and Release* -> *Run workflow*, tick **Create a draft release**.
  3. Open the draft on the *Releases* page, edit the notes, and press **Publish release**.

The draft is visible only to you, and the tag (`v8`) is created when you publish. Running step 2 again before publishing replaces the files and keeps your edited notes. The workflow stops if the version is already published.

---

## Launch & Uninstall

- **Launch:** Open **AkSync** from your Application Menu or run `aksync` in the terminal.
- **Uninstall:**
  ```bash
  ~/.local/bin/Aksync/uninstall.sh
  ```
  It asks before deleting your local configuration. That file holds the key your password opens: once it is gone, only the Recovery Key opens the vault.
