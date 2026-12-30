# AkSync

**Zero-Knowledge, End-to-End Encrypted Cloud Drive & Two-Tier Virtual Filesystem (VFS) for Linux**

[![License: BSD-2-Clause](https://img.shields.io/badge/License-BSD--2--Clause-blue.svg)](./LICENSE)
[![Language: Pure Rust](https://img.shields.io/badge/Language-100%25%20Rust-orange.svg)](https://www.rust-lang.org/)
[![Cryptography: XChaCha20-Poly1305](https://img.shields.io/badge/AEAD-XChaCha20--Poly1305%20%2B%20Argon2id-success.svg)](#3-cryptographic-architecture-format-v3--aks3)
[![Desktop: KDE Plasma & GNOME](https://img.shields.io/badge/Linux-KDE%20Plasma%20%7C%20GNOME-informational.svg)](#4-desktop-environment-aware-native-ui-kde-breeze--gnome-adwaita)

**AkSync** is a **100% pure Rust** zero-knowledge, end-to-end encrypted (E2EE) cloud filesystem and desktop orchestration suite for Linux. It layers a high-concurrency cryptographic FUSE filesystem (`mycloud-fuse`) directly on top of an isolated `rclone` VFS transport layer, providing transparent POSIX file access over Google Drive, OneDrive, Dropbox, S3, WebDAV, or any remote already set up in `rclone`, without ever exposing plaintext data, filenames, or cryptographic keys to the cloud provider or the underlying transport process.

From the kernel-facing FUSE driver (`mycloud-fuse`) and self-healing orchestration daemon (`mycloud-daemon`) to the WebAssembly reactive desktop frontend (`Leptos` + `Tauri`), the entire codebase contains **zero lines of JavaScript and no `node_modules`**.

---

## Table of Contents
1. [Architectural Overview: The Two-Tier VFS Pipeline](#1-architectural-overview-the-two-tier-vfs-pipeline)
2. [Systems Engineering: How AkSync Orchestrates the Underlying Stack](#2-systems-engineering-how-aksync-orchestrates-the-underlying-stack)
3. [Cryptographic Architecture (Format v3 / `AKS3`)](#3-cryptographic-architecture-format-v3--aks3)
4. [Desktop-Environment-Aware Native UI (KDE Breeze & GNOME Adwaita)](#4-desktop-environment-aware-native-ui-kde-breeze--gnome-adwaita)
5. [Installation & Building from Source](#5-installation--building-from-source)
6. [Repository Layout](#6-repository-layout)
7. [License & Legal Notice](#7-license--legal-notice)

---

## 1. Architectural Overview: The Two-Tier VFS Pipeline

AkSync deliberately avoids reinventing cloud storage REST API clients. Cloud provider rate-limiting, exponential pacing, chunked multipart uploads, connection pooling, and sparse VFS caching are already solved at production scale by **`rclone`**.

Instead, AkSync treats `rclone` strictly as an **untrusted ciphertext transport layer** and mounts its own multi-threaded cryptographic FUSE engine (**`mycloud-fuse`**) on top of it:

```text
[User Applications / KDE Dolphin / GNOME Files / LibreOffice]
       │
       │ (1. Plaintext POSIX VFS syscalls: open, read, pwrite, rename, symlink, statfs)
       ▼
~/.local/share/mycloud/vault          ◄── [mycloud-fuse] (Rust `fuser` + `/dev/fuse`)
       │
       │ (2. On-the-fly 64 KiB AEAD chunking + Base32 filename encryption + .aksync_diriv)
       ▼
$XDG_RUNTIME_DIR/mycloud/raw_vault    ◄── [rclone mount] (VFS Cache Mode: writes)
       │
       │ (3. Observes ONLY opaque AKS3 ciphertext blocks & Base32 names; syncs to cloud)
       ▼
[Cloud provider of your choice (`Aksync/<Vault_Name>` remote vault)]
```

### Why This Separation of Concerns Matters
- **Strict Zero-Knowledge Boundary:** `rclone` never possesses your master passphrase, Key Encryption Key (`KEK`), Data Master Key (`DMK`), or plaintext files. The lower mount point at `$XDG_RUNTIME_DIR/mycloud/raw_vault` (backed by RAM-resident `tmpfs`) exposes exclusively authenticated `AKS3` ciphertext frames and Base32-encoded encrypted filenames.
- **Transparent POSIX Semantics:** When an application writes to `~/.local/share/mycloud/vault`, the Linux kernel routes the request through `/dev/fuse` to `mycloud-fuse`. The FUSE worker pool encrypts the stream into 64 KiB authenticated chunks in memory and commits them to `raw_vault`, where `rclone`'s write-back VFS cache (`--vfs-cache-mode writes`) asynchronously flushes the ciphertext to the cloud.

---

## 2. Systems Engineering: How AkSync Orchestrates the Underlying Stack

Naive wrapper utilities spawn background processes blindly (`Command::new("rclone").spawn()`) and inevitably lock up the Linux desktop when network latency spikes or a mount drops. AkSync enforces five kernel- and OS-level invariants across its sub-processes:

### A. Two-Phase Mount Verification (`/proc/self/mountinfo` + RC Handshake + `FUSE_SUPER_MAGIC`)
If `mycloud-fuse` were mounted before `rclone` finished establishing the remote VFS mount, encrypted writes would silently fall through onto the local underlying directory rather than the cloud transport.
- [`crates/mycloud-daemon/src/process.rs`](crates/mycloud-daemon/src/process.rs) (`wait_for_mount`, `wait_rclone_rc_ready`) prevents split-brain mounts via a three-stage verification gate:
  1. **Kernel Mount Table Inspection:** Parses `/proc/self/mountinfo` (`is_mountpoint_ready`), handling octal escape sequences (such as `\040` for spaces), to confirm the kernel has registered `raw_vault` as an active `fuse.rclone` mount.
  2. **Authenticated RC Readiness Probe:** Then polls `rclone`'s loopback Remote Control HTTP API (`127.0.0.1:5572`) using ephemeral `Basic Auth` credentials until `core/version` answers successfully.
  3. **Superblock Magic Verification:** Inside [`crates/mycloud-fuse/src/main.rs`](crates/mycloud-fuse/src/main.rs), `mycloud-fuse` issues `libc::statfs` against the backing store and verifies `f_type == FUSE_SUPER_MAGIC (0x65735546)` before serving I/O.

### B. Desktop Freeze Prevention (`WorkerPool` + `RawMountHealth` Mount Probe + Dolphin Rules)
Network-backed FUSE filesystems are notorious on Linux for freezing file managers (`D` state / uninterruptible sleep) when upstream connections stall or when desktop indexers aggressively generate thumbnails.
1. **8-Thread Bounded Worker Pool & Timeout Scheduler (`mycloud-fuse`):** Incoming kernel FUSE requests are dispatched via `crossbeam-channel` across an 8-thread `WorkerPool`. A dedicated `TimeoutScheduler` tracks every in-flight operation; if the backing store stalls beyond the configured deadline (60s by default), an atomic `ReplyGuard` immediately returns `EIO` to the kernel, guaranteeing that every FUSE request is answered exactly once and preventing desktop hangs.
2. **Mount Health Check (`RawMountHealth`):** A background probe checks the underlying `rclone` mount every 2 seconds. While it is disconnected or not responding, requests get an immediate `EIO` instead of queueing doomed disk operations.
3. **KDE Dolphin Thumbnail & Indexer Throttling:** `apply_folder_freeze_prevention_rules` injects `.directory` (`PreviewsShown=false`) and `.nomedia` metadata into the mounted vault so KDE `kio-extras` / `thumbnail.so` workers do not saturate cloud bandwidth attempting to preview gigabytes of encrypted media.
4. **Self-Healing Process Supervisor:** `mycloud-daemon` continuously monitors child PIDs and mount health, automatically respawning crashed `rclone` or `mycloud-fuse` instances using bounded exponential backoff (`2s -> 4s -> 8s ... max 60s`).

### C. Zero-Leak Key Transport & Process Hardening (`--key-stdin` + `mlock` + `PR_SET_DUMPABLE`)
Passing cryptographic keys via CLI arguments (`--key-hex`) or environment variables exposes secrets to any local unprivileged process reading `/proc/<PID>/cmdline` or `/proc/<PID>/environ`.
- **Anonymous Pipe Key Handoff:** `spawn_fuse` launches `mycloud-fuse` strictly with `--key-stdin`, writing the 32-byte Data Master Key across an anonymous kernel pipe (`Stdio::piped()`) and immediately closing the descriptor.
- **Kernel Memory Locking & Dump Protection:** Upon startup, both `mycloud-daemon` and `mycloud-fuse` invoke:
  - `libc::prctl(libc::PR_SET_DUMPABLE, 0)` to disable core dumps and block unprivileged `ptrace` attachment.
  - `libc::mlock()` to pin key material pages in physical RAM (`VmLck` in `/proc/<PID>/status`), preventing the kernel from paging sensitive keys out to unencrypted disk swap.
  - Automatic memory scrubbing via `zeroize::Zeroizing<[u8; 32]>` whenever the vault is locked (`LockVault`) or the daemon terminates.

### D. Native KDE Plasma & GNOME Integration (`KWallet` + `user-places.xbel` + Live Theme Sync)
- **Loopback WebDAV (off by default):** Enable *Show in file manager* in Settings to expose the cloud drive and the decrypted vault as local network places. Both servers listen on `127.0.0.1` only and are protected by a random URL path, so Dolphin never asks for a password. Setting `MYCLOUD_WEBDAV_PASS` switches to Basic Auth with a `0600` `.htpasswd` file; `read_kwallet_webdav_password` then takes over a password that Dolphin saved in KWallet. For large copies, a synced folder is more reliable.
- **Dolphin Places Integration:** While *Show in file manager* is enabled, `update_kde_places` dynamically registers the cloud drive and mounted vault in `~/.local/share/user-places.xbel` with native `folder-cloud` iconography, and removes them when switched off or when the daemon stops. If the cloud drive WebDAV upload cache still has pending uploads when switched off, that server stays running without a bookmark until they finish.
- **Look of the desktop:** The window takes its colors, fonts and font size from Plasma (`kdeglobals`, the color scheme, or the settings portal) or from GNOME and other GTK desktops (the user's `gtk.css`, the theme, accent color and dark style), and follows changes while it is open. Light, dark, own colors and the size can be chosen in the settings.

### E. Two-Way Encrypted Folder Sync (`home_sync.rs`)
Select standard folders (`Documents`, `Desktop`, `Pictures`, ...) or add any other folder, and AkSync backs them up to the vault, or keeps both sides identical in both directions, every 30 seconds.
- **Where files go:** Standard folders are found through `~/.config/user-dirs.dirs`, so localized names work, and are stored under `home/` in the vault; added folders go under `custom/<alias>`. Everything is written through the mounted vault, so it is encrypted before it reaches the cloud cache.
- **Conflicts:** If a file changed on both sides, both versions are kept; one of them is renamed to `name.sync-conflict-<timestamp>.ext`. For files of 50 MiB or more, the vault version goes to the vault's `Trash` instead, so large files are not duplicated.
- **Deletions are recoverable:** A file deleted on the computer moves to `Trash` in the vault, where it is kept for 30 days by default. A file deleted in the vault moves to the desktop trash. If the other copy was edited in the meantime, the edit wins.
- **Old versions:** Before a newer version of a file is uploaded, the previous one is copied inside the cloud to `Trash/_versions` in the vault and compared with the version this computer knows; a copy that does not match is removed again. By default versions are kept for 30 days and up to 5 GB in total, at most 10 per file and one per hour, for files up to 500 MB. This needs a cloud that can copy files by itself.
- **Folders:** Empty folders are synced, and a deleted folder disappears on all computers. A folder is only removed when it is completely empty: if a hidden, unreadable or not yet synced file is in it, it stays.
- **Renaming is quick:** A folder renamed on the computer is renamed in the vault in one step instead of being uploaded again, if the cloud supports it.
- **Mass-deletion guard:** If a sync would delete more files than the limit (100 by default), it stops and notifies you.
- **Unreadable is not deleted:** A file or folder that cannot be read, for example during a network problem, is never treated as deleted; it is tried again in the next cycle.
- **Another vault is not a deletion:** The sync state belongs to one vault. After switching to another account or vault, both sides are merged and nothing is deleted.
- **Upload-only mode:** Each synced home or custom folder can be switched from two-way sync to **Upload only**. Files in an upload-only folder are backed up to the vault, and AkSync never modifies, replaces, or deletes them on the computer; changes made on other computers are not applied locally, and local deletions move to the vault's `Trash`.
- **Log file:** Warnings and errors of all AkSync programs are written to `~/.local/state/aksync/aksync.log`, which only you can read. It names files but never shows their content, and is set aside as `aksync.log.1` when it reaches 2 MB.
- **Activity page:** Shows every upload and download that is running or waiting, also of files put directly into the vault, and separate histories of uploads, downloads, and deleted or changed files. An upload enters the history only after the cloud has confirmed it.
- **Settings of single folders:** Each synced folder can have its own choice for hidden files, the deletion limit, the time and size limits of the Trash, and old versions. What is left empty follows the general settings. The files of a folder with its own size limit do not count towards the general one.
- **Direction of new folders:** A newly added folder starts as **Upload only**; the default can be changed in the settings. If the vault already has files of new folders, AkSync asks once whether they should be downloaded here, too. Folders that are already set up keep their direction.

---

## 3. Cryptographic Architecture (Format v3 / `AKS3`)

The cryptographic engine ([`crates/mycloud-crypto`](crates/mycloud-crypto)) implements an authenticated, misuse-resistant AEAD construction:

| Layer | Primitive / Construction | Specification |
| :--- | :--- | :--- |
| **Key Derivation (KDF)** | `Argon2id` | Derives a 256-bit Key Encryption Key (`KEK`) from the user's master passphrase and a 128-bit random salt. |
| **Envelope Encryption (DEK/KEK)** | `XChaCha20-Poly1305` | A randomly generated 256-bit Data Master Key (`DMK`) is wrapped (`wrapped_dmk`) under both the passphrase-derived `KEK` and a 52-character Base32 **Recovery Key**. Enables **instant (~0.01s) passphrase rotation** without re-encrypting stored files. |
| **Subkey Domain Separation** | `BLAKE2b-MAC-512` | Derives six independent 256-bit subkeys from the `DMK`: `k_data` (chunk payload), `k_hdr` (header authentication), `k_name` (filenames), `k_name_mac` (deterministic filename MAC / SIV authentication), `k_canary` (vault verification token), and `k_dir_id` (`DirIV` of new folders). |
| **Authenticated File Header (64 B)** | `AKS3` + `BLAKE2b-256` | `Magic ("AKS3", 4 B)` + `Version (0x03, 1 B)` + `Flags (3 B)` + `Random FileID (24 B)` + `Keyed BLAKE2b-256 MAC (32 B)`. Verified in constant time. |
| **Chunk AEAD (64 KiB Plaintext)** | `XChaCha20-Poly1305` | Each 64 KiB chunk is encrypted with a fresh 24-byte `OsRng` nonce and a 16-byte Poly1305 authentication tag (`65,576 B` on disk). Partial writes (*Read-Modify-Write*) always regenerate a fresh random chunk nonce. |
| **Contextual AAD (33 B)** | Per-Chunk Binding | Every chunk's Poly1305 tag authenticates `file_id (24 B) \|\| LE64(chunk_index) (8 B) \|\| is_last (1 B)`. Defeats in-file block reordering, cross-file chunk splicing, and truncation attacks, returning `libc::EIO` on any mismatch. |
| **Directory-Bound Filenames** | `DirIV` + `Base32` | Each directory contains an authenticated `.aksync_diriv` storing a 24-byte `dir_id`. It is random for the vault root; for new folders it is derived with `k_dir_id` from the parent's `dir_id` and the folder name, so two computers that create the same folder at the same time agree on it. Filenames are encrypted with `k_name` using `dir_id` as AAD, enabling `O(1)` atomic directory renames. Filenames exceeding 119 bytes (up to POSIX `255 B`) use `AKS_LN_<hash>` + `.name` sidecars. |

### Passphrase and Recovery Key
- **Passphrase:** Opens the vault on a computer where it is already set up. The salt and the passphrase-wrapped key are stored only in the local `config.toml`, never in the cloud, so someone with access to your cloud account cannot try to guess your passphrase.
- **Recovery Key:** Opens the vault on a new computer, or if `config.toml` is lost. The cloud holds only the copy of the key wrapped with this 260-bit random key (`.aksync_vault.json`).
- **Optional automatic unlock (off by default):** You can let AkSync open the vault when the daemon starts by storing a random 32-byte device key in the desktop's Secret Service key store (KWallet/`ksecretd`, GNOME Keyring) over a Diffie-Hellman encrypted D-Bus session and saving the DMK wrapped with that device key (`wrapped_dmk_device`) in `config.toml`. Neither part alone can open the vault, and the passphrase is never stored. Trade-off: anyone who can use your unlocked desktop session can open the vault without typing the passphrase. After locking the vault manually, it stays locked until you type the passphrase or restart AkSync. Switching providers or vaults, recovering another vault, or creating a new vault removes both parts; changing the passphrase keeps it.

> **Keep the Recovery Key somewhere safe outside this computer.** If you lose both it and `config.toml`, nobody can open the vault again, even with the correct passphrase.

---

## 4. Desktop-Environment-Aware Native UI (KDE Breeze & GNOME Adwaita)

AkSync features a clean, edge-to-edge split-view native utility interface that adapts to the active Linux desktop environment:
- **KDE Plasma (`.de-kde`):** Crisp `4px` widget radii, `1px` bordered Breeze buttons, left-accented navigation indicators, and native `kdeglobals` color synchronization.
- **GNOME / GTK (`.de-gnome`):** `6px`/`8px` Libadwaita widget radii, flat filled button styling, and pill-shaped sidebar navigation items.
- **Live Interface Scaling:** Follows the size of the desktop by default, and can be set to `90%`, `110%`, `125%`, or `150%` of it via the Settings tab or `Ctrl + +`, `Ctrl + -`, and `Ctrl + 0` keyboard shortcuts.

---

## 5. Installation & Building from Source

- 📦 **[Installation & Build Guide (`INSTALLATION.md`)](./INSTALLATION.md)** — Complete instructions for installing prebuilt release archives and building from source.
- 🚀 **[Building and Releasing with GitHub Actions](./INSTALLATION.md#building-and-releasing-with-github-actions)** — How test builds and releases are made.

```bash
# One-step production release build:
./scripts/build.sh
```

---

## 6. Repository Layout

```text
AkSync/
├── .github/workflows/
│   ├── ci.yml                 # Format, lint and tests on every push
│   └── release.yml            # Package and release, started by hand
├── crates/
│   ├── mycloud-crypto/        # Format v3 (AKS3) XChaCha20-Poly1305, Argon2id, DirIV, DEK/KEK envelope encryption
│   ├── mycloud-fuse/          # Multi-threaded FUSE (/dev/fuse) cryptographic filesystem driver
│   ├── mycloud-daemon/        # Background orchestrator, Unix IPC server, rclone/WebDAV/KWallet/HomeSync supervisor
│   ├── mycloud-theme/         # Colors and fonts of the desktop, shared by the native shell and the interface
│   └── mycloud-gui/           # Leptos (WASM) reactive frontend + src-tauri/ native desktop & system tray shell
├── scripts/
│   ├── build.sh               # Automated production build script (Trunk WASM + Cargo workspace release)
│   ├── install.sh             # Distribution package installer (openSUSE Tumbleweed dep setup & user install)
│   ├── aksync-launch.sh       # Unified launcher wrapper (starts daemon + GUI, cleans up on exit)
│   ├── run.sh                 # Local development run
│   ├── audit.sh               # Formatting, lint and test checks
│   ├── clean.sh               # Removes build output
│   └── uninstall.sh           # Clean uninstaller script
├── optimizations.toml         # Compile-time embedded rclone VFS, caching, and network tuning parameters
├── INSTALLATION.md            # Installation and source build instructions
└── LICENSE                    # BSD 2-Clause Simplified License
```

---

## 7. License & Legal Notice

Distributed under the **[BSD 2-Clause "Simplified" License](./LICENSE)**.
- All Rust crate dependencies (`chacha20poly1305`, `argon2`, `blake2`, `fuser`, `tokio`, `tauri`, `leptos`) are licensed under permissive open-source licenses (`MIT`, `Apache-2.0`, `BSD`).
- External system utilities (`rclone` and `fusermount3`) are invoked strictly as separate user-space OS processes via standard CLI/IPC interfaces without static linking.
