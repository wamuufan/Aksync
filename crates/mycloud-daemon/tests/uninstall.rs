//! Runs the uninstaller in a home directory of its own. Commands that would touch the running programs of the user
//! are replaced by ones that do nothing.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const DIRTY: &str = "{\n\t\"Size\": 5,\n\t\"Dirty\": true\n}";
const UPLOADED: &str = "{\n\t\"Size\": 5,\n\t\"Dirty\": false\n}";

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("mycloud_uninstall_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bin = dir.join("stubs");
        fs::create_dir_all(&bin).unwrap();
        // `pgrep` finds nothing
        for (command, code) in [("pkill", 1), ("pgrep", 1), ("fusermount3", 0)] {
            let path = bin.join(command);
            fs::write(&path, format!("#!/bin/sh\nexit {code}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let home = Self(dir);
        home.write(".config/mycloud/config.toml", "key");
        home.write(".local/share/mycloud/sync_state/a.json", "{}");
        home.write(".cache/mycloud/mycloud.lock", "");
        home
    }

    fn path(&self, path: &str) -> PathBuf {
        self.0.join(path)
    }

    fn write(&self, path: &str, content: &str) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    /// Adds a cache with one file.
    fn add_cache(&self, name: &str, notes: &str) {
        self.write(&format!(".cache/mycloud/{name}/vfsMeta/cloud/f.txt"), notes);
        self.write(&format!(".cache/mycloud/{name}/vfs/cloud/f.txt"), "hello");
    }

    /// Runs the uninstaller and returns what it says.
    fn uninstall(&self, answer: &str) -> String {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/uninstall.sh");
        let answer_file = self.path("answer");
        fs::write(&answer_file, format!("{answer}\n")).unwrap();
        let output = Command::new("bash")
            .arg(script)
            .env_clear()
            .env("HOME", &self.0)
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.path("stubs").display()),
            )
            .stdin(Stdio::from(fs::File::open(answer_file).unwrap()))
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(output.status.success(), "{text}");
        text
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn test_caches_without_pending_uploads_are_deleted() {
    let home = Home::new("clean");
    home.add_cache("rclone_webdav_gdrive", UPLOADED);
    let text = home.uninstall("y");
    for path in [
        ".cache/mycloud",
        ".config/mycloud",
        ".local/share/mycloud/sync_state",
    ] {
        assert!(!home.path(path).exists(), "{path}: {text}");
    }
}

#[test]
fn test_files_of_the_cloud_drive_that_are_not_uploaded_are_kept() {
    let home = Home::new("drive");
    home.add_cache("rclone_webdav_gdrive", DIRTY);
    home.add_cache("rclone_webdav_gdrive_old", UPLOADED);
    let text = home.uninstall("y");
    let kept = home.path(".cache/mycloud/rclone_webdav_gdrive");
    assert!(text.contains(kept.to_str().unwrap()), "{text}");
    assert!(text.contains("not uploaded"), "{text}");
    let file = fs::read_to_string(kept.join("vfs/cloud/f.txt")).unwrap();
    assert_eq!(file, "hello");
    let left: Vec<_> = fs::read_dir(home.path(".cache/mycloud")).unwrap().collect();
    assert_eq!(left.len(), 1);
    assert!(!home.path(".config/mycloud").exists());
}

#[test]
fn test_key_is_kept_with_encrypted_files_that_are_not_uploaded() {
    let home = Home::new("vault");
    home.add_cache("rclone_vault_abc", DIRTY);
    let text = home.uninstall("yes");
    assert!(home
        .path(".cache/mycloud/rclone_vault_abc/vfs/cloud/f.txt")
        .exists());
    assert!(home.path(".config/mycloud/config.toml").exists(), "{text}");
    assert!(!home.path(".local/share/mycloud/sync_state").exists());
}

/// Adds a file to the cache that rclone uses by default, which is that of the vault, too.
fn add_to_rclone_cache(home: &Home, name: &str, notes: &str) {
    home.write(&format!(".cache/rclone/vfsMeta/cloud/Vault/{name}"), notes);
    home.write(&format!(".cache/rclone/vfs/cloud/Vault/{name}"), "hello");
}

#[test]
fn test_key_is_kept_while_vault_files_wait_in_the_default_cache_of_rclone() {
    for (case, name) in [
        ("short", "UZNS3XM2".repeat(10)),
        ("long", format!("AKS_LN_{}", "A7".repeat(26))),
    ] {
        let home = Home::new(&format!("default_{case}"));
        add_to_rclone_cache(&home, &name, DIRTY);
        let text = home.uninstall("y");
        assert!(text.contains(".cache/rclone"), "{text}");
        assert!(home.path(".config/mycloud/config.toml").exists(), "{text}");
        assert!(!home.path(".cache/mycloud/mycloud.lock").exists());
    }
}

#[test]
fn test_other_files_in_the_default_cache_of_rclone_do_not_matter() {
    let home = Home::new("foreign");
    add_to_rclone_cache(&home, &"UZNS3XM2".repeat(10), UPLOADED);
    add_to_rclone_cache(&home, "film.mkv", DIRTY);
    let text = home.uninstall("y");
    assert!(!home.path(".config/mycloud").exists(), "{text}");
    assert!(home.path(".cache/rclone/vfs/cloud/Vault/film.mkv").exists());
}

#[test]
fn test_nothing_is_deleted_without_a_yes() {
    let home = Home::new("no");
    home.add_cache("rclone_webdav_gdrive", UPLOADED);
    home.uninstall("n");
    assert!(home.path(".config/mycloud/config.toml").exists());
    assert!(home.path(".cache/mycloud/rclone_webdav_gdrive").exists());
}
