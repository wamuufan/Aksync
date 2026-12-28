//! Ends a real mycloud-fuse in the middle of writes.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CHUNK: usize = 300_000;

fn is_mounted(path: &Path) -> bool {
    let table = fs::read_to_string("/proc/self/mountinfo").unwrap();
    table.contains(&format!(" {} ", path.display()))
}

fn unmount(path: &Path) {
    // Usually done already
    let _ = Command::new("fusermount3")
        .args(["-u", "-z"])
        .arg(path)
        .output();
}

fn mount(raw: &Path, vault: &Path) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mycloud-fuse"))
        .arg("--raw-path")
        .arg(raw)
        .arg("--mount-path")
        .arg(vault)
        // The only way that a release build allows
        .arg("--key-stdin")
        .stdin(Stdio::piped())
        .args(["--raw-fstype-check", "false"])
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&[0xD1; 32]).unwrap();
    drop(stdin);
    let start = Instant::now();
    while !is_mounted(vault) {
        assert!(start.elapsed() < Duration::from_secs(10), "not mounted");
        std::thread::sleep(Duration::from_millis(20));
    }
    child
}

fn stop(mut child: Child, vault: &Path) -> std::process::ExitStatus {
    let pid = libc::pid_t::try_from(child.id()).unwrap();
    // SAFETY: Plain signal to our own child, which has not been reaped yet.
    unsafe { libc::kill(pid, libc::SIGTERM) };
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(start.elapsed() < Duration::from_secs(4), "still running");
        std::thread::sleep(Duration::from_millis(10));
    };
    unmount(vault);
    status
}

#[test]
fn test_files_stay_readable_after_a_stop_in_the_middle_of_writes() {
    let is_fuse_available = fs::File::open("/dev/fuse").is_ok()
        && Command::new("fusermount3")
            .arg("--version")
            .output()
            .is_ok();
    if !is_fuse_available {
        eprintln!("Skipped: FUSE is not available here");
        return;
    }
    let dir: PathBuf =
        std::env::temp_dir().join(format!("mycloud_test_stop_signal_{}", std::process::id()));
    let (raw, vault) = (dir.join("raw"), dir.join("vault"));
    fs::create_dir_all(&raw).unwrap();
    fs::create_dir_all(&vault).unwrap();

    for round in 0..3 {
        let child = mount(&raw, &vault);
        let writers: Vec<_> = (0..4)
            .map(|n| {
                let path = vault.join(format!("{round}_{n}.bin"));
                std::thread::spawn(move || {
                    let mut file = fs::File::create(path).unwrap();
                    // Until the vault is gone
                    while file.write_all(&[n; CHUNK]).is_ok() {}
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(150));
        // A process that is killed by the signal has no exit code
        assert_eq!(stop(child, &vault).code(), Some(0));
        for writer in writers {
            writer.join().unwrap();
        }
    }

    let child = mount(&raw, &vault);
    for round in 0..3 {
        for n in 0..4u8 {
            let content = fs::read(vault.join(format!("{round}_{n}.bin"))).unwrap();
            assert!(!content.is_empty());
            assert!(content.iter().all(|byte| *byte == n), "{round}_{n}");
        }
    }
    stop(child, &vault);
    let _ = fs::remove_dir_all(&dir);
}
