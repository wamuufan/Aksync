//! Old versions that are kept before an upload replaces them

use super::*;
use crate::folder_settings::{FolderSettings, FolderSettingsEntry};

const DIR: &str = "Trash/_versions/custom/Work";

/// A folder whose files `a.txt` and `dir/b.txt` are in the cloud and confirmed
async fn synced(name: &str, keeps_no_dates: bool) -> CloudTest {
    let test = CloudTest::new(name).await;
    test.cloud().copies = true;
    test.cloud().keeps_no_dates = keeps_no_dates;
    std::fs::create_dir_all(test.local("dir")).unwrap();
    for name in ["a.txt", "dir/b.txt"] {
        std::fs::write(test.local(name), "first").unwrap();
    }
    test.cycle().await;
    let identity = crate::process::VAULT_IDENTITY_FILE;
    let file = format!("custom/Work/dir/{identity}");
    test.cloud().files.insert(file, (raw_size(16), 0));
    for name in ["a.txt", "dir/b.txt"] {
        store(&test, name);
    }
    test.wait();
    test.cycle().await;
    assert_eq!(test.entry("a.txt").pending, None);
    test
}

/// The version that the vault shows reaches the cloud, with its content.
fn store(test: &CloudTest, name: &str) {
    test.arrive(name);
    let content = read(test.vault(name));
    let path = format!("custom/Work/{name}");
    test.cloud().contents.insert(path, content);
}

fn edit(test: &CloudTest, name: &str, content: &str) {
    let date = current_file_state(&test.local(name)).unwrap().unwrap();
    std::fs::write(test.local(name), content).unwrap();
    set_date(&test.local(name), date.mtime_secs + 60);
}

/// The kept versions in the cloud: name without the mark, and size
fn kept(test: &CloudTest) -> Vec<(String, i64)> {
    let cloud = test.cloud();
    let versions = cloud.files.iter().filter_map(|(path, (size, _))| {
        let name = path.strip_prefix(DIR)?.trim_start_matches('/');
        let (dir, file) = split_raw_path(name);
        let (original, _) = crate::versions::parse_version_name(file)?;
        Some((join_raw_path(dir, &original), *size))
    });
    versions.collect()
}

fn details(test: &CloudTest) -> Vec<(String, Option<String>)> {
    let log = load_activity_log(&test.env.2);
    let replaced = log.into_iter().rev();
    replaced
        .filter(|e| e.kind == SyncActivityKind::ReplacedInVault)
        .map(|e| (e.rel_path, e.detail))
        .collect()
}

fn was_kept() -> Option<String> {
    Some(keep_versions::DETAIL_KEPT.to_string())
}

#[tokio::test]
async fn test_confirmed_version_is_copied_before_it_is_replaced() {
    let test = synced("versions_kept", false).await;
    edit(&test, "a.txt", "second one");
    edit(&test, "dir/b.txt", "second one");
    let asked = test.cycle().await;
    let first = raw_size("first".len() as u64);
    let expected = [
        ("a.txt".to_string(), first),
        ("dir/b.txt".to_string(), first),
    ];
    assert_eq!(kept(&test), expected);
    assert_eq!(read(test.vault("a.txt")), "second one");
    assert_eq!(
        details(&test),
        [
            ("a.txt".to_string(), was_kept()),
            ("dir/b.txt".to_string(), was_kept())
        ]
    );
    assert!(!asked.iter().any(|question| question.starts_with("delete")));

    // Only one per hour. The upload does not wait.
    store(&test, "a.txt");
    test.wait();
    test.cycle().await;
    edit(&test, "a.txt", "the third version");
    test.cycle().await;
    assert_eq!(kept(&test), expected);
    assert_eq!(read(test.vault("a.txt")), "the third version");
    assert_eq!(details(&test)[2], ("a.txt".to_string(), None));
    test.clean_up();
}

#[tokio::test]
async fn test_version_that_is_still_uploaded_is_never_kept_and_holds_nothing_up() {
    let test = synced("versions_queued", false).await;
    edit(&test, "a.txt", "second one");
    test.cycle().await;
    assert_eq!(kept(&test).len(), 1);
    // The second version is in the queue, and the cloud still has the first one. The hour is over.
    keep_versions::forget_attempts(&test.env.2);
    test.cloud().files.retain(|path, _| !path.starts_with(DIR));
    test.cloud().queue = vec!["custom/Work/a.txt"];
    edit(&test, "a.txt", "the third version");
    test.cycle().await;
    assert_eq!(kept(&test), []);
    assert_eq!(read(test.vault("a.txt")), "the third version");

    // Sent, but the cloud has not taken it over yet: the copy is the wrong version and goes away
    test.cloud().queue.clear();
    edit(&test, "a.txt", "version number four");
    let asked = test.cycle().await;
    let count = |what: &str| asked.iter().filter(|q| q.starts_with(what)).count();
    assert_eq!((count("copy"), count("delete")), (1, 1), "{asked:?}");
    assert_eq!(kept(&test), []);
    assert_eq!(read(test.vault("a.txt")), "version number four");
    assert_eq!(details(&test).last().unwrap(), &("a.txt".to_string(), None));

    // Arrived, but not confirmed yet. That is enough, because the copy itself is compared.
    store(&test, "a.txt");
    edit(&test, "a.txt", "five");
    test.cycle().await;
    let fourth = raw_size("version number four".len() as u64);
    assert_eq!(kept(&test), [("a.txt".to_string(), fourth)]);
    test.clean_up();
}

#[tokio::test]
async fn test_version_of_another_computer_is_neither_kept_nor_replaced() {
    let test = synced("versions_race", false).await;
    let date = test.entry("a.txt").vault.mtime_secs + 300;
    let theirs = "from another computer";
    // Between the question of the cycle and the copy
    let file = (raw_size(theirs.len() as u64), date);
    test.cloud().file_during_copy = Some(("custom/Work/a.txt".to_string(), file));
    edit(&test, "a.txt", "second one");
    test.cycle().await;
    assert_eq!(kept(&test), []);
    assert_eq!(read(test.vault("a.txt")), "first", "the upload has to wait");
    assert_eq!(test.cloud().files["custom/Work/a.txt"], file);
    assert_eq!(read(test.local("a.txt")), "second one");

    // As soon as the mount shows it, both versions are kept as usual
    test.show("a.txt", theirs, date);
    test.cycle().await;
    let mut contents: Vec<_> = dir_names(&test.env.0)
        .into_iter()
        .filter(|name| name.starts_with("a."))
        .map(|name| read(test.local(&name)))
        .collect();
    contents.sort();
    assert_eq!(contents, [theirs, "second one"]);
    test.clean_up();
}

#[tokio::test]
async fn test_backup_goes_on_if_versions_cannot_be_kept() {
    let test = synced("versions_broken", false).await;
    test.cloud().copy_error = "this copy is broken";
    edit(&test, "a.txt", "second one");
    for expected in ["first", "first", "second one"] {
        test.cycle().await;
        assert_eq!(read(test.vault("a.txt")), expected);
    }
    assert_eq!(details(&test), [("a.txt".to_string(), None)]);

    // A cloud that cannot copy is not asked to
    test.cloud().copy_error = "";
    test.cloud().copies = false;
    test.restart_rclone();
    edit(&test, "dir/b.txt", "second one");
    let asked = test.cycle().await;
    assert!(!asked.iter().any(|q| q.starts_with("copy")), "{asked:?}");
    assert_eq!(read(test.vault("dir/b.txt")), "second one");
    assert_eq!(kept(&test), []);
    test.clean_up();
}

#[tokio::test]
async fn test_without_dates_the_content_proves_the_version() {
    let test = synced("versions_undated", true).await;
    edit(&test, "a.txt", "SECOND");
    test.cycle().await;
    assert_eq!(kept(&test).len(), 1);

    // Same size, other content
    let path = "custom/Work/dir/b.txt".to_string();
    let (size, date) = test.cloud().files[&path];
    test.cloud().file_during_copy = Some((path.clone(), (size, date + 500)));
    test.cloud().content_during_copy = Some((path, "FIRST".to_string()));
    edit(&test, "dir/b.txt", "SECOND");
    test.cycle().await;
    assert_eq!(kept(&test).len(), 1);
    assert_eq!(read(test.vault("dir/b.txt")), "first");
    test.clean_up();
}

#[tokio::test]
async fn test_copies_that_take_too_long_do_not_stop_the_backup() {
    let test = synced("versions_slow", false).await;
    // Looks like a broken connection, but the cloud answers everything else
    test.cloud().copy_error = "context deadline exceeded";
    edit(&test, "a.txt", "second one");
    for expected in ["first", "first", "second one"] {
        let asked = test.cycle().await;
        assert_eq!(read(test.vault("a.txt")), expected);
        // The cloud may have finished the copy nevertheless
        assert!(expected != "first" || asked.iter().any(|q| q.starts_with("delete")));
    }
    test.clean_up();
}

#[tokio::test]
async fn test_long_names_with_the_same_beginning_stay_apart() {
    let test = synced("versions_long", false).await;
    let names = ["1", "2"].map(|part| format!("{}{part}.txt", "n".repeat(240)));
    for name in &names {
        std::fs::write(test.local(name), "first").unwrap();
    }
    test.cycle().await;
    for name in &names {
        store(&test, name);
    }
    test.wait();
    test.cycle().await;
    for name in &names {
        edit(&test, name, "second one");
    }
    test.cycle().await;
    let kept = kept(&test);
    assert_eq!(kept.len(), 2, "{kept:?}");
    assert_ne!(kept[0].0, kept[1].0);
    test.clean_up();
}

#[test]
fn test_trash_and_versions_have_limits_of_their_own() {
    let env = setup_test_env("versions_trash");
    let trash = env.2.join("Trash");
    let now = current_unix_secs();
    let version = |age_days: u64| {
        let name = crate::versions::version_name("a.txt", now - age_days * 86_400, "c1", 160);
        trash.join("_versions/custom/Work").join(name)
    };
    let deleted = trash.join("home/Documents/deleted.txt");
    for path in [&version(1), &version(40), &deleted] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "content").unwrap();
    }
    let stats = compute_trash_stats(&env.2).unwrap();
    assert_eq!((stats.file_count, stats.version_count), (1, 2));

    // Left behind by a crash long ago, and one that is being made now
    let copy = |hours: u64| {
        let name = crate::versions::version_name("b.txt", now - hours * 3600, "c1", 160);
        version(1).with_file_name(crate::versions::unproven_name(&name))
    };
    std::fs::write(copy(9), "content").unwrap();
    std::fs::write(copy(0), "content").unwrap();

    let policy = SyncSafetyPolicy {
        trash_retention_days: 0,
        trash_max_size_mb: 0,
        ..SyncSafetyPolicy::default()
    };
    let purged = enforce_trash_policy(&env.2, &policy, None, &|| Ok(())).unwrap();
    assert_eq!(purged, 2);
    assert!(copy(0).exists() && !copy(9).exists());
    std::fs::remove_file(copy(0)).unwrap();
    assert!(version(1).exists() && !version(40).exists() && deleted.exists());

    let removed = empty_vault_trash(&env.2, TrashPart::DeletedFiles, false).unwrap();
    assert_eq!(removed.file_count, 1);
    assert!(version(1).exists() && !deleted.exists());
    let removed = empty_vault_trash(&env.2, TrashPart::OldVersions, false).unwrap();
    assert_eq!(removed.file_count, 1);
    assert!(!version(1).exists());
    let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
}

fn own_settings(settings: FolderSettings) -> OwnSettings {
    OwnSettings::new(&[FolderSettingsEntry {
        scope: "custom".to_string(),
        folder: "Work".to_string(),
        settings,
    }])
}

#[test]
fn test_a_folder_can_have_trash_limits_of_its_own() {
    let env = setup_test_env("own_trash_limits");
    let trash = env.2.join("Trash");
    let mut index = TrashIndex::new();
    let mut trashed = |path: &str, kib: usize, age_days: u64| {
        let path = trash.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, vec![0; kib * 1024]).unwrap();
        let state = current_file_state(&path).unwrap().unwrap();
        let entry = TrashIndexEntry {
            first_seen_secs: current_unix_secs() - age_days * 86_400 - 60,
            size: state.size,
            mtime_secs: state.mtime_secs,
        };
        index.insert(trash_index_key(&trash, &path), entry);
        path
    };
    // Older than 30 days
    let old = trashed("home/Documents/old.bin", 1, 40);
    let own_old = trashed("custom/Work/old.bin", 1, 40);
    // Over the limit of the folder, whose files do not count towards the general one
    let own_large = trashed("custom/Work/sub/large.bin", 1500, 38);
    // Older than 30 days as well, but this folder has no limit of time
    let own_new = trashed("custom/Work/new.bin", 900, 35);
    let general = trashed("custom/Workshop/a.bin", 1500, 10);
    let general_new = trashed("home/Documents/b.bin", 400, 2);
    save_trash_index(&env.2, &index);

    let policy = SyncSafetyPolicy {
        trash_max_size_mb: 2,
        own: own_settings(FolderSettings {
            trash_retention_days: Some(0),
            trash_max_size_mb: Some(1),
            ..FolderSettings::default()
        }),
        ..SyncSafetyPolicy::default()
    };
    let purged = enforce_trash_policy(&env.2, &policy, None, &|| Ok(())).unwrap();
    // The size limit takes the longest-trashed files first
    assert_eq!(purged, 3);
    assert!(!old.exists() && !own_old.exists() && !own_large.exists());
    assert!(own_new.exists() && general.exists() && general_new.exists());
    let _ = std::fs::remove_dir_all(env.2.parent().unwrap());
}

#[tokio::test]
async fn test_a_cycle_uses_the_settings_of_each_folder() {
    let _lock = TEST_SYNC_MUTEX.lock().await;
    let env = setup_test_env("own_cycle");
    let base = env.2.parent().unwrap();
    let folder = |alias: &str| {
        let local = base.join(alias);
        std::fs::create_dir_all(&local).unwrap();
        for name in ["a.txt", "b.txt", ".hidden"] {
            std::fs::write(local.join(name), "content").unwrap();
        }
        CustomSyncFolder {
            alias: alias.to_string(),
            local_path: local.to_string_lossy().to_string(),
            enabled: true,
            upload_only: false,
        }
    };
    let custom = [folder("Work"), folder("Plain")];
    let policy = SyncSafetyPolicy {
        own: own_settings(FolderSettings {
            sync_hidden_files: Some(true),
            max_delete_threshold: Some(1),
            ..FolderSettings::default()
        }),
        ..SyncSafetyPolicy::default()
    };
    let status = SyncStatusBoard::default();
    let run = async || {
        execute_home_sync_inner(
            None,
            &status,
            "true",
            &env.2,
            None,
            &[],
            &custom,
            BTreeSet::new(),
            false,
            "127.0.0.1:5572",
            "mycloud",
            "test_pass",
            policy.clone(),
            deselections(),
            &NO_RCLONE,
        )
        .await
    };
    run().await.unwrap();
    let in_vault = |path: &str| env.2.join("custom").join(path).exists();
    assert!(in_vault("Work/a.txt") && in_vault("Work/.hidden"));
    assert!(in_vault("Plain/a.txt") && !in_vault("Plain/.hidden"));

    // Two deletions: too many for the one folder only
    for alias in ["Work", "Plain"] {
        for name in ["a.txt", "b.txt"] {
            std::fs::remove_file(base.join(alias).join(name)).unwrap();
        }
    }
    let error = run().await.unwrap_err();
    assert!(error.starts_with("Mass deletion blocked"), "{error}");
    assert!(in_vault("Work/a.txt") && in_vault("Work/b.txt"));
    assert!(!in_vault("Plain/a.txt") && !in_vault("Plain/b.txt"));
    let _ = std::fs::remove_dir_all(base);
}
