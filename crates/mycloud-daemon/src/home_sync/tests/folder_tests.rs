//! Folders themselves: empty ones and their deletion

use super::*;

async fn three_turns(test: &TwoComputers) {
    for _ in 0..3 {
        take_turns(test).await;
    }
}

#[tokio::test]
async fn test_folders_are_created_and_deleted_on_all_computers() {
    let test = TwoComputers::new("folders", &["full/a.txt", "full/sub/b.txt", "k.txt"]).await;
    std::fs::create_dir_all(test.a.local("empty/deep")).unwrap();
    three_turns(&test).await;
    assert!(test.b.local("empty/deep").is_dir());

    // Deleted with everything in it, while the other computer has something there that is never synced
    std::fs::remove_dir_all(test.a.local("full")).unwrap();
    std::fs::remove_dir_all(test.a.local("empty")).unwrap();
    std::fs::write(test.b.local("full/sub/.private"), "only here").unwrap();
    three_turns(&test).await;
    assert!(!test.b.local("empty").exists());
    assert!(!test.b.local("full/a.txt").exists());
    assert_eq!(read(test.b.local("full/sub/.private")), "only here");
    assert!(!test.a.local("full").exists());
    assert!(!test.in_cloud("full/a.txt").exists());

    // As soon as that is gone, the folder goes as well
    std::fs::remove_file(test.b.local("full/sub/.private")).unwrap();
    three_turns(&test).await;
    assert!(!test.b.local("full").exists());
    assert!(!test.a.local("full").exists());
    assert!(test.a.local("k.txt").exists());

    // Made again, it is a new one
    std::fs::create_dir(test.b.local("empty")).unwrap();
    three_turns(&test).await;
    assert!(test.a.local("empty").is_dir());
    test.clean_up();
}

#[tokio::test]
async fn test_file_that_is_not_synced_yet_keeps_its_deleted_folder() {
    let test = TwoComputers::new("folder_new_file", &["dir/a.txt", "k.txt"]).await;
    three_turns(&test).await;
    std::fs::remove_dir_all(test.a.local("dir")).unwrap();
    test.a.settle().await;
    let content = "written after the deletion";
    test.b.write("dir/new.txt", content);
    three_turns(&test).await;
    for computer in [&test.a, &test.b] {
        assert_eq!(read(computer.local("dir/new.txt")), content);
        assert!(!computer.local("dir/a.txt").exists());
    }
    test.clean_up();
}

#[tokio::test]
async fn test_empty_folders_from_the_time_before_are_left_alone() {
    let test = TwoComputers::new("folders_before", &["k.txt"]).await;
    // An older version left this one behind when the folder was deleted here
    let path = get_custom_manifest_path(&test.a.env.2, "Work");
    let mut manifest = load_manifest(&path);
    manifest.folders = None;
    save_manifest(&path, &manifest).unwrap();
    let vault_dir = test.a.env.2.join("custom/Work/old/deep");
    std::fs::create_dir_all(&vault_dir).unwrap();
    for _ in 0..3 {
        test.a.cycle().await;
    }
    assert!(!test.a.local("old").exists());
    assert!(vault_dir.is_dir());
    // Wanted again
    std::fs::create_dir(test.a.local("old")).unwrap();
    test.a.cycle().await;
    let known = load_manifest(&path).folders.unwrap();
    assert!(known.synced.contains("old"));
    test.clean_up();
}

#[tokio::test]
async fn test_folder_that_is_only_uploaded_loses_nothing() {
    let test = TwoComputers::new("folders_one_way", &["dir/a.txt", "k.txt"]).await;
    std::fs::create_dir(test.a.local("empty")).unwrap();
    three_turns(&test).await;
    set_upload_only(&test.a.env, true);
    std::fs::remove_dir(test.b.local("empty")).unwrap();
    std::fs::create_dir(test.b.local("of b")).unwrap();
    three_turns(&test).await;
    assert!(test.a.local("empty").is_dir());
    assert!(!test.a.local("of b").exists());
    assert!(test.b.local("empty").is_dir(), "the vault gets it back");
    test.clean_up();
}
