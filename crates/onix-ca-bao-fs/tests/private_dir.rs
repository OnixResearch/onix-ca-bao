#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use onix_ca_bao_fs::{BaoFsError, PrivateCaDir};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn fresh_test_root(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "onix-ca-bao-private-dir-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp test base");
    fs::canonicalize(&base).expect("canonicalize temp test base")
}

fn cleanup(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

#[test]
fn ensure_root_dir_enforces_0700_and_strips_inherited_setgid() {
    let base = fresh_test_root("setgid");
    let setgid_parent = base.join("parent-setgid");
    fs::create_dir(&setgid_parent).expect("mkdir parent");
    // Attempt to set setgid bit on parent; even if filesystem ignores setgid (e.g. nosuid/tmpfs),
    // the resulting PrivateCaDir MUST still be strictly 0700.
    let _ = fs::set_permissions(&setgid_parent, fs::Permissions::from_mode(0o2755));

    let store_path = setgid_parent.join("ca-store");
    let dir = PrivateCaDir::ensure_root_dir(&store_path).expect("ensure_root_dir");
    assert_eq!(dir.root(), store_path.as_path());

    let meta = fs::symlink_metadata(&store_path).expect("stat store");
    assert_eq!(
        meta.permissions().mode() & 0o7777,
        0o700,
        "PrivateCaDir must be strictly 0700 with no setgid/group/other bits"
    );

    // Re-opening existing verified 0700 directory succeeds.
    let reopened = PrivateCaDir::open_existing(&store_path).expect("open_existing");
    assert_eq!(reopened.root(), store_path.as_path());

    // Subdirectory creation also enforces exact 0700.
    let sub = dir.ensure_subdir("chunks").expect("ensure_subdir");
    let sub_meta = fs::symlink_metadata(sub.root()).expect("stat subdir");
    assert_eq!(sub_meta.permissions().mode() & 0o7777, 0o700);

    // Widening permissions causes open_existing / ensure_root_dir to fail closed.
    fs::set_permissions(&store_path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    assert!(matches!(
        PrivateCaDir::open_existing(&store_path),
        Err(BaoFsError::PermissionDenied(_))
    ));
    assert!(matches!(
        PrivateCaDir::ensure_root_dir(&store_path),
        Err(BaoFsError::PermissionDenied(_))
    ));

    // Restore 0700 before cleanup.
    let _ = fs::set_permissions(&store_path, fs::Permissions::from_mode(0o700));
    cleanup(&base);
}

#[test]
fn write_atomic_create_new_and_bounded_read_enforce_0600_and_eexist() {
    let base = fresh_test_root("io");
    let store_path = base.join("store");
    let dir = PrivateCaDir::ensure_root_dir(&store_path).expect("ensure store");

    // write_create_new succeeds once and returns AlreadyExists without overwriting on retry.
    dir.write_create_new("chunk.bin", b"original-payload")
        .expect("create_new first");
    assert!(matches!(
        dir.write_create_new("chunk.bin", b"forged-overwrite"),
        Err(BaoFsError::AlreadyExists(_))
    ));
    assert_eq!(
        dir.read_bounded("chunk.bin", 64).expect("read original"),
        b"original-payload"
    );

    // Verify exact 0600 mode on created file.
    let chunk_meta = fs::symlink_metadata(store_path.join("chunk.bin")).expect("stat chunk");
    assert_eq!(chunk_meta.permissions().mode() & 0o7777, 0o600);

    // write_atomic replaces content atomically and preserves 0600 mode.
    dir.write_atomic("pins.json", b"{\"v\":1}")
        .expect("write_atomic 1");
    dir.write_atomic("pins.json", b"{\"v\":2}")
        .expect("write_atomic 2");
    assert_eq!(
        dir.read_bounded("pins.json", 64).expect("read updated"),
        b"{\"v\":2}"
    );

    // read_bounded enforces exact byte ceiling.
    assert_eq!(
        dir.read_bounded("pins.json", 7).expect("exact limit"),
        b"{\"v\":2}"
    );
    assert!(matches!(
        dir.read_bounded("pins.json", 6),
        Err(BaoFsError::SizeExceeded { actual: 7, max: 6 })
    ));

    // Widening file permissions to 0644 fails closed on read_bounded.
    fs::set_permissions(
        store_path.join("pins.json"),
        fs::Permissions::from_mode(0o644),
    )
    .expect("chmod 0644");
    assert!(matches!(
        dir.read_bounded("pins.json", 64),
        Err(BaoFsError::PermissionDenied(_))
    ));

    // Symlink inside PrivateCaDir is refused by O_NOFOLLOW on read_bounded.
    symlink(store_path.join("chunk.bin"), store_path.join("alias.bin")).expect("symlink");
    assert!(matches!(
        dir.read_bounded("alias.bin", 64),
        Err(BaoFsError::UnsafePath(_))
    ));

    // Remove and sync work cleanly.
    dir.remove_file("chunk.bin").expect("remove chunk");
    assert!(matches!(
        dir.read_bounded("chunk.bin", 64),
        Err(BaoFsError::NotFound(_))
    ));
    dir.sync().expect("dir sync");

    cleanup(&base);
}

#[test]
fn private_lock_guard_enforces_exclusive_contention_and_0600_lockfile() {
    let base = fresh_test_root("lock");
    let store_path = base.join("store");
    let dir = PrivateCaDir::ensure_root_dir(&store_path).expect("ensure store");

    let guard = dir.lock_exclusive("pool.lock").expect("acquire lock");
    let lock_meta = fs::symlink_metadata(store_path.join("pool.lock")).expect("stat lockfile");
    assert_eq!(lock_meta.permissions().mode() & 0o7777, 0o600);

    // Second concurrent non-blocking lock attempt sees contention (`Ok(None)`).
    let contended = dir
        .try_lock_exclusive("pool.lock")
        .expect("try_lock while held");
    assert!(
        contended.is_none(),
        "expected contention while first PrivateLockGuard is held"
    );

    guard.unlock().expect("explicit unlock");

    // Once released, try_lock succeeds again.
    let reacquired = dir
        .try_lock_exclusive("pool.lock")
        .expect("try_lock after unlock");
    assert!(reacquired.is_some());
    drop(reacquired);

    // Tampered 0666 lockfile fails closed before locking.
    fs::set_permissions(
        store_path.join("pool.lock"),
        fs::Permissions::from_mode(0o666),
    )
    .expect("chmod 0666");
    assert!(matches!(
        dir.lock_exclusive("pool.lock"),
        Err(BaoFsError::PermissionDenied(_))
    ));

    cleanup(&base);
}

#[test]
fn symlinked_ancestor_rejected_by_private_ca_dir() {
    let base = fresh_test_root("ancestor");
    let real_parent = base.join("real");
    let link_parent = base.join("link");
    fs::create_dir(&real_parent).expect("mkdir real");
    symlink(&real_parent, &link_parent).expect("symlink");

    assert!(matches!(
        PrivateCaDir::ensure_root_dir(&link_parent.join("store")),
        Err(BaoFsError::UnsafePath(_))
    ));

    cleanup(&base);
}
