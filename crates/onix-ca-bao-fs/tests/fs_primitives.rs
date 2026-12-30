use std::collections::BTreeSet;
use std::path::Path;

use onix_ca_bao_core::{EnvelopeSalt, MAX_SANE_UNIX_EPOCH_SECS};
use onix_ca_bao_fs::{
    check_ancestors_no_symlinks, generate_envelope_salt, is_clean_absolute_path,
    validate_plain_filename, AuthoritativeUtcClock, BaoFsError,
};

#[test]
fn authoritative_utc_clock_returns_sane_host_time() {
    let clock = AuthoritativeUtcClock::now().expect("host clock within sane UTC range");
    let secs = clock.as_epoch_secs();
    assert!(
        secs > 1_700_000_000,
        "expected modern UTC epoch, got {secs}"
    );
    assert!(secs <= MAX_SANE_UNIX_EPOCH_SECS);
}

#[test]
fn generate_envelope_salt_produces_unique_256bit_salts() {
    let mut seen = BTreeSet::new();
    for _ in 0..64 {
        let salt = generate_envelope_salt().expect("OS CSPRNG salt");
        let hex = salt.to_hex();
        let parsed = EnvelopeSalt::from_hex(&hex).expect("hex roundtrip");
        assert_eq!(parsed, salt);
        assert!(seen.insert(hex), "CSPRNG produced duplicate 256-bit salt");
    }
}

#[test]
fn plain_filename_and_clean_path_hygiene() {
    validate_plain_filename("manifest.json").expect("plain filename");
    validate_plain_filename("abc123.bin").expect("plain bin");

    for bad in ["", ".", "..", "a/b", "a\\b", "foo\0bar", "bad\nname"] {
        assert!(
            matches!(validate_plain_filename(bad), Err(BaoFsError::UnsafePath(_))),
            "expected unsafe filename rejection for {bad:?}"
        );
    }

    assert!(is_clean_absolute_path(Path::new("/tmp/ca-store")));
    assert!(!is_clean_absolute_path(Path::new("relative/path")));
    assert!(!is_clean_absolute_path(Path::new("/tmp/../etc")));
    assert!(!is_clean_absolute_path(Path::new("/tmp/./store")));
    assert!(!is_clean_absolute_path(Path::new("/tmp//store")));
    assert!(!is_clean_absolute_path(Path::new("/tmp/bad\npath")));
}

#[cfg(unix)]
#[test]
fn check_ancestors_no_symlinks_rejects_symlink_traversal() {
    use std::fs;
    use std::os::unix::fs::symlink;

    let base = std::env::temp_dir().join(format!(
        "onix-ca-bao-fs-symlink-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let real_dir = base.join("real");
    let link_dir = base.join("link");
    fs::create_dir_all(&real_dir).expect("create real dir");
    symlink(&real_dir, &link_dir).expect("create symlink");

    // Canonicalize base in case temp_dir itself traverses a symlink on some OSes.
    let canonical_real = fs::canonicalize(&real_dir).expect("canonicalize real");
    check_ancestors_no_symlinks(&canonical_real, true).expect("real dir passes");

    let canonical_base = fs::canonicalize(&base).expect("canonicalize base");
    let through_link = canonical_base.join("link").join("child");
    assert!(matches!(
        check_ancestors_no_symlinks(&through_link, false),
        Err(BaoFsError::UnsafePath(_))
    ));

    let _ = fs::remove_dir_all(&base);
}
