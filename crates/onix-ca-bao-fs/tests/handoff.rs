use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use onix_ca_bao_core::merkle::{EMPTY_BAO_ROOT_BLAKE3, EMPTY_CONTENT_BLAKE3};
use onix_ca_bao_fs::handoff::{
    encode_ca_bao_manifest_json, encode_ca_bao_manifest_json_with_schema,
    is_memfd_sealed_supported, resolve_ca_bao_payload_bytes,
    resolve_ca_bao_payload_bytes_with_schema, stage_ca_bao_payload,
    stage_ca_bao_payload_with_schema, validate_memfd_sealed_path_syntax,
    verify_ca_bao_manifest_and_bytes, verify_ca_bao_manifest_and_bytes_with_schema, CaBaoBlobRef,
    MemfdProcPath, CA_BAO_HANDOFF_MANIFEST_SCHEMA_V1, CA_BAO_MANIFEST_MAX_BYTES,
};
use onix_ca_bao_fs::BaoFsError;

fn temp_store_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("onix-ca-bao-handoff-{label}-{pid}-{seq}"));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

struct DirCleanup(PathBuf);

impl Drop for DirCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn pure_manifest_encode_verify_and_tamper_rejection() {
    let payload: Vec<u8> = (0..(16_384 * 2 + 517))
        .map(|i| u8::try_from((i * 29 + 7) % 251).unwrap())
        .collect();

    let (bao_ref, manifest_json) = encode_ca_bao_manifest_json(&payload).unwrap();
    assert_eq!(bao_ref.total_bytes, payload.len() as u64);
    assert_eq!(bao_ref.chunk_bytes, 16_384);

    let parsed =
        verify_ca_bao_manifest_and_bytes(manifest_json.as_bytes(), &bao_ref, &payload).unwrap();
    assert_eq!(parsed.schema, CA_BAO_HANDOFF_MANIFEST_SCHEMA_V1);
    assert_eq!(parsed.chunk_hashes.len(), 3);

    // Custom schema roundtrip and mismatch rejection.
    let custom_schema = "example.custom-handoff-manifest.v1";
    let (custom_ref, custom_json) =
        encode_ca_bao_manifest_json_with_schema(custom_schema, &payload).unwrap();
    assert_eq!(custom_ref, bao_ref);
    assert!(verify_ca_bao_manifest_and_bytes_with_schema(
        custom_schema,
        custom_json.as_bytes(),
        &custom_ref,
        &payload,
    )
    .is_ok());
    assert!(
        verify_ca_bao_manifest_and_bytes(custom_json.as_bytes(), &custom_ref, &payload,).is_err()
    );

    // 1-bit chunk tamper fails closed.
    let mut bit_flipped = payload.clone();
    bit_flipped[16_384 + 13] ^= 0x01;
    assert!(
        verify_ca_bao_manifest_and_bytes(manifest_json.as_bytes(), &bao_ref, &bit_flipped,)
            .is_err()
    );

    // Root tamper fails closed.
    let mut bad_root_ref = bao_ref.clone();
    bad_root_ref.bao_root_blake3 = "0".repeat(64);
    assert!(
        verify_ca_bao_manifest_and_bytes(manifest_json.as_bytes(), &bad_root_ref, &payload,)
            .is_err()
    );

    // Unknown field in manifest JSON fails closed via deny_unknown_fields.
    let injected_manifest = manifest_json.replacen('{', "{\"extra\":true,", 1);
    assert!(
        verify_ca_bao_manifest_and_bytes(injected_manifest.as_bytes(), &bao_ref, &payload,)
            .is_err()
    );

    // Oversized manifest (> 4 MiB) fails closed before JSON parse.
    let oversized_manifest = vec![b' '; (CA_BAO_MANIFEST_MAX_BYTES as usize) + 1];
    assert!(matches!(
        verify_ca_bao_manifest_and_bytes(&oversized_manifest, &bao_ref, &payload),
        Err(BaoFsError::SizeExceeded { .. })
    ));

    // Empty 0-byte blob matches canonical empty digests.
    let (empty_ref, empty_json) = encode_ca_bao_manifest_json(&[]).unwrap();
    assert_eq!(empty_ref.bao_root_blake3, EMPTY_BAO_ROOT_BLAKE3);
    assert_eq!(empty_ref.content_blake3, EMPTY_CONTENT_BLAKE3);
    let empty_manifest =
        verify_ca_bao_manifest_and_bytes(empty_json.as_bytes(), &empty_ref, &[]).unwrap();
    assert!(empty_manifest.chunk_hashes.is_empty());
}

#[test]
fn ca_bao_blob_ref_validation_and_store_path_traversal_rejection() {
    let mut bad_ref = CaBaoBlobRef {
        bao_root_blake3: EMPTY_BAO_ROOT_BLAKE3.to_string(),
        content_blake3: EMPTY_CONTENT_BLAKE3.to_string(),
        total_bytes: 0,
        chunk_bytes: 8192,
        iroh_blob_ticket: None,
        redaction_proof_blake3: None,
    };
    assert!(bad_ref.validate().is_err());

    bad_ref.chunk_bytes = 16_384;
    bad_ref.iroh_blob_ticket = Some("bad\nticket".to_string());
    assert!(bad_ref.validate().is_err());

    bad_ref.iroh_blob_ticket = None;
    bad_ref.redaction_proof_blake3 = Some("NOTHEX".to_string());
    assert!(bad_ref.validate().is_err());

    // Unknown field on CaBaoBlobRef fails closed.
    let unknown_json = format!(
        r#"{{"bao_root_blake3":"{EMPTY_BAO_ROOT_BLAKE3}","content_blake3":"{EMPTY_CONTENT_BLAKE3}","total_bytes":0,"chunk_bytes":16384,"extra":1}}"#
    );
    assert!(serde_json::from_str::<CaBaoBlobRef>(&unknown_json).is_err());

    // Relative paths and `..` traversal must fail closed.
    let (valid_ref, _) = encode_ca_bao_manifest_json(b"hello").unwrap();
    for bad_path in [
        Path::new("relative/store"),
        Path::new("./store"),
        Path::new("/tmp/a/../b/store"),
        Path::new("/tmp/store\nnewline"),
    ] {
        assert!(matches!(
            stage_ca_bao_payload(bad_path, b"hello"),
            Err(BaoFsError::UnsafePath(_))
        ));
        assert!(matches!(
            resolve_ca_bao_payload_bytes(bad_path, &valid_ref, 1024),
            Err(BaoFsError::UnsafePath(_))
        ));
    }
}

#[cfg(unix)]
#[test]
fn ca_bao_store_roundtrip_tamper_symlink_and_oversized_rejection() {
    use std::os::unix::fs::PermissionsExt;

    let store_dir = temp_store_dir("unix-roundtrip");
    let _cleanup = DirCleanup(store_dir.clone());

    let raw: Vec<u8> = (0..(16_384 * 2 + 517))
        .map(|i| u8::try_from((i * 31 + 3) % 251).unwrap())
        .collect();

    let bao_ref = stage_ca_bao_payload(&store_dir, &raw).unwrap();
    let blob_path = store_dir
        .join("blobs")
        .join(format!("{}.bin", bao_ref.bao_root_blake3));
    let manifest_path = store_dir
        .join("manifests")
        .join(format!("{}.json", bao_ref.bao_root_blake3));

    assert_eq!(
        std::fs::symlink_metadata(&store_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::symlink_metadata(&blob_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::symlink_metadata(&manifest_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // Valid roundtrip.
    let resolved = resolve_ca_bao_payload_bytes(&store_dir, &bao_ref, 1024 * 1024).unwrap();
    assert_eq!(resolved, raw);

    // Oversized bound fails closed.
    assert!(matches!(
        resolve_ca_bao_payload_bytes(&store_dir, &bao_ref, 1024),
        Err(BaoFsError::SizeExceeded { .. })
    ));

    // Custom schema roundtrip on disk.
    let custom_schema = "example.protocol-handoff.v1";
    let custom_dir = temp_store_dir("custom-schema");
    let _cleanup_custom = DirCleanup(custom_dir.clone());
    let custom_ref = stage_ca_bao_payload_with_schema(&custom_dir, custom_schema, &raw).unwrap();
    let custom_resolved = resolve_ca_bao_payload_bytes_with_schema(
        &custom_dir,
        custom_schema,
        &custom_ref,
        1024 * 1024,
    )
    .unwrap();
    assert_eq!(custom_resolved, raw);
    assert!(resolve_ca_bao_payload_bytes(&custom_dir, &custom_ref, 1024 * 1024).is_err());

    // 1-bit disk corruption fails closed.
    let mut corrupted = raw.clone();
    corrupted[16_384 + 9] ^= 0x01;
    std::fs::write(&blob_path, &corrupted).unwrap();
    std::fs::set_permissions(&blob_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(resolve_ca_bao_payload_bytes(&store_dir, &bao_ref, 1024 * 1024).is_err());

    // Re-staging heals atomically.
    let healed = stage_ca_bao_payload(&store_dir, &raw).unwrap();
    assert_eq!(healed, bao_ref);
    assert_eq!(
        resolve_ca_bao_payload_bytes(&store_dir, &bao_ref, 1024 * 1024).unwrap(),
        raw
    );

    // Mode 0644 on blob fails closed.
    std::fs::set_permissions(&blob_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        resolve_ca_bao_payload_bytes(&store_dir, &bao_ref, 1024 * 1024),
        Err(BaoFsError::PermissionDenied(_))
    ));
    std::fs::set_permissions(&blob_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Symlink blob escape fails closed via O_NOFOLLOW.
    let decoy = store_dir.join("decoy.bin");
    std::fs::write(&decoy, &raw).unwrap();
    std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(&blob_path).unwrap();
    std::os::unix::fs::symlink(&decoy, &blob_path).unwrap();
    assert!(matches!(
        resolve_ca_bao_payload_bytes(&store_dir, &bao_ref, 1024 * 1024),
        Err(BaoFsError::UnsafePath(_))
    ));
}

#[test]
fn memfd_sealed_path_syntax_validation_matrix() {
    assert_eq!(
        validate_memfd_sealed_path_syntax("/proc/self/fd/3").unwrap(),
        MemfdProcPath::SelfFd { fd: 3 }
    );
    assert_eq!(
        validate_memfd_sealed_path_syntax("/proc/4242/fd/17").unwrap(),
        MemfdProcPath::PidFd { pid: 4242, fd: 17 }
    );

    for bad in [
        "",
        " ",
        " /proc/self/fd/3",
        "/proc/self/fd/3 ",
        "file:///proc/self/fd/3",
        "/proc/../proc/self/fd/3",
        "/proc/self/fd/3/",
        "/proc/self//fd/3",
        "/proc/self/fd/",
        "/proc/self/fd/abc",
        "/proc/self/fd/3/extra",
        "/proc/0/fd/3",
        "/proc/-1/fd/3",
        "/proc/self/fd/3\n",
        "/proc/self/fd/999999999999",
        "/tmp/not-proc/fd/3",
    ] {
        assert!(
            validate_memfd_sealed_path_syntax(bad).is_err(),
            "expected {bad:?} to be rejected"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_memfd_sealed_roundtrip_and_unsealed_rejection() {
    use std::io::Write;

    use nix::fcntl::{fcntl, FcntlArg, SealFlag};
    use nix::sys::memfd::{memfd_create, MFdFlags};
    use onix_ca_bao_fs::handoff::{
        create_sealed_memfd_with_bytes, read_verified_sealed_memfd_path, verify_sealed_memfd_fd,
    };

    assert!(is_memfd_sealed_supported());

    let payload = b"PAR1-sealed-memfd-zero-copy-fixture-bytes";
    let sealed = create_sealed_memfd_with_bytes(payload).unwrap();
    assert_eq!(sealed.len(), payload.len() as u64);
    assert!(!sealed.is_empty());

    let self_path = sealed.self_fd_path();
    let pid_path = sealed.proc_pid_fd_path();
    assert!(validate_memfd_sealed_path_syntax(&self_path).is_ok());
    assert!(validate_memfd_sealed_path_syntax(&pid_path).is_ok());

    // Direct descriptor verification succeeds and enforces max_bytes.
    assert_eq!(
        verify_sealed_memfd_fd(&sealed, 1024).unwrap(),
        payload.len() as u64
    );
    assert!(matches!(
        verify_sealed_memfd_fd(&sealed, 8),
        Err(BaoFsError::SizeExceeded { .. })
    ));

    // Path-based verified read roundtrips with and without expected_pid.
    let read_self = read_verified_sealed_memfd_path(&self_path, None, 1024).unwrap();
    assert_eq!(read_self, payload);
    let read_pid =
        read_verified_sealed_memfd_path(&pid_path, Some(std::process::id()), 1024).unwrap();
    assert_eq!(read_pid, payload);

    // Wrong expected_pid fails closed.
    assert!(matches!(
        read_verified_sealed_memfd_path(&pid_path, Some(std::process::id().wrapping_add(1)), 1024),
        Err(BaoFsError::PermissionDenied(_))
    ));
    // Self path rejected when an explicit child PID is required.
    assert!(matches!(
        read_verified_sealed_memfd_path(&self_path, Some(std::process::id()), 1024),
        Err(BaoFsError::PermissionDenied(_))
    ));

    // Empty 0-byte sealed memfd roundtrips cleanly.
    let empty_sealed = create_sealed_memfd_with_bytes(&[]).unwrap();
    assert!(empty_sealed.is_empty());
    assert_eq!(
        read_verified_sealed_memfd_path(&empty_sealed.self_fd_path(), None, 1024).unwrap(),
        Vec::<u8>::new()
    );

    // Unsealed memfd MUST be rejected fail-closed.
    let unsealed_fd = memfd_create(
        "unsealed-test",
        MFdFlags::MFD_CLOEXEC | MFdFlags::MFD_ALLOW_SEALING,
    )
    .unwrap();
    let mut unsealed_file = std::fs::File::from(unsealed_fd);
    unsealed_file.write_all(b"mutable").unwrap();
    assert!(matches!(
        verify_sealed_memfd_fd(&unsealed_file, 1024),
        Err(BaoFsError::PermissionDenied(_))
    ));

    // Partially sealed memfd (only F_SEAL_WRITE, missing SHRINK/GROW) MUST be rejected.
    fcntl(
        &unsealed_file,
        FcntlArg::F_ADD_SEALS(SealFlag::F_SEAL_WRITE),
    )
    .unwrap();
    assert!(matches!(
        verify_sealed_memfd_fd(&unsealed_file, 1024),
        Err(BaoFsError::PermissionDenied(_))
    ));

    // Regular non-memfd file and /dev/null MUST be rejected.
    let dev_null = std::fs::File::open("/dev/null").unwrap();
    assert!(verify_sealed_memfd_fd(&dev_null, 1024).is_err());

    let tmp_dir = temp_store_dir("regular-file-check");
    let _cleanup = DirCleanup(tmp_dir.clone());
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let reg_path = tmp_dir.join("plain.bin");
    std::fs::write(&reg_path, b"not-a-memfd").unwrap();
    let reg_file = std::fs::File::open(&reg_path).unwrap();
    assert!(verify_sealed_memfd_fd(&reg_file, 1024).is_err());
}
