use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use onix_ca_bao_core::{
    compute_bao_root_hex, RetentionPolicy, BAO_CHUNK_BYTES, MAX_SANE_UNIX_EPOCH_SECS,
};
use onix_ca_bao_fs::{
    generate_envelope_salt, verify_crash_points, AuthoritativeUtcClock, BaoFsError,
    ChunkPoolEngine, CiphertextBaoEnvelope, CiphertextCipherSuite, CompliancePin, CrashFs,
    FaultInjectingFs, WireRetentionPolicy, CIPHERTEXT_PLAINTEXT_CHUNK_BYTES, CIPHERTEXT_TAG_BYTES,
    DEFAULT_MAX_BLOB_BYTES, PIN_SET_SCHEMA_V1,
};

#[cfg(unix)]
use onix_ca_bao_fs::BaoChunkPool;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn deterministic_blob(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i.wrapping_mul(29).wrapping_add(13)) as u8))
        .collect()
}

fn synthetic_ciphertext_stream(seed: u8, total_plaintext_bytes: usize) -> Vec<u8> {
    let chunks = if total_plaintext_bytes == 0 {
        1
    } else {
        total_plaintext_bytes.div_ceil(CIPHERTEXT_PLAINTEXT_CHUNK_BYTES)
    };
    let ct_len = total_plaintext_bytes + chunks * CIPHERTEXT_TAG_BYTES;
    deterministic_blob(seed, ct_len)
}

fn fresh_test_root(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "onix-ca-bao-chunk-pool-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp base");
    fs::canonicalize(&base).expect("canonicalize base")
}

fn cleanup(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

#[cfg(unix)]
#[test]
fn posix_chunk_pool_dedup_pack_envelope_and_compliance_gc() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let base = fresh_test_root("full");
    let pool_dir = base.join("pool");
    let pool = BaoChunkPool::init(&pool_dir).expect("init chunk pool");

    // Verify strict 0700 directory permissions.
    for rel in ["", "chunks", "manifests", "packfiles", "envelopes", "meta"] {
        let p = if rel.is_empty() {
            pool_dir.clone()
        } else {
            pool_dir.join(rel)
        };
        let mode = fs::symlink_metadata(&p).expect("stat").permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700, "directory {rel:?} must be 0700");
    }

    // Put blob A (3 chunks) and blob B (shares first 2 chunks with A, modifies chunk 2).
    let blob_a = deterministic_blob(0x10, BAO_CHUNK_BYTES * 2 + 500);
    let mut blob_b = blob_a.clone();
    blob_b[BAO_CHUNK_BYTES * 2 + 10] ^= 0xFF;

    let put_a = pool.put_dedup_blob(&blob_a).expect("put A");
    assert_eq!(put_a.total_chunks, 3);
    assert_eq!(put_a.new_chunks_written, 3);
    assert_eq!(put_a.deduplicated_chunks, 0);

    let put_b = pool.put_dedup_blob(&blob_b).expect("put B");
    assert_eq!(put_b.total_chunks, 3);
    assert_eq!(put_b.new_chunks_written, 1);
    assert_eq!(put_b.deduplicated_chunks, 2);
    assert_eq!(put_b.bytes_saved, (BAO_CHUNK_BYTES * 2) as u64);

    // Diff manifests without reading chunks.
    let diff = pool
        .diff_manifests(&put_a.bao_root_blake3, &put_b.bao_root_blake3)
        .expect("diff manifests");
    assert!(!diff.identical);
    assert_eq!(diff.changed_chunk_indices, vec![2]);
    assert_eq!(diff.unchanged_chunks, 2);
    assert_eq!(diff.delta_bytes, 500);

    // Roundtrip read & verify both blobs + single chunk.
    assert_eq!(
        pool.get_verified_blob(&put_a.bao_root_blake3)
            .expect("get A"),
        blob_a
    );
    assert_eq!(
        pool.get_verified_chunk(&put_b.bao_root_blake3, 2)
            .expect("chunk 2"),
        blob_b[BAO_CHUNK_BYTES * 2..]
    );

    // Seal loose chunks into a content-addressed packfile and verify O(1) reads survive.
    let pack = pool.pack_loose_chunks().expect("pack loose chunks");
    let pack_id = pack.pack_id.expect("pack created");
    assert_eq!(pack.chunks_packed, 4);
    assert_eq!(pack.loose_chunks_removed, 4);
    pool.verify_packfile(&pack_id).expect("verify packfile");
    assert_eq!(
        pool.get_verified_blob(&put_a.bao_root_blake3)
            .expect("get packed A"),
        blob_a
    );
    assert_eq!(
        pool.get_verified_blob(&put_b.bao_root_blake3)
            .expect("get packed B"),
        blob_b
    );

    // Store & zero-key verify a Ciphertext-Bao envelope built on onix_ca_bao_core::{envelope, merkle}.
    let salt = generate_envelope_salt().expect("csprng salt");
    let pt_len = CIPHERTEXT_PLAINTEXT_CHUNK_BYTES + 256;
    let ct_bytes = synthetic_ciphertext_stream(0x77, pt_len);
    let envelope = CiphertextBaoEnvelope::from_encrypted_stream(
        CiphertextCipherSuite::XChaCha20Poly1305,
        "scope-alpha",
        "key-v1",
        &salt,
        pt_len as u64,
        &ct_bytes,
    )
    .expect("build envelope");
    let env_put = pool
        .store_ciphertext_envelope(&envelope, &ct_bytes)
        .expect("store envelope");
    assert_eq!(env_put.bao_root_blake3, envelope.ciphertext_bao_root);
    let loaded_env = pool
        .verify_ciphertext_envelope_zero_key(&envelope.ciphertext_bao_root)
        .expect("zero-key verify envelope");
    assert_eq!(loaded_env, envelope);

    // Derive subkey, AAD, and nonces cleanly.
    let master_key = [0x42u8; 32];
    let subkey = loaded_env
        .derive_subkey(&master_key, b"onix.cbao.subkey.v1\0")
        .expect("derive subkey");
    assert_eq!(subkey.as_bytes().len(), 32);
    let aad0 = loaded_env
        .build_chunk_aad(b"onix.cbao.aad.v1\0", 0)
        .expect("aad 0");
    let aad1 = loaded_env
        .build_chunk_aad(b"onix.cbao.aad.v1\0", 1)
        .expect("aad 1");
    assert_ne!(aad0, aad1);
    assert_ne!(loaded_env.chunk_nonce_96(0), loaded_env.chunk_nonce_96(1));
    assert_ne!(
        loaded_env
            .chunk_nonce_192(b"onix.cbao.nonce.v1\0", 0)
            .expect("nonce 0"),
        loaded_env
            .chunk_nonce_192(b"onix.cbao.nonce.v1\0", 1)
            .expect("nonce 1")
    );
    let ct_chunk_1 = pool
        .read_verified_ciphertext_chunk(&loaded_env, 1)
        .expect("read verified ct chunk 1");
    assert_eq!(ct_chunk_1.len(), 256 + CIPHERTEXT_TAG_BYTES);

    // Compliance retention pins + monotonic extension + fail-closed unpin + GC.
    let now_clock = AuthoritativeUtcClock::now().expect("host clock");
    let now = now_clock.as_epoch_secs();
    let future_hold = now + 86_400;
    let extended_hold = now + 172_800;

    // Pin A indefinitely; pin envelope with active compliance hold; leave B unpinned.
    pool.pin_blob(
        CompliancePin::new_indefinite("pin-a", "scope-alpha", &put_a.bao_root_blake3, "keep A")
            .expect("pin a"),
    )
    .expect("pin A");
    pool.pin_blob(
        CompliancePin::new_timed_hold(
            "hold-env",
            "scope-alpha",
            &envelope.ciphertext_bao_root,
            "regulatory retention",
            future_hold,
        )
        .expect("hold env"),
    )
    .expect("pin envelope");

    // Monotonic extension raises hold deadline and never downgrades.
    let extended = pool
        .extend_pin_hold(
            "hold-env",
            RetentionPolicy::timed_hold(extended_hold).expect("ext"),
        )
        .expect("extend hold");
    assert_eq!(extended.hold_until_epoch_secs, Some(extended_hold));
    let non_shortened = pool
        .extend_pin_hold(
            "hold-env",
            RetentionPolicy::timed_hold(now + 10).expect("shorter"),
        )
        .expect("non-shortening merge");
    assert_eq!(non_shortened.hold_until_epoch_secs, Some(extended_hold));

    // Active compliance hold blocks manual unpin.
    assert!(matches!(
        pool.unpin_blob_with_clock("hold-env", &now_clock),
        Err(BaoFsError::PermissionDenied(_))
    ));

    // GC sweeps unpinned blob B's manifest while retaining pinned A and compliance-held envelope.
    let gc = pool.gc_unpinned_chunks(&now_clock).expect("gc");
    assert_eq!(gc.active_pins, 2);
    assert_eq!(gc.compliance_held_pins, 1);
    assert_eq!(gc.removed_manifests, 1);
    assert_eq!(gc.removed_envelopes, 0);
    assert!(pool.load_manifest(&put_b.bao_root_blake3).is_err());
    assert_eq!(
        pool.get_verified_blob(&put_a.bao_root_blake3)
            .expect("A survives GC"),
        blob_a
    );
    pool.verify_ciphertext_envelope_zero_key(&envelope.ciphertext_bao_root)
        .expect("held envelope survives GC");

    // Stats report accurate counts.
    let stats = pool.stats().expect("stats");
    assert_eq!(stats.manifest_count, 2);
    assert_eq!(stats.envelope_count, 1);
    assert_eq!(stats.active_pin_count, 2);
    assert_eq!(stats.compliance_hold_pin_count, 1);

    // Re-opening via BaoChunkPool::open verifies directories and refuses symlinks.
    let reopened = BaoChunkPool::open(&pool_dir).expect("reopen");
    assert_eq!(reopened.list_pins().expect("list pins").len(), 2);

    let sym_path = base.join("sym-pool");
    symlink(&pool_dir, &sym_path).expect("symlink");
    assert!(matches!(
        BaoChunkPool::open(&sym_path),
        Err(BaoFsError::UnsafePath(_))
    ));

    cleanup(&base);
}

#[test]
fn wire_retention_legacy_migration_and_fail_closed_vacuous_pin_rejection() {
    let mut fs = FaultInjectingFs::new();
    let blob = deterministic_blob(0x31, 4_096);
    let put =
        ChunkPoolEngine::put_dedup_blob(&mut fs, &blob, DEFAULT_MAX_BLOB_BYTES).expect("put blob");

    // Legacy wire pins.json omitting `indefinite` migrates cleanly via WireRetentionPolicy.
    let legacy_json = serde_json::json!({
        "schema": PIN_SET_SCHEMA_V1,
        "pins": {
            "legacy-indef": {
                "pin_id": "legacy-indef",
                "scope_id": "scope-1",
                "bao_root_blake3": put.bao_root_blake3,
                "reason": "legacy indefinite",
                "hold_until_epoch_secs": null
            },
            "legacy-hold": {
                "pin_id": "legacy-hold",
                "scope_id": "scope-1",
                "bao_root_blake3": put.bao_root_blake3,
                "reason": "legacy timed hold",
                "hold_until_epoch_secs": 2_000_000_000u64
            }
        }
    });
    fs.seed_file(
        "meta/pins.json",
        serde_json::to_vec(&legacy_json).expect("encode legacy"),
    );

    let loaded = ChunkPoolEngine::load_pin_set(&fs).expect("migrate legacy pins");
    assert!(loaded.pins["legacy-indef"].indefinite);
    assert_eq!(loaded.pins["legacy-indef"].hold_until_epoch_secs, None);
    assert!(!loaded.pins["legacy-hold"].indefinite);
    assert_eq!(
        loaded.pins["legacy-hold"].hold_until_epoch_secs,
        Some(2_000_000_000)
    );

    // Vacuous wire pin `{ indefinite: false, hold_until_epoch_secs: null }` fails closed.
    let vacuous_wire = WireRetentionPolicy {
        indefinite: Some(false),
        hold_until_epoch_secs: None,
    };
    assert!(vacuous_wire.into_retention_policy().is_err());

    let vacuous_json = serde_json::json!({
        "schema": PIN_SET_SCHEMA_V1,
        "pins": {
            "bad": {
                "pin_id": "bad",
                "scope_id": "scope-1",
                "bao_root_blake3": put.bao_root_blake3,
                "reason": "vacuous",
                "indefinite": false,
                "hold_until_epoch_secs": null
            }
        }
    });
    fs.seed_file(
        "meta/pins.json",
        serde_json::to_vec(&vacuous_json).expect("encode vacuous"),
    );
    assert!(ChunkPoolEngine::load_pin_set(&fs).is_err());

    // Timestamp exceeding MAX_SANE_UNIX_EPOCH_SECS fails closed in GC and unpin.
    assert!(ChunkPoolEngine::gc_unpinned_chunks(&mut fs, MAX_SANE_UNIX_EPOCH_SECS + 1).is_err());
    assert!(ChunkPoolEngine::unpin_blob(&mut fs, "bad", MAX_SANE_UNIX_EPOCH_SECS + 1).is_err());
}

#[test]
fn exhaustive_crash_points_put_envelope_pack_and_gc_zero_corruption() {
    let now = 1_750_000_000u64;
    let blob_keep = deterministic_blob(0x21, BAO_CHUNK_BYTES * 2 + 111);
    let blob_new = deterministic_blob(0x22, BAO_CHUNK_BYTES * 3 + 222);
    let blob_expired = deterministic_blob(0x23, BAO_CHUNK_BYTES * 2 + 333);
    let blob_unpinned = deterministic_blob(0x24, BAO_CHUNK_BYTES + 444);

    let root_keep = compute_bao_root_hex(&blob_keep);
    let root_new = compute_bao_root_hex(&blob_new);
    let root_expired = compute_bao_root_hex(&blob_expired);

    let salt = generate_envelope_salt().expect("salt");
    let pt_len = CIPHERTEXT_PLAINTEXT_CHUNK_BYTES * 2 + 99;
    let ct_blob = synthetic_ciphertext_stream(0x88, pt_len);
    let envelope = CiphertextBaoEnvelope::from_encrypted_stream(
        CiphertextCipherSuite::Aes256Gcm,
        "scope-crash",
        "key-crash",
        &salt,
        pt_len as u64,
        &ct_blob,
    )
    .expect("envelope");
    let root_env = envelope.ciphertext_bao_root.clone();

    // 1. Exhaustive mid-write crash points during `put_dedup_blob`.
    let put_report = verify_crash_points(
        || {
            let mut fs = FaultInjectingFs::new();
            ChunkPoolEngine::put_dedup_blob(&mut fs, &blob_keep, DEFAULT_MAX_BLOB_BYTES)
                .expect("seed keep");
            ChunkPoolEngine::pin_blob(
                &mut fs,
                CompliancePin::new_indefinite("pin-keep", "s", &root_keep, "keep").expect("pin"),
            )
            .expect("pin keep");
            fs
        },
        |fs| {
            let res = ChunkPoolEngine::put_dedup_blob(fs, &blob_new, DEFAULT_MAX_BLOB_BYTES)?;
            assert_eq!(res.bao_root_blake3, root_new);
            Ok(())
        },
        |fs, crash_op| {
            ChunkPoolEngine::check_invariants(
                fs,
                &[(root_keep.clone(), blob_keep.clone())],
                Some((now, std::slice::from_ref(&root_keep))),
            )
            .unwrap_or_else(|e| panic!("put_dedup_blob crash op #{crash_op}: {e}"));
        },
    );
    assert!(put_report.crash_points_verified >= 12);

    // 2. Exhaustive mid-write crash points during `store_ciphertext_envelope`.
    let env_report = verify_crash_points(
        || {
            let mut fs = FaultInjectingFs::new();
            ChunkPoolEngine::put_dedup_blob(&mut fs, &blob_keep, DEFAULT_MAX_BLOB_BYTES)
                .expect("seed keep");
            fs
        },
        |fs| {
            let res = ChunkPoolEngine::store_ciphertext_envelope(
                fs,
                &envelope,
                &ct_blob,
                DEFAULT_MAX_BLOB_BYTES,
            )?;
            assert_eq!(res.bao_root_blake3, root_env);
            Ok(())
        },
        |fs, crash_op| {
            ChunkPoolEngine::check_invariants(fs, &[(root_keep.clone(), blob_keep.clone())], None)
                .unwrap_or_else(|e| panic!("store_ciphertext_envelope crash op #{crash_op}: {e}"));
        },
    );
    assert!(env_report.crash_points_verified >= 12);

    // 3. Exhaustive mid-write crash points during `pack_loose_chunks`.
    let pack_report = verify_crash_points(
        || {
            let mut fs = FaultInjectingFs::new();
            ChunkPoolEngine::put_dedup_blob(&mut fs, &blob_keep, DEFAULT_MAX_BLOB_BYTES)
                .expect("put keep");
            ChunkPoolEngine::store_ciphertext_envelope(
                &mut fs,
                &envelope,
                &ct_blob,
                DEFAULT_MAX_BLOB_BYTES,
            )
            .expect("put env");
            fs
        },
        |fs| {
            let pack = ChunkPoolEngine::pack_loose_chunks(fs)?;
            assert!(pack.pack_id.is_some());
            assert_eq!(pack.chunks_packed, 6);
            Ok(())
        },
        |fs, crash_op| {
            ChunkPoolEngine::check_invariants(
                fs,
                &[
                    (root_keep.clone(), blob_keep.clone()),
                    (root_env.clone(), ct_blob.clone()),
                ],
                None,
            )
            .unwrap_or_else(|e| panic!("pack_loose_chunks crash op #{crash_op}: {e}"));
        },
    );
    assert!(pack_report.crash_points_verified >= 12);

    // 4. Exhaustive mid-write crash points during `gc_unpinned_chunks`.
    let gc_report = verify_crash_points(
        || {
            let mut fs = FaultInjectingFs::new();
            // Packed indefinite pinned blob (MUST survive).
            ChunkPoolEngine::put_dedup_blob(&mut fs, &blob_keep, DEFAULT_MAX_BLOB_BYTES)
                .expect("put keep");
            ChunkPoolEngine::pin_blob(
                &mut fs,
                CompliancePin::new_indefinite("pin-keep", "s", &root_keep, "keep").expect("pin"),
            )
            .expect("pin keep");
            ChunkPoolEngine::pack_loose_chunks(&mut fs).expect("pack keep");

            // Packed expired-hold blob (reclaimed: `.idx.json` -> `.baopack`).
            ChunkPoolEngine::put_dedup_blob(&mut fs, &blob_expired, DEFAULT_MAX_BLOB_BYTES)
                .expect("put expired");
            ChunkPoolEngine::pin_blob(
                &mut fs,
                CompliancePin::new_timed_hold(
                    "hold-expired",
                    "s",
                    &root_expired,
                    "expired",
                    now - 60,
                )
                .expect("expired"),
            )
            .expect("pin expired");
            ChunkPoolEngine::pack_loose_chunks(&mut fs).expect("pack expired");

            // Loose compliance-held Ciphertext-Bao envelope (MUST survive).
            ChunkPoolEngine::store_ciphertext_envelope(
                &mut fs,
                &envelope,
                &ct_blob,
                DEFAULT_MAX_BLOB_BYTES,
            )
            .expect("store env");
            ChunkPoolEngine::pin_blob(
                &mut fs,
                CompliancePin::new_timed_hold("hold-env", "s", &root_env, "active", now + 3_600)
                    .expect("active hold"),
            )
            .expect("pin env");

            // Loose unpinned blob (reclaimed).
            ChunkPoolEngine::put_dedup_blob(&mut fs, &blob_unpinned, DEFAULT_MAX_BLOB_BYTES)
                .expect("put unpinned");
            fs
        },
        |fs| {
            let report = ChunkPoolEngine::gc_unpinned_chunks(fs, now)?;
            assert_eq!(report.removed_manifests, 2);
            assert_eq!(report.removed_packs, 1);
            assert_eq!(report.removed_loose_chunks, 2);
            assert_eq!(report.removed_envelopes, 0);
            assert_eq!(report.expired_holds_retired, 1);
            Ok(())
        },
        |fs, crash_op| {
            ChunkPoolEngine::check_invariants(
                fs,
                &[
                    (root_keep.clone(), blob_keep.clone()),
                    (root_env.clone(), ct_blob.clone()),
                ],
                Some((now, &[root_keep.clone(), root_env.clone()])),
            )
            .unwrap_or_else(|e| panic!("gc_unpinned_chunks crash op #{crash_op}: {e}"));
        },
    );
    assert!(gc_report.crash_points_verified >= 10);

    // 5. Fail-closed GC refuses to sweep anything if a live pinned manifest is corrupt/missing.
    let mut corrupt_fs = FaultInjectingFs::new();
    ChunkPoolEngine::put_dedup_blob(&mut corrupt_fs, &blob_keep, DEFAULT_MAX_BLOB_BYTES)
        .expect("put keep");
    ChunkPoolEngine::put_dedup_blob(&mut corrupt_fs, &blob_unpinned, DEFAULT_MAX_BLOB_BYTES)
        .expect("put unpinned");
    ChunkPoolEngine::pin_blob(
        &mut corrupt_fs,
        CompliancePin::new_indefinite("pin-keep", "s", &root_keep, "keep").expect("pin"),
    )
    .expect("pin keep");
    corrupt_fs
        .remove_file(&format!("manifests/{root_keep}.json"))
        .expect("corrupt remove manifest");
    assert!(ChunkPoolEngine::gc_unpinned_chunks(&mut corrupt_fs, now).is_err());
    // Unpinned blob was NOT swept because mark phase failed closed!
    let unpinned_root = compute_bao_root_hex(&blob_unpinned);
    assert!(corrupt_fs.exists(&format!("manifests/{unpinned_root}.json")));
}
