use onix_ca_bao_core::{compute_bao_root_hex, RetentionPolicy, BAO_CHUNK_BYTES};
use onix_ca_bao_fs::{
    verify_crash_points, BaoFsError, CrashCheckedCaPool, CrashFs, FaultInjectingFs, PoolManifest,
};

fn deterministic_blob(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i.wrapping_mul(37).wrapping_add(11)) as u8))
        .collect()
}

#[test]
fn exhaustive_crash_points_put_blob_and_import_bundle() {
    let blob_existing = deterministic_blob(0x11, BAO_CHUNK_BYTES + 512);
    let blob_new = deterministic_blob(0x22, BAO_CHUNK_BYTES * 3 + 123);
    let blob_bundle_a = deterministic_blob(0x33, BAO_CHUNK_BYTES * 2 + 77);
    let blob_bundle_b = deterministic_blob(0x44, 4_096);

    let root_existing = compute_bao_root_hex(&blob_existing);
    let root_new = compute_bao_root_hex(&blob_new);

    // 1. put_blob crash-point exhaustiveness (4-chunk blob).
    let put_report = verify_crash_points(
        || {
            let mut fs = FaultInjectingFs::new();
            CrashCheckedCaPool::put_blob(&mut fs, &blob_existing).expect("seed existing");
            CrashCheckedCaPool::pin_with_hold(
                &mut fs,
                &root_existing,
                RetentionPolicy::indefinite_only(),
            )
            .expect("pin existing");
            fs
        },
        |fs| {
            let root = CrashCheckedCaPool::put_blob(fs, &blob_new)?;
            assert_eq!(root, root_new);
            Ok(())
        },
        |fs, crash_op| {
            // Existing committed blob is NEVER harmed, and no manifest ever references missing chunks.
            CrashCheckedCaPool::assert_pool_invariants(
                fs,
                &[(root_existing.clone(), blob_existing.clone())],
                Some((1_700_000_000, std::slice::from_ref(&root_existing))),
                crash_op,
            );
        },
    );
    assert!(
        put_report.crash_points_verified >= 15,
        "expected >= 15 syscalls for 4-chunk put_blob, got {}",
        put_report.crash_points_verified
    );
    eprintln!(
        "[crash-model] put_blob verified {} crash points",
        put_report.crash_points_verified
    );

    // 2. import_bundle crash-point exhaustiveness (multiple blobs + retention policies + re-importing existing).
    let bundle = vec![
        (
            blob_existing.clone(),
            Some(RetentionPolicy::timed_hold(1_900_000_000).expect("hold")),
        ),
        (
            blob_bundle_a.clone(),
            Some(RetentionPolicy::indefinite_only()),
        ),
        (
            blob_bundle_b.clone(),
            Some(RetentionPolicy::timed_hold(1_800_000_000).expect("hold")),
        ),
    ];
    let import_report = verify_crash_points(
        || {
            let mut fs = FaultInjectingFs::new();
            CrashCheckedCaPool::put_blob(&mut fs, &blob_existing).expect("seed existing");
            CrashCheckedCaPool::pin_with_hold(
                &mut fs,
                &root_existing,
                RetentionPolicy::indefinite_only(),
            )
            .expect("pin existing");
            fs
        },
        |fs| {
            let roots = CrashCheckedCaPool::import_bundle(fs, &bundle)?;
            assert_eq!(roots.len(), 3);
            Ok(())
        },
        |fs, crash_op| {
            CrashCheckedCaPool::assert_pool_invariants(
                fs,
                &[(root_existing.clone(), blob_existing.clone())],
                Some((1_700_000_000, std::slice::from_ref(&root_existing))),
                crash_op,
            );
        },
    );
    assert!(
        import_report.crash_points_verified >= 20,
        "expected >= 20 syscalls for import_bundle, got {}",
        import_report.crash_points_verified
    );
    eprintln!(
        "[crash-model] import_bundle verified {} crash points",
        import_report.crash_points_verified
    );

    // 3. Conflicting existing manifest fails closed and is NEVER overwritten.
    let mut conflict_fs = FaultInjectingFs::new();
    let forged = PoolManifest {
        root_hex: root_new.clone(),
        total_bytes: 1,
        leaf_hexes: vec!["0".repeat(64)],
    };
    let forged_bytes = serde_json::to_vec(&forged).expect("encode forged");
    conflict_fs.seed_file(format!("manifests/{root_new}.json"), forged_bytes.clone());
    assert!(matches!(
        CrashCheckedCaPool::put_blob(&mut conflict_fs, &blob_new),
        Err(BaoFsError::AlreadyExists(_))
    ));
    assert_eq!(
        conflict_fs
            .read_file(&format!("manifests/{root_new}.json"))
            .expect("existing preserved"),
        forged_bytes
    );
}

#[test]
fn exhaustive_crash_points_pack_chunks_never_loses_a_single_chunk() {
    let blob_a = deterministic_blob(0x55, BAO_CHUNK_BYTES * 3 + 99);
    let blob_b = deterministic_blob(0x66, BAO_CHUNK_BYTES * 2 + 17);
    let root_a = compute_bao_root_hex(&blob_a);
    let root_b = compute_bao_root_hex(&blob_b);

    let report = verify_crash_points(
        || {
            let mut fs = FaultInjectingFs::new();
            CrashCheckedCaPool::put_blob(&mut fs, &blob_a).expect("put a");
            CrashCheckedCaPool::put_blob(&mut fs, &blob_b).expect("put b");
            CrashCheckedCaPool::pin_with_hold(&mut fs, &root_a, RetentionPolicy::indefinite_only())
                .expect("pin a");
            CrashCheckedCaPool::pin_with_hold(
                &mut fs,
                &root_b,
                RetentionPolicy::timed_hold(2_000_000_000).expect("hold b"),
            )
            .expect("pin b");
            fs
        },
        |fs| {
            let packed = CrashCheckedCaPool::pack_chunks(fs, "pack-0001")?;
            assert_eq!(packed, 7);
            Ok(())
        },
        |fs, crash_op| {
            // At EVERY single crash point `1..=N` (during `.baopack`, `.idx.json`, or loose unlinks),
            // BOTH blobs remain 100% readable and Merkle-verifiable with zero orphaned pack indices.
            CrashCheckedCaPool::assert_pool_invariants(
                fs,
                &[
                    (root_a.clone(), blob_a.clone()),
                    (root_b.clone(), blob_b.clone()),
                ],
                Some((1_700_000_000, &[root_a.clone(), root_b.clone()])),
                crash_op,
            );
        },
    );

    assert!(
        report.crash_points_verified >= 15,
        "expected >= 15 syscalls in pack_chunks, got {}",
        report.crash_points_verified
    );
    eprintln!(
        "[crash-model] pack_chunks verified {} crash points",
        report.crash_points_verified
    );
}

#[test]
fn exhaustive_crash_points_gc_unpinned_never_orphans_index_or_loses_compliance_hold() {
    let now = 1_750_000_000u64;
    let blob_indef_packed = deterministic_blob(0x71, BAO_CHUNK_BYTES * 2 + 10);
    let blob_held_loose = deterministic_blob(0x72, BAO_CHUNK_BYTES + 20);
    let blob_expired_packed = deterministic_blob(0x73, BAO_CHUNK_BYTES * 2 + 30);
    let blob_unpinned_loose = deterministic_blob(0x74, BAO_CHUNK_BYTES + 40);

    let root_indef = compute_bao_root_hex(&blob_indef_packed);
    let root_held = compute_bao_root_hex(&blob_held_loose);
    let root_expired = compute_bao_root_hex(&blob_expired_packed);
    let root_unpinned = compute_bao_root_hex(&blob_unpinned_loose);

    let report = verify_crash_points(
        || {
            let mut fs = FaultInjectingFs::new();
            // Pack 1 holds the indefinitely pinned blob (survives GC).
            CrashCheckedCaPool::put_blob(&mut fs, &blob_indef_packed).expect("put indef");
            CrashCheckedCaPool::pin_with_hold(
                &mut fs,
                &root_indef,
                RetentionPolicy::indefinite_only(),
            )
            .expect("pin indef");
            CrashCheckedCaPool::pack_chunks(&mut fs, "pack-live").expect("pack live");

            // Pack 2 holds the expired-hold blob (reclaimed by GC: `.idx.json` -> `.baopack`).
            CrashCheckedCaPool::put_blob(&mut fs, &blob_expired_packed).expect("put expired");
            CrashCheckedCaPool::pin_with_hold(
                &mut fs,
                &root_expired,
                RetentionPolicy::timed_hold(now - 100).expect("expired hold"),
            )
            .expect("pin expired");
            CrashCheckedCaPool::pack_chunks(&mut fs, "pack-dead").expect("pack dead");

            // Loose compliance-held blob (active hold -> MUST survive GC).
            CrashCheckedCaPool::put_blob(&mut fs, &blob_held_loose).expect("put held");
            CrashCheckedCaPool::pin_with_hold(
                &mut fs,
                &root_held,
                RetentionPolicy::timed_hold(now + 86_400).expect("active hold"),
            )
            .expect("pin held");
            // Extend hold monotonically before GC.
            CrashCheckedCaPool::extend_hold(&mut fs, &root_held, now + 172_800)
                .expect("extend hold");

            // Loose unpinned blob (reclaimed by GC).
            CrashCheckedCaPool::put_blob(&mut fs, &blob_unpinned_loose).expect("put unpinned");
            let _ = &root_unpinned;
            fs
        },
        |fs| {
            let summary = CrashCheckedCaPool::gc_unpinned(fs, now)?;
            assert_eq!(summary.removed_manifests, 2);
            assert_eq!(summary.removed_packs, 1);
            assert_eq!(summary.removed_loose_chunks, 2);
            assert!(!fs.exists("packs/pack-dead.idx.json"));
            assert!(!fs.exists("packs/pack-dead.baopack"));
            assert!(fs.exists("packs/pack-live.idx.json"));
            assert!(fs.exists("packs/pack-live.baopack"));
            Ok(())
        },
        |fs, crash_op| {
            // At EVERY single crash point `1..=N`:
            // - ZERO orphaned `.idx.json` referencing a missing `.baopack`
            // - Indefinite-pinned blob AND compliance-held blob are 100% intact & verifiable
            CrashCheckedCaPool::assert_pool_invariants(
                fs,
                &[
                    (root_indef.clone(), blob_indef_packed.clone()),
                    (root_held.clone(), blob_held_loose.clone()),
                ],
                Some((now, &[root_indef.clone(), root_held.clone()])),
                crash_op,
            );
        },
    );

    assert!(
        report.crash_points_verified >= 10,
        "expected >= 10 syscalls in gc_unpinned, got {}",
        report.crash_points_verified
    );
    eprintln!(
        "[crash-model] gc_unpinned verified {} crash points",
        report.crash_points_verified
    );
}

#[test]
fn exhaustive_crash_points_pin_and_extend_hold_are_monotonic() {
    let blob = deterministic_blob(0x99, 2_048);
    let root = compute_bao_root_hex(&blob);
    let initial_until = 1_800_000_000u64;
    let extended_until = 1_900_000_000u64;

    let report = verify_crash_points(
        || {
            let mut fs = FaultInjectingFs::new();
            CrashCheckedCaPool::put_blob(&mut fs, &blob).expect("put blob");
            CrashCheckedCaPool::pin_with_hold(
                &mut fs,
                &root,
                RetentionPolicy::timed_hold(initial_until).expect("initial hold"),
            )
            .expect("pin initial");
            fs
        },
        |fs| CrashCheckedCaPool::extend_hold(fs, &root, extended_until),
        |fs, crash_op| {
            CrashCheckedCaPool::assert_pool_invariants(
                fs,
                &[(root.clone(), blob.clone())],
                Some((initial_until - 1, std::slice::from_ref(&root))),
                crash_op,
            );
            let pins = CrashCheckedCaPool::load_pins(fs).expect("pins valid");
            let policy = pins.pins.get(&root).expect("pin present");
            assert!(
                policy.hold_until_epoch_secs >= Some(initial_until),
                "crash op #{crash_op}: hold was weakened below {initial_until}"
            );
        },
    );
    assert!(report.crash_points_verified >= 3);
    eprintln!(
        "[crash-model] pin/extend_hold verified {} crash points",
        report.crash_points_verified
    );
}

#[test]
fn crash_model_checker_detects_buggy_unlink_order_regression() {
    // Negative control: prove `verify_crash_points` catches the classic GC bug where `.baopack`
    // is unlinked BEFORE `.idx.json`, leaving an orphaned `.idx.json` on power loss!
    let result = std::panic::catch_unwind(|| {
        verify_crash_points(
            || {
                let mut fs = FaultInjectingFs::new();
                fs.seed_file("packs/bad.baopack", vec![1, 2, 3, 4]);
                fs.seed_file(
                    "packs/bad.idx.json",
                    br#"{"pack_id":"bad","entries":{}}"#.to_vec(),
                );
                fs
            },
            |fs| {
                // BUGGY order: removes data file BEFORE index file!
                fs.remove_file("packs/bad.baopack")?;
                fs.remove_file("packs/bad.idx.json")?;
                fs.sync_dir("packs")
            },
            |fs, crash_op| {
                CrashCheckedCaPool::assert_pool_invariants(fs, &[], None, crash_op);
            },
        );
    });
    assert!(
        result.is_err(),
        "model checker MUST catch orphaned .idx.json when .baopack is unlinked first"
    );
}
