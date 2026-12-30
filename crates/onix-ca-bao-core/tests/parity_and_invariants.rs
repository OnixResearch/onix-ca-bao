use onix_ca_bao_core::{
    blake3_hex, build_inclusion_proof_from_leaf_digests, build_inclusion_proof_from_leaf_hexes,
    build_length_prefixed_aad, compute_bao_leaf_hexes, compute_bao_root_bytes,
    compute_bao_root_hex, derive_192bit_xchacha_nonce, derive_envelope_subkey, encode_blake3_hex,
    expected_chunk_count, expected_chunk_len, expected_sibling_count, finalize_bao_root,
    finalize_bao_root_opt, fold_bao_root_from_leaf_digests, fold_bao_root_from_leaf_hexes,
    hash_bao_leaf, hash_bao_parent, is_canonical_blake3_hex, is_leading_ca_uri_obfuscation,
    monotonic_96bit_nonce, parse_canonical_ca_uri, validate_inclusion_proof_geometry,
    verify_inclusion_proof_bytes, BaoChunkBitset, BaoCoreError, BaoInclusionProofCore,
    BaoProofSibling, BoundedBTreeMap, BoundedStr, BoundedVec, EnvelopeSalt, RetentionPolicy,
    WireRetentionPolicy, BAO_CHUNK_BYTES, BAO_LEAF_DOMAIN, BAO_PARENT_DOMAIN, BAO_ROOT_DOMAIN,
    EMPTY_BAO_ROOT_BLAKE3, EMPTY_CONTENT_BLAKE3, MAX_BAO_BITSET_CHUNKS,
    MAX_INCLUSION_PROOF_SIBLINGS, MAX_SANE_UNIX_EPOCH_SECS,
};

fn deterministic_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(41).wrapping_add(17)) % 251) as u8)
        .collect()
}

/// Independent reference implementation matching the exact `ca-bao.16k.v1` wire specification
/// (4-byte little-endian `u32` `tree_level`, promote-unpaired binary folding).
fn reference_ca_bao_root(data: &[u8]) -> String {
    let total_bytes = data.len() as u64;
    let mut level: Vec<[u8; 32]> = data
        .chunks(16_384)
        .enumerate()
        .map(|(idx, chunk)| {
            let mut h = blake3::Hasher::new();
            h.update(b"ca-bao.16k.leaf.v1\0");
            h.update(&(idx as u64).to_le_bytes());
            h.update(&(chunk.len() as u64).to_le_bytes());
            h.update(chunk);
            *h.finalize().as_bytes()
        })
        .collect();
    let total_chunks = level.len() as u64;
    let mut tree_level: u32 = 0;
    while level.len() > 1 {
        let mut next = Vec::new();
        let (pairs, remainder) = level.as_chunks::<2>();
        for (pair_index, pair) in (0_u64..).zip(pairs) {
            let mut h = blake3::Hasher::new();
            h.update(b"ca-bao.16k.parent.v1\0");
            h.update(&tree_level.to_le_bytes());
            h.update(&pair_index.to_le_bytes());
            h.update(&pair[0]);
            h.update(&pair[1]);
            next.push(*h.finalize().as_bytes());
        }
        if let Some(unpaired) = remainder.first() {
            next.push(*unpaired);
        }
        level = next;
        tree_level += 1;
    }
    let mut root_h = blake3::Hasher::new();
    root_h.update(b"ca-bao.16k.root.v1\0");
    root_h.update(&total_bytes.to_le_bytes());
    root_h.update(&total_chunks.to_le_bytes());
    if let Some(top) = level.first() {
        root_h.update(top);
    }
    root_h.finalize().to_hex().to_string()
}

#[test]
fn empty_blob_digests_match_canonical_vectors_bit_for_bit() {
    assert_eq!(blake3_hex(&[]), EMPTY_CONTENT_BLAKE3);
    assert_eq!(compute_bao_root_hex(&[]), EMPTY_BAO_ROOT_BLAKE3);
    assert_eq!(reference_ca_bao_root(&[]), EMPTY_BAO_ROOT_BLAKE3);
    assert_eq!(
        encode_blake3_hex(&finalize_bao_root_opt(None, 0, 0)),
        EMPTY_BAO_ROOT_BLAKE3
    );
    assert_eq!(
        encode_blake3_hex(&fold_bao_root_from_leaf_digests(&[], 0).expect("empty fold")),
        EMPTY_BAO_ROOT_BLAKE3
    );
    let empty_hexes: Vec<String> = Vec::new();
    assert_eq!(
        fold_bao_root_from_leaf_hexes(&empty_hexes, 0).expect("empty hex fold"),
        EMPTY_BAO_ROOT_BLAKE3
    );
    assert_eq!(expected_chunk_count(0), 0);
    assert_eq!(
        expected_chunk_len(0, 0),
        Err(BaoCoreError::ChunkIndexOutOfBounds {
            chunk_index: 0,
            total_chunks: 0
        })
    );
}

#[test]
fn domain_tags_and_multilevel_merkle_parity_match_reference() {
    assert_eq!(BAO_CHUNK_BYTES, 16_384);
    assert_eq!(BAO_LEAF_DOMAIN, b"ca-bao.16k.leaf.v1\0");
    assert_eq!(BAO_PARENT_DOMAIN, b"ca-bao.16k.parent.v1\0");
    assert_eq!(BAO_ROOT_DOMAIN, b"ca-bao.16k.root.v1\0");

    let sizes = [
        0usize,
        1,
        777,
        BAO_CHUNK_BYTES,
        BAO_CHUNK_BYTES + 1,
        BAO_CHUNK_BYTES * 2 + 777, // 3 chunks (odd level 0)
        BAO_CHUNK_BYTES * 4 + 123, // 5 chunks (odd level 0 + odd level 2)
        BAO_CHUNK_BYTES * 6 + 999, // 7 chunks (odd at levels 0 and 1)
        BAO_CHUNK_BYTES * 8 + 1,   // 9 chunks
        BAO_CHUNK_BYTES * 16 + 42, // 17 chunks
        BAO_CHUNK_BYTES * 64,      // 64 chunks (1 MiB, depth 6)
    ];

    for size in sizes {
        let data = deterministic_payload(size);
        let expected = reference_ca_bao_root(&data);
        let actual_hex = compute_bao_root_hex(&data);
        let actual_bytes = compute_bao_root_bytes(&data);
        assert_eq!(actual_hex, expected, "parity mismatch at size={size}");
        assert_eq!(encode_blake3_hex(&actual_bytes), expected);

        let leaf_hexes = compute_bao_leaf_hexes(&data);
        let folded_hex =
            fold_bao_root_from_leaf_hexes(&leaf_hexes, size as u64).expect("fold from leaf hexes");
        assert_eq!(folded_hex, expected, "folded hex mismatch at size={size}");
    }
}

#[test]
fn odd_and_even_tree_inclusion_proofs_verify_and_reject_tampering() {
    let chunk_counts = [1usize, 2, 3, 4, 5, 7, 9, 13, 17, 64];
    for chunks in chunk_counts {
        let total_len = (chunks - 1) * BAO_CHUNK_BYTES + 321;
        let payload = deterministic_payload(total_len);
        let root_hex = compute_bao_root_hex(&payload);
        let leaf_hexes = compute_bao_leaf_hexes(&payload);
        let leaf_digests: Vec<[u8; 32]> = payload
            .chunks(BAO_CHUNK_BYTES)
            .enumerate()
            .map(|(i, c)| hash_bao_leaf(i as u64, c))
            .collect();

        for chunk_idx in 0..(chunks as u64) {
            let proof =
                build_inclusion_proof_from_leaf_digests(&leaf_digests, total_len as u64, chunk_idx)
                    .expect("build proof");
            let proof_from_hex =
                build_inclusion_proof_from_leaf_hexes(&leaf_hexes, total_len as u64, chunk_idx)
                    .expect("build proof from hex");
            assert_eq!(proof, proof_from_hex);
            assert_eq!(proof.bao_root_hex, root_hex);
            assert_eq!(
                proof.siblings.len(),
                expected_sibling_count(chunk_idx, chunks as u64)
            );

            let start = (chunk_idx as usize) * BAO_CHUNK_BYTES;
            let len = expected_chunk_len(total_len as u64, chunk_idx).expect("expected len");
            let slice = &payload[start..start + len];
            verify_inclusion_proof_bytes(&proof, slice).expect("valid chunk proof verifies");
        }
    }

    // Specific promote-unpaired sibling counts:
    assert_eq!(expected_sibling_count(2, 3), 1);
    assert_eq!(expected_sibling_count(0, 3), 2);
    assert_eq!(expected_sibling_count(4, 5), 1);
    assert_eq!(expected_sibling_count(6, 7), 2);
    assert_eq!(expected_sibling_count(37, 64), 6);

    // Structural and cryptographic tamper checks on 7-chunk tree.
    let payload = deterministic_payload(BAO_CHUNK_BYTES * 6 + 555);
    let leaf_hexes = compute_bao_leaf_hexes(&payload);
    let base = build_inclusion_proof_from_leaf_hexes(&leaf_hexes, payload.len() as u64, 2)
        .expect("build base proof");
    let slice = &payload[BAO_CHUNK_BYTES * 2..BAO_CHUNK_BYTES * 3];

    // 1-bit slice tamper fails closed.
    let mut bad_slice = slice.to_vec();
    bad_slice[1234] ^= 0x01;
    assert!(matches!(
        verify_inclusion_proof_bytes(&base, &bad_slice),
        Err(BaoCoreError::ProofRootMismatch { .. })
    ));

    // Wrong slice length fails closed.
    assert!(matches!(
        verify_inclusion_proof_bytes(&base, &slice[..slice.len() - 1]),
        Err(BaoCoreError::ChunkLengthMismatch { .. })
    ));

    // Flipped orientation fails closed.
    let mut bad_side = base.clone();
    bad_side.siblings[0].is_left_sibling = !bad_side.siblings[0].is_left_sibling;
    assert!(matches!(
        verify_inclusion_proof_bytes(&bad_side, slice),
        Err(BaoCoreError::ProofSiblingGeometryMismatch { .. })
    ));

    // Tampered tree_level fails closed.
    let mut bad_level = base.clone();
    bad_level.siblings[0].tree_level = 9;
    assert!(matches!(
        verify_inclusion_proof_bytes(&bad_level, slice),
        Err(BaoCoreError::ProofSiblingLevelMismatch { .. })
    ));

    // Tampered pair_index fails closed.
    let mut bad_pair = base.clone();
    bad_pair.siblings[0].pair_index += 1;
    assert!(matches!(
        verify_inclusion_proof_bytes(&bad_pair, slice),
        Err(BaoCoreError::ProofSiblingGeometryMismatch { .. })
    ));

    // Missing sibling fails closed.
    let mut truncated = base.clone();
    truncated.siblings.pop();
    assert!(matches!(
        verify_inclusion_proof_bytes(&truncated, slice),
        Err(BaoCoreError::ProofSiblingCountMismatch { .. })
    ));

    // Extra trailing sibling fails closed.
    let mut extra = base.clone();
    let dup = extra.siblings[0].clone();
    extra.siblings.push(dup);
    assert!(matches!(
        verify_inclusion_proof_bytes(&extra, slice),
        Err(BaoCoreError::ProofSiblingCountMismatch { .. })
    ));

    // Over-depth (>64 siblings) fails closed.
    let oversized_siblings = vec![
        BaoProofSibling {
            tree_level: 0,
            pair_index: 0,
            is_left_sibling: false,
            hash_hex: String::from(EMPTY_CONTENT_BLAKE3),
        };
        MAX_INCLUSION_PROOF_SIBLINGS + 1
    ];
    assert_eq!(
        validate_inclusion_proof_geometry(payload.len() as u64, 7, 2, &oversized_siblings),
        Err(BaoCoreError::ProofDepthExceeded {
            actual: 65,
            max: 64
        })
    );

    // Empty blob proof rejected.
    assert_eq!(
        build_inclusion_proof_from_leaf_digests(&[], 0, 0),
        Err(BaoCoreError::EmptyBlobProofUnsupported)
    );

    // Direct parent/root helpers match.
    let l = hash_bao_leaf(0, b"left");
    let r = hash_bao_leaf(1, b"right");
    let p = hash_bao_parent(0, 0, &l, &r);
    let root = finalize_bao_root(&p, (BAO_CHUNK_BYTES + 5) as u64, 2);
    let folded = fold_bao_root_from_leaf_digests(&[l, r], (BAO_CHUNK_BYTES + 5) as u64)
        .expect("fold 2 leaves");
    assert_eq!(root, folded);
    assert!(is_canonical_blake3_hex(&encode_blake3_hex(&root)));
    assert!(!is_canonical_blake3_hex(
        &encode_blake3_hex(&root).to_uppercase()
    ));
}

#[test]
fn bitset_invariants_and_hostile_bounds() {
    for count in 0u64..=17 {
        let empty = BaoChunkBitset::try_empty(count).expect("empty");
        empty.validate().expect("valid empty");
        assert_eq!(empty.present_count(), 0);
        assert_eq!(empty.is_complete(), count == 0);
        assert_eq!(
            empty.try_missing_chunk_indices().expect("missing"),
            (0..count).collect::<Vec<_>>()
        );

        let full = BaoChunkBitset::try_full(count).expect("full");
        full.validate().expect("valid full");
        assert_eq!(full.present_count(), count);
        assert!(full.is_complete());
        assert!(full
            .try_missing_chunk_indices()
            .expect("none missing")
            .is_empty());
        assert_eq!(full.have_fraction(), 1.0);
    }

    let mut bs = BaoChunkBitset::try_from_present_indices(13, &[0, 3, 7, 8, 12]).expect("from idx");
    assert_eq!(bs.present_count(), 5);
    assert!(!bs.is_complete());
    assert!(bs.contains(12));
    assert!(!bs.contains(13));
    assert!(!bs.try_set(13).expect("oob set"));
    assert!(bs.try_clear(7).expect("clear 7"));
    assert!(!bs.contains(7));
    assert_eq!(bs.present_count(), 4);
    assert_eq!(
        bs.try_missing_chunk_indices().expect("missing"),
        vec![1, 2, 4, 5, 6, 7, 9, 10, 11]
    );

    let full13 = BaoChunkBitset::try_full(13).expect("full 13");
    assert_eq!(
        full13.try_missing_relative_to(&bs).expect("diff"),
        vec![1, 2, 4, 5, 6, 7, 9, 10, 11]
    );

    // Non-zero padding bits rejected.
    let bad_pad = BaoChunkBitset {
        chunk_count: 13,
        bits: vec![0xFF, 0xFF],
    };
    assert!(matches!(
        bad_pad.validate(),
        Err(BaoCoreError::InvalidBitsetPadding { .. })
    ));
    assert!(!bad_pad.is_complete());

    // Hostile chunk counts rejected in O(1) without allocating.
    for hostile in [MAX_BAO_BITSET_CHUNKS + 1, 1u64 << 35, u64::MAX] {
        assert!(matches!(
            BaoChunkBitset::expected_byte_len(hostile),
            Err(BaoCoreError::BitsetChunkCountExceeded { .. })
        ));
        assert!(matches!(
            BaoChunkBitset::try_empty(hostile),
            Err(BaoCoreError::BitsetChunkCountExceeded { .. })
        ));
        assert!(matches!(
            BaoChunkBitset::try_full(hostile),
            Err(BaoCoreError::BitsetChunkCountExceeded { .. })
        ));
        let wire = BaoChunkBitset {
            chunk_count: hostile,
            bits: Vec::new(),
        };
        assert!(matches!(
            wire.validate(),
            Err(BaoCoreError::BitsetChunkCountExceeded { .. })
        ));
        assert!(matches!(
            wire.try_missing_chunk_indices(),
            Err(BaoCoreError::BitsetChunkCountExceeded { .. })
        ));
        assert!(!wire.contains(0));
        assert_eq!(wire.present_count(), 0);
        assert!(!wire.is_complete());
    }
}

#[test]
fn retention_policy_exhaustive_lattice_monotonicity_and_wire_migration() {
    let deadlines = [
        None,
        Some(0),
        Some(100),
        Some(200),
        Some(500),
        Some(MAX_SANE_UNIX_EPOCH_SECS),
    ];
    let mut policies = Vec::new();
    for indefinite in [false, true] {
        for hold_until_epoch_secs in deadlines {
            policies.push(RetentionPolicy {
                indefinite,
                hold_until_epoch_secs,
            });
        }
    }
    let timestamps = [
        0u64,
        1,
        99,
        100,
        101,
        199,
        200,
        201,
        499,
        500,
        501,
        MAX_SANE_UNIX_EPOCH_SECS,
    ];

    // Idempotence & expire_hold_at invariants for every single policy x timestamp.
    for &a in &policies {
        assert_eq!(a.merge_monotonic(a), a);
        if !a.indefinite && a.hold_until_epoch_secs.is_none() {
            assert_eq!(a.validate(), Err(BaoCoreError::VacuousRetentionPolicy));
        } else {
            a.validate().expect("non-vacuous sane policy validates");
        }
        for &now in &timestamps {
            assert_eq!(a.can_unpin_at(now), !a.has_active_hold_at(now));
            assert_eq!(
                a.survives_gc_at(now),
                a.indefinite || a.has_active_hold_at(now)
            );
            let expired = a.expire_hold_at(now);
            assert_eq!(expired.is_some(), a.survives_gc_at(now));
            if a.has_active_hold_at(now) {
                assert_eq!(expired, Some(a));
            } else if a.indefinite {
                assert_eq!(expired, Some(RetentionPolicy::indefinite_only()));
            } else {
                assert_eq!(expired, None);
            }
        }
    }

    // Commutativity and monotonicity for all pairs (144 pairs x 12 timestamps).
    for &a in &policies {
        for &b in &policies {
            let ab = a.merge_monotonic(b);
            let ba = b.merge_monotonic(a);
            assert_eq!(ab, ba, "merge_monotonic must be commutative");
            for &now in &timestamps {
                assert_eq!(
                    ab.has_active_hold_at(now),
                    a.has_active_hold_at(now) || b.has_active_hold_at(now)
                );
                assert_eq!(
                    ab.survives_gc_at(now),
                    a.survives_gc_at(now) || b.survives_gc_at(now)
                );
                assert_eq!(
                    ab.can_unpin_at(now),
                    a.can_unpin_at(now) && b.can_unpin_at(now)
                );
            }
        }
    }

    // Associativity for all triples (1,728 triples).
    for &a in &policies {
        for &b in &policies {
            for &c in &policies {
                assert_eq!(
                    a.merge_monotonic(b).merge_monotonic(c),
                    a.merge_monotonic(b.merge_monotonic(c)),
                    "merge_monotonic must be associative"
                );
            }
        }
    }

    // Concrete directional boundary checks (kills `>` -> `<` / `>=` / `==` mutants).
    let timed_200 = RetentionPolicy::timed_hold(200).expect("timed hold 200");
    assert!(timed_200.has_active_hold_at(199));
    assert!(!timed_200.can_unpin_at(199));
    assert!(timed_200.survives_gc_at(199));
    assert_eq!(timed_200.expire_hold_at(199), Some(timed_200));

    assert!(!timed_200.has_active_hold_at(200));
    assert!(timed_200.can_unpin_at(200));
    assert!(!timed_200.survives_gc_at(200));
    assert_eq!(timed_200.expire_hold_at(200), None);

    assert!(!timed_200.has_active_hold_at(201));
    assert!(timed_200.can_unpin_at(201));
    assert!(!timed_200.survives_gc_at(201));
    assert_eq!(timed_200.expire_hold_at(201), None);

    let timed_100 = RetentionPolicy::timed_hold(100).expect("timed hold 100");
    assert_eq!(timed_100.merge_monotonic(timed_200), timed_200);
    assert_eq!(timed_200.merge_monotonic(timed_100), timed_200);

    let indef = RetentionPolicy::indefinite_only();
    assert!(!indef.has_active_hold_at(0));
    assert!(indef.can_unpin_at(0));
    assert!(indef.survives_gc_at(MAX_SANE_UNIX_EPOCH_SECS));
    assert_eq!(indef.expire_hold_at(MAX_SANE_UNIX_EPOCH_SECS), Some(indef));

    let both = indef.merge_monotonic(timed_200);
    assert!(both.has_active_hold_at(199));
    assert!(!both.can_unpin_at(199));
    assert_eq!(both.expire_hold_at(199), Some(both));
    assert!(!both.has_active_hold_at(200));
    assert!(both.can_unpin_at(200));
    assert!(both.survives_gc_at(200));
    assert_eq!(both.expire_hold_at(200), Some(indef));

    // WireRetentionPolicy legacy migration & fail-closed vacuous rejection.
    let legacy_indef: WireRetentionPolicy = serde_json::from_str("{}").expect("legacy indef");
    assert_eq!(
        RetentionPolicy::try_from(legacy_indef).expect("migrates to indefinite"),
        RetentionPolicy::indefinite_only()
    );

    let legacy_timed: WireRetentionPolicy =
        serde_json::from_str(r#"{"hold_until_epoch_secs": 1700000000}"#).expect("legacy timed");
    assert_eq!(
        RetentionPolicy::try_from(legacy_timed).expect("migrates to timed"),
        RetentionPolicy::timed_hold(1_700_000_000).expect("timed hold")
    );

    let explicit_vacuous: WireRetentionPolicy =
        serde_json::from_str(r#"{"indefinite": false, "hold_until_epoch_secs": null}"#)
            .expect("wire parses");
    assert_eq!(
        RetentionPolicy::try_from(explicit_vacuous),
        Err(BaoCoreError::VacuousRetentionPolicy)
    );

    let out_of_range: WireRetentionPolicy =
        serde_json::from_str(r#"{"hold_until_epoch_secs": 32503680001}"#).expect("wire parses");
    assert!(matches!(
        RetentionPolicy::try_from(out_of_range),
        Err(BaoCoreError::TimestampOutOfRange { .. })
    ));

    // Unknown fields rejected via deny_unknown_fields.
    assert!(serde_json::from_str::<RetentionPolicy>(
        r#"{"indefinite":true,"hold_until_epoch_secs":null,"extra":1}"#
    )
    .is_err());
    assert!(serde_json::from_str::<WireRetentionPolicy>(r#"{"extra":1}"#).is_err());
}

#[test]
fn envelope_salt_subkey_aad_and_nonce_properties() {
    let salt_a =
        EnvelopeSalt::from_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .expect("valid salt a");
    let salt_b =
        EnvelopeSalt::from_hex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
            .expect("valid salt b");
    assert_eq!(
        salt_a.to_hex(),
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
    assert_eq!(
        EnvelopeSalt::from_hex("0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef"),
        Err(BaoCoreError::InvalidEnvelopeSaltHex)
    );
    assert_eq!(
        EnvelopeSalt::from_hex("short"),
        Err(BaoCoreError::InvalidEnvelopeSaltHex)
    );

    let master_1 = [0x11u8; 32];
    let master_2 = [0x22u8; 32];
    let domain = b"test.cbao-subkey.v1\0";

    let k1 = derive_envelope_subkey(&master_1, domain, &[b"ws", b"k1", salt_a.as_bytes()]);
    let k2 = derive_envelope_subkey(&master_1, domain, &[b"ws", b"k1", salt_b.as_bytes()]);
    let k3 = derive_envelope_subkey(&master_2, domain, &[b"ws", b"k1", salt_a.as_bytes()]);
    // Length-prefixing prevents boundary ambiguity ("ab"+"c" != "a"+"bc").
    let ka = derive_envelope_subkey(&master_1, domain, &[b"ab", b"c", salt_a.as_bytes()]);
    let kb = derive_envelope_subkey(&master_1, domain, &[b"a", b"bc", salt_a.as_bytes()]);

    assert_ne!(k1, k2);
    assert_ne!(k1, k3);
    assert_ne!(ka, kb);
    assert_eq!(format!("{k1:?}"), "ZeroizingSubkey([REDACTED])");

    // AAD exact byte encoding check.
    let aad = build_length_prefixed_aad(b"aad.v1\0", &[b"abc", b""], &[7, 42]);
    let mut expected_aad = Vec::new();
    expected_aad.extend_from_slice(b"aad.v1\0");
    expected_aad.extend_from_slice(&3u64.to_le_bytes());
    expected_aad.extend_from_slice(b"abc");
    expected_aad.extend_from_slice(&0u64.to_le_bytes());
    expected_aad.extend_from_slice(&7u64.to_le_bytes());
    expected_aad.extend_from_slice(&42u64.to_le_bytes());
    assert_eq!(aad, expected_aad);

    // 96-bit monotonic nonce check.
    assert_eq!(
        monotonic_96bit_nonce(0x0102_0304_0506_0708),
        [0, 0, 0, 0, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
    );

    // 192-bit XChaCha nonce sensitivity.
    let n0 = derive_192bit_xchacha_nonce(b"nonce.v1\0", &salt_a, 0);
    let n1 = derive_192bit_xchacha_nonce(b"nonce.v1\0", &salt_a, 1);
    let n2 = derive_192bit_xchacha_nonce(b"nonce.v1\0", &salt_b, 0);
    assert_ne!(n0, n1);
    assert_ne!(n0, n2);
}

#[test]
fn ca_uri_obfuscation_and_canonical_parsing_matrix() {
    let valid_uri = format!("ca://{EMPTY_BAO_ROOT_BLAKE3}");
    assert_eq!(
        parse_canonical_ca_uri(&valid_uri),
        Ok(Some(EMPTY_BAO_ROOT_BLAKE3))
    );

    // Normal prose and unrelated strings are ignored as Ok(None).
    for benign in [
        "",
        "hello world",
        &format!("See {valid_uri}"),
        &format!("   See {valid_uri}"),
        "https://example.com/path",
        "ca:/single-slash",
        "cache://something",
    ] {
        assert_eq!(
            parse_canonical_ca_uri(benign),
            Ok(None),
            "benign string should return Ok(None): {benign:?}"
        );
    }

    // Leading White_Space, Cc, and Cf obfuscation characters MUST be rejected.
    let obfuscation_chars = [
        ' ',
        '\t',
        '\n',
        '\r',
        '\u{000B}',
        '\u{000C}',
        '\u{00A0}',
        '\u{2000}',
        '\u{3000}',
        '\u{0000}',
        '\u{001F}',
        '\u{007F}',
        '\u{0085}',
        '\u{00AD}',
        '\u{034F}',
        '\u{061C}',
        '\u{180E}',
        '\u{200B}',
        '\u{200C}',
        '\u{200D}',
        '\u{200E}',
        '\u{200F}',
        '\u{202A}',
        '\u{202E}',
        '\u{2060}',
        '\u{2066}',
        '\u{2069}',
        '\u{FEFF}',
        '\u{E0001}',
    ];
    for ch in obfuscation_chars {
        assert!(
            is_leading_ca_uri_obfuscation(ch),
            "expected U+{:04X} to be classified as obfuscation",
            ch as u32
        );
        let smuggled = format!("{ch}{valid_uri}");
        assert!(
            matches!(
                parse_canonical_ca_uri(&smuggled),
                Err(BaoCoreError::InvalidCaUri { .. })
            ),
            "leading U+{:04X} before ca:// must fail closed",
            ch as u32
        );
        let smuggled_upper = format!("{ch}CA://{EMPTY_BAO_ROOT_BLAKE3}");
        assert!(
            matches!(
                parse_canonical_ca_uri(&smuggled_upper),
                Err(BaoCoreError::InvalidCaUri { .. })
            ),
            "leading U+{:04X} before CA:// must fail closed",
            ch as u32
        );
    }

    // Case-folded scheme and malformed digests MUST fail closed.
    for invalid in [
        format!("CA://{EMPTY_BAO_ROOT_BLAKE3}"),
        format!("Ca://{EMPTY_BAO_ROOT_BLAKE3}"),
        format!("cA://{EMPTY_BAO_ROOT_BLAKE3}"),
        format!("ca://{}", EMPTY_BAO_ROOT_BLAKE3.to_uppercase()),
        format!("ca://{EMPTY_BAO_ROOT_BLAKE3} "),
        format!("ca://{EMPTY_BAO_ROOT_BLAKE3}\u{200B}"),
        format!("ca://{}", &EMPTY_BAO_ROOT_BLAKE3[..63]),
        format!("ca://{EMPTY_BAO_ROOT_BLAKE3}0"),
        String::from("ca://../etc/passwd"),
        String::from("ca://"),
    ] {
        assert!(
            matches!(
                parse_canonical_ca_uri(&invalid),
                Err(BaoCoreError::InvalidCaUri { .. })
            ),
            "invalid ca:// URI must fail closed: {invalid:?}"
        );
    }

    // Proof core JSON roundtrip & deny_unknown_fields.
    let payload = deterministic_payload(BAO_CHUNK_BYTES * 3);
    let leaves = compute_bao_leaf_hexes(&payload);
    let proof =
        build_inclusion_proof_from_leaf_hexes(&leaves, payload.len() as u64, 1).expect("proof");
    let json = serde_json::to_string(&proof).expect("serialize proof");
    let decoded: BaoInclusionProofCore = serde_json::from_str(&json).expect("deserialize proof");
    assert_eq!(decoded, proof);
    assert!(
        serde_json::from_str::<BaoInclusionProofCore>(&json.replace('}', r#","unknown":1}"#))
            .is_err()
    );
}

#[test]
fn bounded_containers_enforce_limits_and_streaming_deserialization() {
    use std::borrow::Borrow;
    use std::collections::BTreeMap;

    // BoundedStr boundary checks and conversions.
    assert_eq!(BoundedStr::<4>::max_bytes(), 4);
    let empty_s = BoundedStr::<4>::default();
    assert!(empty_s.is_empty());
    assert_eq!(empty_s.len(), 0);
    assert_eq!(empty_s.as_str(), "");
    assert_eq!(&*empty_s, "");
    assert_eq!(empty_s.as_ref(), "");
    assert_eq!(<BoundedStr<4> as Borrow<str>>::borrow(&empty_s), "");
    assert_eq!(format!("{empty_s}"), "");

    let ok_s = BoundedStr::<4>::new(String::from("abcd")).expect("exact max");
    assert_eq!(ok_s.as_str(), "abcd");
    assert_eq!(&*ok_s, "abcd");
    assert_eq!(ok_s.as_ref(), "abcd");
    assert_eq!(<BoundedStr<4> as Borrow<str>>::borrow(&ok_s), "abcd");
    assert_eq!(format!("{ok_s}"), "abcd");
    assert_eq!(ok_s.len(), 4);
    assert!(!ok_s.is_empty());
    assert_eq!(ok_s.clone().into_inner(), "abcd");
    assert_eq!(
        BoundedStr::<4>::try_from("abcd").expect("try_from &str"),
        ok_s
    );
    assert_eq!(
        BoundedStr::<4>::try_from(String::from("abcd")).expect("try_from String"),
        ok_s
    );
    assert_eq!(
        BoundedStr::<4>::new(String::from("abcde")),
        Err(BaoCoreError::BoundedCapacityExceeded {
            kind: "BoundedStr",
            max: 4,
        })
    );
    assert_eq!(
        BoundedStr::<4>::try_from_str("abcde"),
        Err(BaoCoreError::BoundedCapacityExceeded {
            kind: "BoundedStr",
            max: 4,
        })
    );
    let ok_json = serde_json::to_string(&ok_s).expect("serialize BoundedStr");
    assert_eq!(ok_json, "\"abcd\"");
    let decoded_s: BoundedStr<4> = serde_json::from_str(&ok_json).expect("deser BoundedStr");
    assert_eq!(decoded_s, ok_s);
    assert!(serde_json::from_str::<BoundedStr<4>>("\"abcde\"").is_err());
    // Escaped string triggers visit_string / scratch path in serde_json.
    let escaped: BoundedStr<4> = serde_json::from_str(r#""a\nb\t""#).expect("escaped 4 bytes");
    assert_eq!(escaped.as_str(), "a\nb\t");
    assert!(serde_json::from_str::<BoundedStr<4>>(r#""a\nb\tc""#).is_err());
    // Owned Value deserializer exercises visit_string directly.
    let val_ok = serde_json::Value::String(String::from("abcd"));
    let val_bad = serde_json::Value::String(String::from("abcde"));
    assert_eq!(
        serde_json::from_value::<BoundedStr<4>>(val_ok).expect("owned string ok"),
        ok_s
    );
    assert!(serde_json::from_value::<BoundedStr<4>>(val_bad).is_err());
    // Zero-capacity BoundedStr only accepts empty string.
    assert_eq!(
        serde_json::from_str::<BoundedStr<0>>("\"\"").expect("empty 0-bound"),
        BoundedStr::<0>::default()
    );
    assert!(serde_json::from_str::<BoundedStr<0>>("\"a\"").is_err());

    // BoundedVec boundary checks and streaming deserialization.
    assert_eq!(BoundedVec::<u32, 3>::max_len(), 3);
    let mut bv = BoundedVec::<u32, 3>::default();
    assert!(bv.is_empty());
    assert_eq!(bv.len(), 0);
    bv.try_push(10).expect("push 1");
    bv.try_push(20).expect("push 2");
    bv.try_push(30).expect("push 3");
    assert_eq!(
        bv.try_push(40),
        Err(BaoCoreError::BoundedCapacityExceeded {
            kind: "BoundedVec",
            max: 3,
        })
    );
    assert_eq!(bv.as_slice(), &[10, 20, 30]);
    assert_eq!(&*bv, &[10, 20, 30]);
    assert_eq!(bv.as_ref(), &[10, 20, 30]);
    assert_eq!(bv.len(), 3);
    assert!(!bv.is_empty());
    assert_eq!(
        BoundedVec::<u32, 3>::try_from(vec![10, 20, 30]).expect("try_from vec"),
        bv
    );
    assert_eq!(
        BoundedVec::<u32, 3>::new(vec![1, 2, 3, 4]),
        Err(BaoCoreError::BoundedCapacityExceeded {
            kind: "BoundedVec",
            max: 3,
        })
    );
    let bv_json = serde_json::to_string(&bv).expect("serialize BoundedVec");
    assert_eq!(bv_json, "[10,20,30]");
    let bv_dec: BoundedVec<u32, 3> = serde_json::from_str(&bv_json).expect("deser BoundedVec");
    assert_eq!(bv_dec, bv);
    assert_eq!(bv_dec.clone().into_inner(), vec![10, 20, 30]);
    assert_eq!(bv_dec.into_iter().collect::<Vec<_>>(), vec![10, 20, 30]);
    assert!(serde_json::from_str::<BoundedVec<u32, 3>>("[1,2,3,4]").is_err());
    assert_eq!(
        serde_json::from_str::<BoundedVec<u32, 0>>("[]")
            .expect("empty 0-bound vec")
            .len(),
        0
    );
    assert!(serde_json::from_str::<BoundedVec<u32, 0>>("[1]").is_err());

    // BoundedBTreeMap boundary checks and streaming deserialization.
    assert_eq!(BoundedBTreeMap::<String, u32, 2>::max_len(), 2);
    let mut bm = BoundedBTreeMap::<String, u32, 2>::default();
    assert!(bm.is_empty());
    assert_eq!(bm.len(), 0);
    assert_eq!(bm.try_insert(String::from("a"), 1).expect("ins a"), None);
    assert_eq!(bm.try_insert(String::from("b"), 2).expect("ins b"), None);
    // Overwriting an existing key at capacity is permitted.
    assert_eq!(
        bm.try_insert(String::from("a"), 11).expect("update a"),
        Some(1)
    );
    assert_eq!(
        bm.try_insert(String::from("c"), 3),
        Err(BaoCoreError::BoundedCapacityExceeded {
            kind: "BoundedBTreeMap",
            max: 2,
        })
    );
    assert_eq!(bm.len(), 2);
    assert!(!bm.is_empty());
    assert_eq!(bm.as_map().get("a"), Some(&11));
    assert_eq!(bm.get("b"), Some(&2));
    assert_eq!(bm.as_ref().len(), 2);
    let mut raw_too_big = BTreeMap::new();
    raw_too_big.insert(String::from("a"), 1u32);
    raw_too_big.insert(String::from("b"), 2);
    raw_too_big.insert(String::from("c"), 3);
    assert_eq!(
        BoundedBTreeMap::<String, u32, 2>::try_from(raw_too_big),
        Err(BaoCoreError::BoundedCapacityExceeded {
            kind: "BoundedBTreeMap",
            max: 2,
        })
    );
    let bm_json = serde_json::to_string(&bm).expect("serialize BoundedBTreeMap");
    let bm_dec: BoundedBTreeMap<String, u32, 2> =
        serde_json::from_str(&bm_json).expect("deser BoundedBTreeMap");
    assert_eq!(bm_dec, bm);
    assert_eq!(bm_dec.clone().into_inner().len(), 2);
    assert_eq!(bm_dec.into_iter().count(), 2);
    assert!(
        serde_json::from_str::<BoundedBTreeMap<String, u32, 2>>(r#"{"a":1,"b":2,"c":3}"#).is_err()
    );
    // Duplicate-key wire flood exceeding MAX_LEN is rejected.
    assert!(
        serde_json::from_str::<BoundedBTreeMap<String, u32, 2>>(r#"{"a":1,"a":2,"a":3}"#).is_err()
    );
    assert_eq!(
        serde_json::from_str::<BoundedBTreeMap<String, u32, 0>>("{}")
            .expect("empty 0-bound map")
            .len(),
        0
    );
    assert!(serde_json::from_str::<BoundedBTreeMap<String, u32, 0>>(r#"{"a":1}"#).is_err());

    // Wrong JSON types surface each visitor's expecting() message.
    let err_str = serde_json::from_str::<BoundedStr<4>>("123")
        .expect_err("non-string must fail")
        .to_string();
    assert!(
        err_str.contains("at most 4 bytes"),
        "unexpected error: {err_str}"
    );
    let err_vec = serde_json::from_str::<BoundedVec<u32, 3>>("123")
        .expect_err("non-seq must fail")
        .to_string();
    assert!(
        err_vec.contains("at most 3 elements"),
        "unexpected error: {err_vec}"
    );
    let err_map = serde_json::from_str::<BoundedBTreeMap<String, u32, 2>>("123")
        .expect_err("non-map must fail")
        .to_string();
    assert!(
        err_map.contains("at most 2 entries"),
        "unexpected error: {err_map}"
    );
}
