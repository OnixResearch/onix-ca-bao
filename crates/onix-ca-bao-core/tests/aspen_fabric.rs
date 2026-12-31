use std::collections::{BTreeMap, BTreeSet};

use onix_ca_bao_core::aspen_fabric::{
    decode_capability_header, diff_world_commits, encode_capability_header, try_diff_world_commits,
    AspenActionScope, AspenAttenuationSpec, AspenCapabilityChain, AspenFabricError,
    AspenRootGrantSpec, Blake3Hex, CapabilityVerifyOptions, IrohBlobManifest, IrohEndpointIdHex,
    IrohPeerPinPolicy, PiiPurgeEntry, PiiPurgeReceipt, ProllyWorldCommit, ReplaceAllRequirement,
    ASPEN_CAPABILITY_SCHEMA_V1, ASPEN_IROH_BLOB_SCHEMA_V1, ASPEN_PROLLY_WORLD_SCHEMA_V1,
    ASPEN_RETENTION_PURGE_SCHEMA_V1, MAX_CAPABILITY_CHAIN_DEPTH,
};

fn root_key() -> [u8; 32] {
    [0x42u8; 32]
}

fn wrong_key() -> [u8; 32] {
    [0x99u8; 32]
}

fn sample_root_spec(audience: &str) -> AspenRootGrantSpec {
    AspenRootGrantSpec {
        issuer: "enclave-root".to_string(),
        audience: audience.to_string(),
        tenant_or_scope: "tenant-alpha".to_string(),
        allowed_actions: BTreeSet::from([
            AspenActionScope::ReadOnly,
            AspenActionScope::BlobRead,
            AspenActionScope::BulkLoadPrepare,
            AspenActionScope::BulkLoadApply,
        ]),
        allowed_operations: BTreeSet::from(["op.import".to_string(), "op.validate".to_string()]),
        max_records: 500,
        allow_replace_all: true,
        not_before_unix: 1_700_000_000,
        expires_at_unix: 1_700_010_000,
    }
}

#[test]
fn blake3_hex_and_iroh_endpoint_id_validation() {
    let bytes = [0xABu8; 32];
    let digest = Blake3Hex::from_bytes(&bytes);
    assert_eq!(digest.to_bytes(), bytes);
    assert_eq!(Blake3Hex::parse(digest.as_str()).unwrap(), digest);

    let peer = IrohEndpointIdHex::from_bytes(&bytes);
    assert_eq!(peer.to_bytes(), bytes);
    assert_eq!(IrohEndpointIdHex::parse(peer.as_str()).unwrap(), peer);

    // Reject uppercase, wrong length, non-hex, and control chars.
    for bad in [
        "A".repeat(64),
        "a".repeat(63),
        "a".repeat(65),
        format!("{}g", "a".repeat(63)),
        format!("{}\n", "a".repeat(63)),
        String::new(),
    ] {
        assert!(Blake3Hex::parse(bad.clone()).is_err());
        assert!(IrohEndpointIdHex::parse(bad.clone()).is_err());
        let json = serde_json::to_string(&bad).unwrap();
        assert!(serde_json::from_str::<Blake3Hex>(&json).is_err());
        assert!(serde_json::from_str::<IrohEndpointIdHex>(&json).is_err());
    }
}

#[test]
fn iroh_peer_pin_policy_admits_and_fails_closed() {
    let peer_a = IrohEndpointIdHex::from_bytes(&[0x11u8; 32]);
    let peer_b = IrohEndpointIdHex::from_bytes(&[0x22u8; 32]);

    // Strict policy with empty allowlist fails closed.
    let empty_strict = IrohPeerPinPolicy::strict(BTreeSet::new());
    assert_eq!(
        empty_strict.admit_peer(&peer_a),
        Err(AspenFabricError::PeerAllowlistEmpty)
    );

    // Strict policy admits pinned peer and rejects unknown peer.
    let strict = IrohPeerPinPolicy::strict(BTreeSet::from([peer_a.clone()]));
    let witness = strict.admit_peer(&peer_a).unwrap();
    assert_eq!(witness.peer(), &peer_a);
    assert!(witness.explicit_allowlist_enforced());
    assert_eq!(
        strict.admit_peer(&peer_b),
        Err(AspenFabricError::PeerNotAllowed {
            peer: peer_b.clone()
        })
    );

    // Open policy admits when allowlist is empty, enforces when populated.
    let open = IrohPeerPinPolicy::open();
    let open_witness = open.admit_peer(&peer_b).unwrap();
    assert!(!open_witness.explicit_allowlist_enforced());

    let mut open_with_list = IrohPeerPinPolicy::open();
    open_with_list.allowed_peers.insert(peer_a.clone());
    assert!(open_with_list
        .admit_peer(&peer_a)
        .unwrap()
        .explicit_allowlist_enforced());
    assert!(open_with_list.admit_peer(&peer_b).is_err());

    // deny_unknown_fields on wire JSON.
    let bad_json = r#"{"allowed_peers":[],"require_explicit_allowlist":true,"extra":1}"#;
    assert!(serde_json::from_str::<IrohPeerPinPolicy>(bad_json).is_err());
}

#[test]
fn iroh_blob_manifest_roundtrip_and_tamper_rejection() {
    // 3 chunks (odd leaf count to exercise promote-unpaired tree folding).
    let data: Vec<u8> = (0..(1024 * 2 + 333))
        .map(|i| u8::try_from((i * 37 + 11) % 251).unwrap())
        .collect();
    let manifest = IrohBlobManifest::build_manifest(&data, 1024).unwrap();
    assert_eq!(manifest.schema_version, ASPEN_IROH_BLOB_SCHEMA_V1);
    assert_eq!(manifest.chunks.len(), 3);

    let verified = manifest.verify_manifest().unwrap();
    assert_eq!(verified.manifest().total_bytes, data.len() as u64);
    verified.verify_chunk(0, &data[..1024]).unwrap();
    verified.verify_chunk(1, &data[1024..2048]).unwrap();
    verified.verify_chunk(2, &data[2048..]).unwrap();
    verified.verify_complete(&data).unwrap();

    // 1-bit chunk tamper fails closed.
    let mut bad_chunk = data[1024..2048].to_vec();
    bad_chunk[17] ^= 0x01;
    assert!(matches!(
        verified.verify_chunk(1, &bad_chunk),
        Err(AspenFabricError::BlobChunkDigestMismatch { index: 1, .. })
    ));

    // Chunk length mismatch fails closed.
    assert!(matches!(
        verified.verify_chunk(0, &data[..1023]),
        Err(AspenFabricError::BlobChunkLengthMismatch { index: 0, .. })
    ));

    // Out-of-range chunk index fails closed.
    assert!(matches!(
        verified.verify_chunk(3, b"x"),
        Err(AspenFabricError::BlobChunkIndexOutOfRange { index: 3, .. })
    ));

    // Root digest tamper fails closed.
    let mut bad_root = manifest.clone();
    bad_root.root_digest = Blake3Hex::from_bytes(&[0x00u8; 32]);
    assert!(matches!(
        bad_root.verify_integrity(),
        Err(AspenFabricError::BlobRootDigestMismatch { .. })
    ));

    // Non-sequential chunk index fails closed.
    let mut bad_idx = manifest.clone();
    bad_idx.chunks[1].index = 9;
    assert!(matches!(
        bad_idx.verify_integrity(),
        Err(AspenFabricError::BlobManifestCorrupted { .. })
    ));

    // Empty data and tiny multi-chunk size fail closed.
    assert!(IrohBlobManifest::build_manifest(&[], 1024).is_err());
    assert!(IrohBlobManifest::build_manifest(&[0u8; 512], 0).is_err());
    assert!(IrohBlobManifest::build_manifest(&[0u8; 512], 128).is_err());

    // Single-chunk small payload is allowed.
    let tiny = IrohBlobManifest::build_manifest(b"hello", 64).unwrap();
    tiny.verify_complete(b"hello").unwrap();
}

#[test]
fn pii_purge_receipt_authenticated_verification_and_tamper_rejection() {
    let audit = Blake3Hex::of_bytes(b"audit-summary-no-pii");
    let entries = vec![
        PiiPurgeEntry {
            blob_digest: Blake3Hex::of_bytes(b"raw-pii-1"),
            byte_len: 1024,
            purged_at_unix: 1_700_000_010,
            verified_absent: true,
        },
        PiiPurgeEntry {
            blob_digest: Blake3Hex::of_bytes(b"raw-pii-2"),
            byte_len: 2048,
            purged_at_unix: 1_700_000_011,
            verified_absent: true,
        },
    ];

    let receipt =
        PiiPurgeReceipt::seal_authenticated("run-42", audit.clone(), entries.clone(), &root_key())
            .unwrap();
    assert_eq!(receipt.schema_version, ASPEN_RETENTION_PURGE_SCHEMA_V1);
    assert!(receipt.all_raw_blobs_purged);
    assert!(receipt.attestation_mac.is_some());

    let witness = receipt.verify_authenticated(&root_key()).unwrap();
    assert_eq!(witness.run_id(), "run-42");
    assert_eq!(witness.purged_blob_count(), 2);
    assert_eq!(witness.total_bytes_purged(), 3072);
    assert_eq!(witness.retained_audit_digest(), &audit);

    // Wrong key fails closed.
    assert_eq!(
        receipt.verify_authenticated(&wrong_key()),
        Err(AspenFabricError::RetentionPurgeAttestationFailed)
    );

    // Unauthenticated receipt fails verify_authenticated.
    let unauth = PiiPurgeReceipt::seal("run-42", audit.clone(), entries.clone()).unwrap();
    assert!(unauth.verify_zero_retention().is_ok());
    assert_eq!(
        unauth.verify_authenticated(&root_key()),
        Err(AspenFabricError::RetentionPurgeAttestationFailed)
    );

    // Tampered entry fails digest verification.
    let mut tampered = receipt.clone();
    tampered.entries[0].byte_len += 1;
    assert!(matches!(
        tampered.verify_authenticated(&root_key()),
        Err(AspenFabricError::RetentionPurgeDigestMismatch { .. })
    ));

    // Duplicate blob digest fails closed at seal time.
    let dup_entries = vec![entries[0].clone(), entries[0].clone()];
    assert!(matches!(
        PiiPurgeReceipt::seal("run-dup", audit.clone(), dup_entries),
        Err(AspenFabricError::RetentionPurgeDuplicateBlob { .. })
    ));

    // Empty entries fails verify_zero_retention.
    let empty_receipt = PiiPurgeReceipt::seal("run-empty", audit.clone(), Vec::new()).unwrap();
    assert_eq!(
        empty_receipt.verify_zero_retention(),
        Err(AspenFabricError::RetentionPurgeEmpty)
    );

    // Unpurged entry fails verify_zero_retention.
    let mut incomplete_entry = entries[0].clone();
    incomplete_entry.verified_absent = false;
    let incomplete =
        PiiPurgeReceipt::seal("run-inc", audit.clone(), vec![incomplete_entry]).unwrap();
    assert!(matches!(
        incomplete.verify_zero_retention(),
        Err(AspenFabricError::RetentionPurgeIncomplete { .. })
    ));

    // Byte sum overflow fails closed.
    let overflow_entries = vec![
        PiiPurgeEntry {
            blob_digest: Blake3Hex::of_bytes(b"a"),
            byte_len: u64::MAX,
            purged_at_unix: 1,
            verified_absent: true,
        },
        PiiPurgeEntry {
            blob_digest: Blake3Hex::of_bytes(b"b"),
            byte_len: 1,
            purged_at_unix: 2,
            verified_absent: true,
        },
    ];
    assert_eq!(
        PiiPurgeReceipt::seal("run-ovf", audit, overflow_entries),
        Err(AspenFabricError::RetentionPurgeBytesOverflow)
    );
}

#[test]
fn capability_chain_macaroon_attenuation_and_attack_rejection() {
    let peer = IrohEndpointIdHex::from_bytes(&[0x55u8; 32]);
    let root =
        AspenCapabilityChain::mint_root(&root_key(), sample_root_spec("orchestrator")).unwrap();
    assert_eq!(root.schema_version, ASPEN_CAPABILITY_SCHEMA_V1);

    let child1 = root
        .attenuate(AspenAttenuationSpec {
            audience: peer.as_str().to_string(),
            allowed_actions: BTreeSet::from([
                AspenActionScope::BlobRead,
                AspenActionScope::BulkLoadApply,
            ]),
            allowed_operations: BTreeSet::from(["op.import".to_string()]),
            max_records: 200,
            allow_replace_all: false,
            not_before_unix: 1_700_000_100,
            expires_at_unix: 1_700_005_000,
        })
        .unwrap();
    assert_eq!(child1.pinned_peer_audience(), Some(peer.as_str()));

    let child2 = child1
        .attenuate(AspenAttenuationSpec {
            audience: peer.as_str().to_string(),
            allowed_actions: BTreeSet::from([AspenActionScope::BulkLoadApply]),
            allowed_operations: BTreeSet::from(["op.import".to_string()]),
            max_records: 50,
            allow_replace_all: false,
            not_before_unix: 1_700_000_200,
            expires_at_unix: 1_700_001_000,
        })
        .unwrap();

    // Valid verification via verify, verify_with_options, and verify_for_scope.
    let w = child2
        .verify(
            &root_key(),
            AspenActionScope::BulkLoadApply,
            Some("op.import"),
            50,
            ReplaceAllRequirement::NotRequired,
            1_700_000_500,
        )
        .unwrap();
    assert_eq!(w.chain_len(), 3);
    assert_eq!(w.leaf_audience(), peer.as_str());
    assert_eq!(w.tenant_or_scope(), "tenant-alpha");
    assert!(w.allows_action(AspenActionScope::BulkLoadApply));
    assert!(!w.allows_action(AspenActionScope::ReadOnly));
    assert!(w.allows_operation("op.import"));

    let opts = CapabilityVerifyOptions::new(AspenActionScope::BulkLoadApply, 1_700_000_500)
        .with_audience(peer.as_str())
        .with_operation("op.import")
        .with_record_count(25);
    assert!(child2
        .verify_for_scope(&root_key(), "tenant-alpha", &opts)
        .is_ok());
    assert!(child2
        .verify_for_scope(&root_key(), "tenant-beta", &opts)
        .is_err());

    // Replace-all denied on attenuated chain.
    assert_eq!(
        child2.verify(
            &root_key(),
            AspenActionScope::BulkLoadApply,
            Some("op.import"),
            10,
            ReplaceAllRequirement::Required,
            1_700_000_500,
        ),
        Err(AspenFabricError::CapabilityReplaceAllDenied)
    );

    // Record limit exceeded, expired, not yet valid, wrong key.
    assert!(matches!(
        child2.verify(
            &root_key(),
            AspenActionScope::BulkLoadApply,
            Some("op.import"),
            51,
            ReplaceAllRequirement::NotRequired,
            1_700_000_500,
        ),
        Err(AspenFabricError::CapabilityRecordLimitExceeded { .. })
    ));
    assert!(matches!(
        child2.verify(
            &root_key(),
            AspenActionScope::BulkLoadApply,
            Some("op.import"),
            1,
            ReplaceAllRequirement::NotRequired,
            1_700_000_199,
        ),
        Err(AspenFabricError::CapabilityNotYetValid { .. })
    ));
    assert!(matches!(
        child2.verify(
            &root_key(),
            AspenActionScope::BulkLoadApply,
            Some("op.import"),
            1,
            ReplaceAllRequirement::NotRequired,
            1_700_001_001,
        ),
        Err(AspenFabricError::CapabilityExpired { .. })
    ));
    assert!(matches!(
        child2.verify(
            &wrong_key(),
            AspenActionScope::BulkLoadApply,
            Some("op.import"),
            1,
            ReplaceAllRequirement::NotRequired,
            1_700_000_500,
        ),
        Err(AspenFabricError::CapabilityMacVerificationFailed { .. })
    ));

    // Attenuation stripping attack: truncating grants back to root while keeping attenuated tail_mac fails.
    let mut stripped = child2.clone();
    stripped.grants.truncate(1);
    assert!(matches!(
        stripped.verify(
            &root_key(),
            AspenActionScope::BulkLoadApply,
            Some("op.import"),
            10,
            ReplaceAllRequirement::NotRequired,
            1_700_000_500,
        ),
        Err(AspenFabricError::CapabilityMacVerificationFailed { .. })
    ));

    // Shedding a peer-pinned audience fails attenuation.
    assert!(matches!(
        child1.attenuate(AspenAttenuationSpec {
            audience: "unpinned-worker".to_string(),
            allowed_actions: BTreeSet::from([AspenActionScope::BlobRead]),
            allowed_operations: BTreeSet::from(["op.import".to_string()]),
            max_records: 10,
            allow_replace_all: false,
            not_before_unix: 1_700_000_200,
            expires_at_unix: 1_700_001_000,
        }),
        Err(AspenFabricError::CapabilityAttenuationViolation { .. })
    ));

    // Escalating allow_replace_all or max_records fails attenuation.
    assert!(child1
        .attenuate(AspenAttenuationSpec {
            audience: peer.as_str().to_string(),
            allowed_actions: BTreeSet::from([AspenActionScope::BlobRead]),
            allowed_operations: BTreeSet::from(["op.import".to_string()]),
            max_records: 200,
            allow_replace_all: true,
            not_before_unix: 1_700_000_200,
            expires_at_unix: 1_700_001_000,
        })
        .is_err());

    // Chain depth cap enforced strictly.
    let mut deep = root;
    for step in 1..MAX_CAPABILITY_CHAIN_DEPTH {
        deep = deep
            .attenuate(AspenAttenuationSpec {
                audience: format!("hop-{step}"),
                allowed_actions: BTreeSet::from([AspenActionScope::ReadOnly]),
                allowed_operations: BTreeSet::from(["op.validate".to_string()]),
                max_records: 500 - step as u64,
                allow_replace_all: false,
                not_before_unix: 1_700_000_000,
                expires_at_unix: 1_700_010_000,
            })
            .unwrap();
    }
    assert_eq!(deep.grants.len(), MAX_CAPABILITY_CHAIN_DEPTH);
    assert!(matches!(
        deep.attenuate(AspenAttenuationSpec {
            audience: "hop-overflow".to_string(),
            allowed_actions: BTreeSet::from([AspenActionScope::ReadOnly]),
            allowed_operations: BTreeSet::from(["op.validate".to_string()]),
            max_records: 1,
            allow_replace_all: false,
            not_before_unix: 1_700_000_000,
            expires_at_unix: 1_700_010_000,
        }),
        Err(AspenFabricError::CapabilityChainTooDeep { .. })
    ));
}

#[test]
fn capability_header_canonical_base64_and_scope_parsing() {
    let chain = AspenCapabilityChain::mint_root(&root_key(), sample_root_spec("worker")).unwrap();
    let header = encode_capability_header(&chain).unwrap();
    let decoded = decode_capability_header(&header).unwrap();
    assert_eq!(decoded, chain);

    // Raw JSON header form is also accepted.
    let raw_json = serde_json::to_string(&chain).unwrap();
    assert_eq!(decode_capability_header(&raw_json).unwrap(), chain);

    // Non-canonical trailing bits before `==` or `=` must fail closed.
    assert!(decode_capability_header("AB==").is_err());
    assert!(decode_capability_header("AAB=").is_err());
    // Unpadded, empty, control chars, or unknown JSON fields must fail closed.
    assert!(decode_capability_header("e30").is_err());
    assert!(decode_capability_header("   ").is_err());
    assert!(decode_capability_header(&format!("{header}\n")).is_err());
    assert!(decode_capability_header(r#"{"schema_version":"x","grants":[],"tail_mac":"0000000000000000000000000000000000000000000000000000000000000000","extra":true}"#).is_err());

    // Action scope parsing covers snake_case & kebab-case.
    for scope in [
        AspenActionScope::ReadOnly,
        AspenActionScope::DiffRedacted,
        AspenActionScope::HygienePreflight,
        AspenActionScope::BlobRead,
        AspenActionScope::BlobWrite,
        AspenActionScope::WorldBranch,
        AspenActionScope::BulkLoadPrepare,
        AspenActionScope::BulkLoadApply,
        AspenActionScope::RetentionPurge,
        AspenActionScope::WasmExtensionAdmit,
        AspenActionScope::ShareRoomRead,
        AspenActionScope::ShareRoomEdit,
        AspenActionScope::TwinControl,
    ] {
        assert_eq!(AspenActionScope::parse(scope.as_str()).unwrap(), scope);
        let kebab = scope.as_str().replace('_', "-");
        assert_eq!(AspenActionScope::parse(&kebab).unwrap(), scope);
    }
    assert!(AspenActionScope::parse("unknown_scope").is_err());
}

#[test]
fn prolly_world_commit_o_delta_diff_and_integrity_checks() {
    let mut left_entries = BTreeMap::new();
    for i in 0..200u32 {
        left_entries.insert(
            format!("record/{i:04}"),
            format!("sensitive-pii-value-{i}").into_bytes(),
        );
    }
    let left = ProllyWorldCommit::from_entries("main", None, &left_entries).unwrap();
    assert_eq!(left.schema_version, ASPEN_PROLLY_WORLD_SCHEMA_V1);
    left.verify_integrity().unwrap();

    // Ensure raw PII bytes never appear in the serialized commit.
    let serialized = serde_json::to_string(&left).unwrap();
    assert!(!serialized.contains("sensitive-pii-value-"));

    // Mutate only 3 keys (1 modified, 1 removed, 1 added) and check O(Delta) skipping.
    let mut right_entries = left_entries.clone();
    right_entries.insert("record/0010".to_string(), b"updated-value".to_vec());
    right_entries.remove("record/0020");
    right_entries.insert("record/9999".to_string(), b"added-value".to_vec());

    let right =
        ProllyWorldCommit::from_entries("main", Some(left.world_root.clone()), &right_entries)
            .unwrap();
    let diff = try_diff_world_commits(&left, &right).unwrap();
    assert_eq!(diff, diff_world_commits(&left, &right));
    assert!(diff.buckets_skipped > 0);
    assert_eq!(diff.added_keys, BTreeSet::from(["record/9999".to_string()]));
    assert_eq!(
        diff.removed_keys,
        BTreeSet::from(["record/0020".to_string()])
    );
    assert_eq!(
        diff.modified_keys,
        BTreeSet::from(["record/0010".to_string()])
    );

    // Fork branch links parent_commit to world_root.
    let forked = left.fork_branch("preview-branch").unwrap();
    assert_eq!(forked.parent_commit.as_ref(), Some(&left.world_root));
    forked.verify_integrity().unwrap();

    // Tampered world_root fails try_diff_world_commits fail-closed.
    let mut bad = right.clone();
    bad.world_root = Blake3Hex::from_bytes(&[0x00u8; 32]);
    assert!(matches!(
        try_diff_world_commits(&left, &bad),
        Err(AspenFabricError::ProllyWorldCorrupted { .. })
    ));

    // Control char in key fails closed.
    let bad_map = BTreeMap::from([("bad\nkey".to_string(), b"v".to_vec())]);
    assert!(ProllyWorldCommit::from_entries("main", None, &bad_map).is_err());
}
