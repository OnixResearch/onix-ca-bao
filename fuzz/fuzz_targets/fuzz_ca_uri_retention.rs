#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use onix_ca_bao_core::{
    is_canonical_blake3_hex, is_leading_ca_uri_obfuscation, parse_canonical_ca_uri,
    RetentionPolicy, WireRetentionPolicy,
};

#[derive(Debug, Arbitrary)]
struct UriRetentionFuzzInput {
    uri_text: String,
    indef_a: Option<bool>,
    hold_a: Option<u64>,
    indef_b: Option<bool>,
    hold_b: Option<u64>,
    now_epoch_secs: u64,
    wire_json: Vec<u8>,
}

fuzz_target!(|input: UriRetentionFuzzInput| {
    // 1. Canonical ca:// URI invariants.
    if let Ok(Some(digest)) = parse_canonical_ca_uri(&input.uri_text) {
        assert_eq!(digest.len(), 64);
        assert!(is_canonical_blake3_hex(digest));
        assert!(input.uri_text.starts_with("ca://"));
        assert_eq!(input.uri_text.len(), 69);
        assert!(!input
            .uri_text
            .chars()
            .next()
            .is_some_and(is_leading_ca_uri_obfuscation));
    }

    // 2. WireRetentionPolicy -> RetentionPolicy semilattice invariants.
    let wire_a = WireRetentionPolicy {
        indefinite: input.indef_a,
        hold_until_epoch_secs: input.hold_a,
    };
    let wire_b = WireRetentionPolicy {
        indefinite: input.indef_b,
        hold_until_epoch_secs: input.hold_b,
    };

    if let (Ok(a), Ok(b)) = (
        RetentionPolicy::try_from(wire_a),
        RetentionPolicy::try_from(wire_b),
    ) {
        let ab = a.merge_monotonic(b);
        let ba = b.merge_monotonic(a);
        assert_eq!(ab, ba, "join must be commutative");
        assert_eq!(a.merge_monotonic(a), a, "join must be idempotent");
        let t = input.now_epoch_secs;
        assert_eq!(
            ab.has_active_hold_at(t),
            a.has_active_hold_at(t) || b.has_active_hold_at(t)
        );
        assert_eq!(
            ab.survives_gc_at(t),
            a.survives_gc_at(t) || b.survives_gc_at(t)
        );
        assert_eq!(ab.can_unpin_at(t), a.can_unpin_at(t) && b.can_unpin_at(t));
        assert_eq!(ab.expire_hold_at(t).is_some(), ab.survives_gc_at(t));
    }

    // 3. Untrusted JSON wire deserialization.
    if let Ok(wire) = serde_json::from_slice::<WireRetentionPolicy>(&input.wire_json) {
        if let Ok(policy) = RetentionPolicy::try_from(wire) {
            policy.validate().expect("migrated policy must validate");
        }
    }
});
