//! Adversarial 32 MiB capped-heap OOM & panic fuzz harness for `onix-ca-bao-core`.
//!
//! Exercises `>= 2,000` deterministic mutations across `BaoChunkBitset`,
//! `BaoInclusionProofCore`, `RetentionPolicy`, `WireRetentionPolicy`,
//! `EnvelopeSalt`, and `parse_canonical_ca_uri` under a strict 32 MiB live
//! allocation ceiling, verifying zero panics and zero OOM failures.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use onix_ca_bao_core::{
    build_length_prefixed_aad, derive_envelope_subkey, parse_canonical_ca_uri,
    validate_inclusion_proof_geometry, verify_inclusion_proof_bytes, BaoChunkBitset,
    BaoInclusionProofCore, BaoProofSibling, BoundedBTreeMap, BoundedStr, BoundedVec, EnvelopeSalt,
    RetentionPolicy, WireRetentionPolicy, EMPTY_BAO_ROOT_BLAKE3, MAX_BAO_BITSET_CHUNKS,
    MAX_SANE_UNIX_EPOCH_SECS,
};

const HEAP_CAP_BYTES: usize = 32 * 1024 * 1024;

struct CappedAlloc {
    live_bytes: AtomicUsize,
    peak_bytes: AtomicUsize,
    oom_rejections: AtomicUsize,
}

impl CappedAlloc {
    const fn new() -> Self {
        Self {
            live_bytes: AtomicUsize::new(0),
            peak_bytes: AtomicUsize::new(0),
            oom_rejections: AtomicUsize::new(0),
        }
    }

    fn try_reserve(&self, size: usize) -> bool {
        let mut current = self.live_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(size) else {
                self.oom_rejections.fetch_add(1, Ordering::Relaxed);
                return false;
            };
            if next > HEAP_CAP_BYTES {
                self.oom_rejections.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            match self.live_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.peak_bytes.fetch_max(next, Ordering::Relaxed);
                    return true;
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn release(&self, size: usize) {
        self.live_bytes.fetch_sub(size, Ordering::AcqRel);
    }
}

unsafe impl GlobalAlloc for CappedAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !self.try_reserve(layout.size()) {
            return std::ptr::null_mut();
        }
        let ptr = unsafe { System.alloc(layout) };
        if ptr.is_null() {
            self.release(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        self.release(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let old_size = layout.size();
        if new_size > old_size {
            let delta = new_size - old_size;
            if !self.try_reserve(delta) {
                return std::ptr::null_mut();
            }
            let next = unsafe { System.realloc(ptr, layout, new_size) };
            if next.is_null() {
                self.release(delta);
            }
            next
        } else {
            let next = unsafe { System.realloc(ptr, layout, new_size) };
            if !next.is_null() {
                self.release(old_size - new_size);
            }
            next
        }
    }
}

#[global_allocator]
static ALLOC: CappedAlloc = CappedAlloc::new();

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

#[test]
fn adversarial_fuzz_stays_well_under_32mib_with_zero_panics_or_ooms() {
    let mut rng = SplitMix64(0xCAFE_BABE_1640_BA01);
    let mut mutations: usize = 0;

    // 1. BaoChunkBitset adversarial mutations (500 rounds).
    let hostile_counts = [
        0u64,
        1,
        7,
        8,
        9,
        64,
        1024,
        MAX_BAO_BITSET_CHUNKS,
        MAX_BAO_BITSET_CHUNKS + 1,
        1u64 << 32,
        1u64 << 35,
        u64::MAX - 7,
        u64::MAX,
    ];
    for i in 0..500usize {
        let chunk_count = if i % 2 == 0 {
            hostile_counts[rng.next_usize(hostile_counts.len())]
        } else {
            rng.next_u64()
        };
        let byte_len = rng.next_usize(64);
        let mut bits = Vec::with_capacity(byte_len);
        for _ in 0..byte_len {
            bits.push(rng.next_u64() as u8);
        }
        let mut bitset = BaoChunkBitset { chunk_count, bits };
        let _ = BaoChunkBitset::expected_byte_len(chunk_count);
        if chunk_count <= 4096 || chunk_count > MAX_BAO_BITSET_CHUNKS {
            let _ = BaoChunkBitset::try_empty(chunk_count);
            let _ = BaoChunkBitset::try_full(chunk_count);
        }
        let _ = bitset.validate();
        let idx = rng.next_u64();
        let _ = bitset.try_set(idx);
        let _ = bitset.try_clear(idx);
        let _ = bitset.contains(idx);
        let _ = bitset.present_count();
        let _ = bitset.is_complete();
        let _ = bitset.have_fraction();
        let _ = bitset.try_missing_chunk_indices();
        let other = BaoChunkBitset::try_empty(16).expect("small bitset");
        let _ = bitset.try_missing_relative_to(&other);
        let _ = other.try_missing_relative_to(&bitset);
        let json = format!(r#"{{"chunk_count":{chunk_count},"bits":[0,255]}}"#);
        if let Ok(deser) = serde_json::from_str::<BaoChunkBitset>(&json) {
            let _ = deser.validate();
            let _ = deser.try_missing_chunk_indices();
        }
        mutations += 1;
    }

    // 2. BaoInclusionProofCore adversarial geometry & verification mutations (500 rounds).
    for _ in 0..500usize {
        let total_bytes = match rng.next_usize(6) {
            0 => 0,
            1 => u64::MAX,
            2 => u64::MAX - 16_383,
            3 => 16_384 * 64,
            4 => 1 + (rng.next_u64() % 1_000_000),
            _ => rng.next_u64(),
        };
        let total_chunks = match rng.next_usize(4) {
            0 => total_bytes.div_ceil(16_384),
            1 => 0,
            2 => u64::MAX,
            _ => rng.next_u64(),
        };
        let chunk_index = rng.next_u64();
        let sib_count = rng.next_usize(80);
        let mut siblings = Vec::with_capacity(sib_count);
        for s in 0..sib_count {
            let hash_hex = if rng.next_usize(3) == 0 {
                String::from(EMPTY_BAO_ROOT_BLAKE3)
            } else {
                format!("{:064x}", rng.next_u64())
            };
            siblings.push(BaoProofSibling {
                tree_level: (s as u8).wrapping_add((rng.next_u64() & 1) as u8),
                pair_index: rng.next_u64(),
                is_left_sibling: (rng.next_u64() & 1) == 1,
                hash_hex,
            });
        }
        let _ =
            validate_inclusion_proof_geometry(total_bytes, total_chunks, chunk_index, &siblings);
        let proof = BaoInclusionProofCore {
            bao_root_hex: String::from(EMPTY_BAO_ROOT_BLAKE3),
            total_bytes,
            total_chunks,
            chunk_index,
            siblings,
        };
        let chunk_len = rng.next_usize(128);
        let chunk_bytes = vec![0xA5u8; chunk_len];
        let _ = verify_inclusion_proof_bytes(&proof, &chunk_bytes);
        mutations += 1;
    }

    // 3. RetentionPolicy & WireRetentionPolicy adversarial mutations (400 rounds).
    let edge_ts = [
        0u64,
        1,
        1_700_000_000,
        MAX_SANE_UNIX_EPOCH_SECS,
        MAX_SANE_UNIX_EPOCH_SECS + 1,
        u64::MAX,
    ];
    for _ in 0..400usize {
        let indefinite = match rng.next_usize(3) {
            0 => None,
            1 => Some(false),
            _ => Some(true),
        };
        let hold_until = if rng.next_usize(4) == 0 {
            None
        } else if rng.next_usize(2) == 0 {
            Some(edge_ts[rng.next_usize(edge_ts.len())])
        } else {
            Some(rng.next_u64())
        };
        let wire = WireRetentionPolicy {
            indefinite,
            hold_until_epoch_secs: hold_until,
        };
        if let Ok(policy) = RetentionPolicy::try_from(wire) {
            let now = edge_ts[rng.next_usize(edge_ts.len())];
            let merged = policy.merge_monotonic(RetentionPolicy::indefinite_only());
            assert!(merged.survives_gc_at(now));
            let _ = policy.expire_hold_at(now);
            let _ = policy.can_unpin_at(now);
        }
        mutations += 1;
    }

    // 4. EnvelopeSalt, KDF, AAD adversarial mutations (300 rounds).
    for _ in 0..300usize {
        let len = rng.next_usize(96);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let alphabet = b"0123456789abcdefABCDEFxyz-_ ";
            s.push(char::from(alphabet[rng.next_usize(alphabet.len())]));
        }
        let _ = EnvelopeSalt::from_hex(&s);
        let master = [rng.next_u64() as u8; 32];
        let _ = derive_envelope_subkey(&master, b"fuzz.dom\0", &[s.as_bytes()]);
        let _ = build_length_prefixed_aad(b"fuzz.aad\0", &[s.as_bytes()], &[rng.next_u64()]);
        mutations += 1;
    }

    // 5. parse_canonical_ca_uri adversarial smuggling mutations (400 rounds).
    let prefix_pool = [
        "",
        " ",
        "\t",
        "\n",
        "\u{0000}",
        "\u{00AD}",
        "\u{034F}",
        "\u{061C}",
        "\u{180E}",
        "\u{200B}",
        "\u{200F}",
        "\u{202E}",
        "\u{2060}",
        "\u{2066}",
        "\u{FEFF}",
        "\u{E0001}",
        "See ",
    ];
    let scheme_pool = ["ca://", "CA://", "Ca://", "cA://", "http://", ""];
    for _ in 0..400usize {
        let p = prefix_pool[rng.next_usize(prefix_pool.len())];
        let sc = scheme_pool[rng.next_usize(scheme_pool.len())];
        let body = match rng.next_usize(4) {
            0 => String::from(EMPTY_BAO_ROOT_BLAKE3),
            1 => EMPTY_BAO_ROOT_BLAKE3.to_uppercase(),
            2 => format!("{EMPTY_BAO_ROOT_BLAKE3}\u{200B}"),
            _ => format!("{:x}", rng.next_u64()),
        };
        let candidate = format!("{p}{sc}{body}");
        let result = parse_canonical_ca_uri(&candidate);
        if let Ok(Some(digest)) = result {
            assert_eq!(digest.len(), 64);
            assert!(candidate.starts_with("ca://"));
            assert_eq!(candidate.len(), 69);
        }
        mutations += 1;
    }

    // 6. BoundedStr / BoundedVec / BoundedBTreeMap adversarial OOM & streaming rejection (400 rounds).
    {
        use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
        use std::fmt;

        /// Adversarial deserializer that advertises a gigantic `size_hint` (e.g. `1 << 40`)
        /// without holding any elements, proving `BoundedVec` and `BoundedBTreeMap` reject
        /// before allocating.
        struct HostileHintDeserializer {
            hint: usize,
            is_map: bool,
        }

        #[derive(Debug)]
        struct DummyErr(String);
        impl fmt::Display for DummyErr {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl std::error::Error for DummyErr {}
        impl de::Error for DummyErr {
            fn custom<T: fmt::Display>(msg: T) -> Self {
                Self(msg.to_string())
            }
        }

        struct HostileSeq(usize);
        impl<'de> SeqAccess<'de> for HostileSeq {
            type Error = DummyErr;
            fn next_element_seed<T: de::DeserializeSeed<'de>>(
                &mut self,
                _seed: T,
            ) -> Result<Option<T::Value>, Self::Error> {
                Ok(None)
            }
            fn size_hint(&self) -> Option<usize> {
                Some(self.0)
            }
        }

        struct HostileMap(usize);
        impl<'de> MapAccess<'de> for HostileMap {
            type Error = DummyErr;
            fn next_key_seed<K: de::DeserializeSeed<'de>>(
                &mut self,
                _seed: K,
            ) -> Result<Option<K::Value>, Self::Error> {
                Ok(None)
            }
            fn next_value_seed<V: de::DeserializeSeed<'de>>(
                &mut self,
                _seed: V,
            ) -> Result<V::Value, Self::Error> {
                unreachable!("never reached when size_hint rejected")
            }
            fn size_hint(&self) -> Option<usize> {
                Some(self.0)
            }
        }

        impl<'de> Deserializer<'de> for HostileHintDeserializer {
            type Error = DummyErr;

            fn deserialize_any<V: Visitor<'de>>(
                self,
                _visitor: V,
            ) -> Result<V::Value, Self::Error> {
                Err(de::Error::custom("unsupported"))
            }

            fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                assert!(!self.is_map);
                visitor.visit_seq(HostileSeq(self.hint))
            }

            fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                assert!(self.is_map);
                visitor.visit_map(HostileMap(self.hint))
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct tuple
                tuple_struct struct enum identifier ignored_any
            }
        }

        // Exact boundary size_hint == MAX_LEN MUST succeed (kills `>` -> `>=` mutants).
        assert!(BoundedVec::<u64, 32>::deserialize(HostileHintDeserializer {
            hint: 32,
            is_map: false,
        })
        .expect("exact hint == MAX_LEN accepted for BoundedVec")
        .is_empty());
        assert!(
            BoundedBTreeMap::<u64, u64, 32>::deserialize(HostileHintDeserializer {
                hint: 32,
                is_map: true,
            })
            .expect("exact hint == MAX_LEN accepted for BoundedBTreeMap")
            .is_empty()
        );

        // Giant size_hint > MAX_LEN fails closed before allocating.
        for huge_hint in [33usize, 1_000_000, usize::MAX / 2, usize::MAX] {
            assert!(BoundedVec::<u64, 32>::deserialize(HostileHintDeserializer {
                hint: huge_hint,
                is_map: false,
            })
            .is_err());
            assert!(
                BoundedBTreeMap::<u64, u64, 32>::deserialize(HostileHintDeserializer {
                    hint: huge_hint,
                    is_map: true,
                })
                .is_err()
            );
        }

        // Large MAX_LEN with large valid size_hint caps initial pre-allocation at 4096
        // (900,000 * 1,024 bytes = ~900 MiB would OOM if uncapped; capped at 4096 * 1024 = 4 MiB).
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        struct OneKiBItem([u64; 32], [u64; 32], [u64; 32], [u64; 32]);

        let capped = BoundedVec::<OneKiBItem, 1_000_000>::deserialize(HostileHintDeserializer {
            hint: 900_000,
            is_map: false,
        })
        .expect("empty seq with large valid hint stays capped under 32 MiB");
        assert!(capped.is_empty());

        // Pre-built large JSON string (> 1 MiB) rejected before BoundedStr allocates.
        let huge_str_json = format!("\"{}\"", "a".repeat(256 * 1024));
        for _ in 0..100usize {
            assert!(serde_json::from_str::<BoundedStr<64>>(&huge_str_json).is_err());
            mutations += 1;
        }

        // Pre-built oversized JSON array & map rejected incrementally without OOM.
        let mut big_arr = String::from("[");
        for i in 0..2048usize {
            if i > 0 {
                big_arr.push(',');
            }
            big_arr.push_str(&i.to_string());
        }
        big_arr.push(']');

        let mut big_obj = String::from("{");
        for i in 0..2048usize {
            if i > 0 {
                big_obj.push(',');
            }
            big_obj.push_str(&format!("\"k{i}\":{i}"));
        }
        big_obj.push('}');

        let mut dup_obj = String::from("{");
        for i in 0..2048usize {
            if i > 0 {
                dup_obj.push(',');
            }
            dup_obj.push_str("\"dup\":1");
        }
        dup_obj.push('}');

        for i in 0..300usize {
            match i % 3 {
                0 => assert!(serde_json::from_str::<BoundedVec<u32, 32>>(&big_arr).is_err()),
                1 => assert!(
                    serde_json::from_str::<BoundedBTreeMap<BoundedStr<16>, u32, 32>>(&big_obj)
                        .is_err()
                ),
                _ => assert!(
                    serde_json::from_str::<BoundedBTreeMap<BoundedStr<16>, u32, 32>>(&dup_obj)
                        .is_err()
                ),
            }
            mutations += 1;
        }
    }

    assert!(
        mutations >= 2_400,
        "expected >= 2,400 mutations, ran {mutations}"
    );
    let ooms = ALLOC.oom_rejections.load(Ordering::Relaxed);
    let peak = ALLOC.peak_bytes.load(Ordering::Relaxed);
    assert_eq!(ooms, 0, "expected 0 OOM rejections under 32 MiB cap");
    assert!(
        peak < HEAP_CAP_BYTES,
        "peak heap {peak} bytes exceeded 32 MiB cap ({HEAP_CAP_BYTES})"
    );
}
