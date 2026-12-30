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
    BaoInclusionProofCore, BaoProofSibling, EnvelopeSalt, RetentionPolicy, WireRetentionPolicy,
    EMPTY_BAO_ROOT_BLAKE3, MAX_BAO_BITSET_CHUNKS, MAX_SANE_UNIX_EPOCH_SECS,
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

    assert!(
        mutations >= 2_000,
        "expected >= 2,000 mutations, ran {mutations}"
    );
    let ooms = ALLOC.oom_rejections.load(Ordering::Relaxed);
    let peak = ALLOC.peak_bytes.load(Ordering::Relaxed);
    assert_eq!(ooms, 0, "expected 0 OOM rejections under 32 MiB cap");
    assert!(
        peak < HEAP_CAP_BYTES,
        "peak heap {peak} bytes exceeded 32 MiB cap ({HEAP_CAP_BYTES})"
    );
}
