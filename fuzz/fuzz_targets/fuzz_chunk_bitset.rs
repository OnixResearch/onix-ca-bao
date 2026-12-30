#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use onix_ca_bao_core::{BaoChunkBitset, MAX_BAO_BITSET_CHUNKS};

#[derive(Debug, Arbitrary)]
struct BitsetFuzzInput {
    chunk_count: u64,
    bits: Vec<u8>,
    toggle_idx: u64,
    raw_json: Vec<u8>,
}

fuzz_target!(|input: BitsetFuzzInput| {
    let mut bitset = BaoChunkBitset {
        chunk_count: input.chunk_count,
        bits: input.bits,
    };
    let _ = BaoChunkBitset::expected_byte_len(input.chunk_count);
    if input.chunk_count <= 4_096 || input.chunk_count > MAX_BAO_BITSET_CHUNKS {
        let _ = BaoChunkBitset::try_empty(input.chunk_count);
        let _ = BaoChunkBitset::try_full(input.chunk_count);
    }
    let valid = bitset.validate().is_ok();
    if valid {
        assert!(bitset.chunk_count <= MAX_BAO_BITSET_CHUNKS);
        assert!(bitset.present_count() <= bitset.chunk_count);
        if bitset.is_complete() {
            assert_eq!(bitset.present_count(), bitset.chunk_count);
        }
    }
    let _ = bitset.contains(input.toggle_idx);
    let _ = bitset.try_set(input.toggle_idx);
    let _ = bitset.try_clear(input.toggle_idx);
    let _ = bitset.have_fraction();
    if bitset.chunk_count <= 8_192 || bitset.chunk_count > MAX_BAO_BITSET_CHUNKS {
        let _ = bitset.try_missing_chunk_indices();
        let baseline = BaoChunkBitset::try_empty(16).expect("small bitset");
        let _ = bitset.try_missing_relative_to(&baseline);
        let _ = baseline.try_missing_relative_to(&bitset);
    }

    if let Ok(wire) = serde_json::from_slice::<BaoChunkBitset>(&input.raw_json) {
        let _ = wire.validate();
        let _ = wire.present_count();
        let _ = wire.is_complete();
        if wire.chunk_count <= 8_192 || wire.chunk_count > MAX_BAO_BITSET_CHUNKS {
            let _ = wire.try_missing_chunk_indices();
        }
    }
});
