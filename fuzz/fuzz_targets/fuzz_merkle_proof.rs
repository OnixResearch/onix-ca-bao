#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use onix_ca_bao_core::{
    build_inclusion_proof_from_leaf_hexes, compute_bao_leaf_hexes, compute_bao_root_hex,
    expected_chunk_len, validate_inclusion_proof_geometry, verify_inclusion_proof_bytes,
    BaoInclusionProofCore, BaoProofSibling, BAO_CHUNK_BYTES,
};

#[derive(Debug, Arbitrary)]
struct MerkleFuzzInput {
    payload: Vec<u8>,
    chunk_selector: u16,
    tamper_byte_idx: u16,
    tamper_xor: u8,
    raw_proof_json: Vec<u8>,
}

fuzz_target!(|input: MerkleFuzzInput| {
    // Cap payload to 8 chunks (128 KiB) so libFuzzer maintains high exec/s under 64 MiB RSS.
    let cap = BAO_CHUNK_BYTES * 8;
    let data = if input.payload.len() > cap {
        &input.payload[..cap]
    } else {
        &input.payload
    };

    let root = compute_bao_root_hex(data);
    let leaves = compute_bao_leaf_hexes(data);

    if !leaves.is_empty() {
        let chunk_idx = (input.chunk_selector as u64) % (leaves.len() as u64);
        let proof = build_inclusion_proof_from_leaf_hexes(&leaves, data.len() as u64, chunk_idx)
            .expect("valid inclusion proof for honest payload");
        assert_eq!(proof.bao_root_hex, root);

        let start = (chunk_idx as usize) * BAO_CHUNK_BYTES;
        let len = expected_chunk_len(data.len() as u64, chunk_idx).expect("expected chunk len");
        let chunk = &data[start..start + len];
        verify_inclusion_proof_bytes(&proof, chunk).expect("honest chunk must verify");

        // Non-zero 1-bit tamper MUST fail closed.
        if input.tamper_xor != 0 && !chunk.is_empty() {
            let mut tampered = chunk.to_vec();
            let pos = (input.tamper_byte_idx as usize) % tampered.len();
            tampered[pos] ^= input.tamper_xor;
            assert!(verify_inclusion_proof_bytes(&proof, &tampered).is_err());
        }
    }

    // Untrusted JSON proof deserialization & geometry validation must never panic.
    if let Ok(proof) = serde_json::from_slice::<BaoInclusionProofCore>(&input.raw_proof_json) {
        let _ = validate_inclusion_proof_geometry(
            proof.total_bytes,
            proof.total_chunks,
            proof.chunk_index,
            &proof.siblings,
        );
        let _ = verify_inclusion_proof_bytes(&proof, data);
    }

    if let Ok(sibling) = serde_json::from_slice::<BaoProofSibling>(&input.raw_proof_json) {
        let _ = validate_inclusion_proof_geometry(data.len() as u64, 1, 0, &[sibling]);
    }
});
