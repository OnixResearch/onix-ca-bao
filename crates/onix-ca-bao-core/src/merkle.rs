//! Canonical `ca-bao.16k.v1` 16 KiB Merkle tree hashing, promote-unpaired reduction,
//! and `O(log N)` chunk inclusion proofs.
//!
//! Specification:
//! - Leaf: `BLAKE3(b"ca-bao.16k.leaf.v1\0" || chunk_index_u64_le || chunk_len_u64_le || chunk_bytes)`
//! - Parent: `BLAKE3(b"ca-bao.16k.parent.v1\0" || tree_level_u32_le || pair_index_u64_le || left_32 || right_32)`
//! - Odd trailing node: promoted unchanged to the next tree level (no sibling consumed)
//! - Root: `BLAKE3(b"ca-bao.16k.root.v1\0" || total_bytes_u64_le || total_chunks_u64_le || [top_32 if total_chunks > 0])`

use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::error::BaoCoreError;

/// Fixed 16 KiB chunk size for `ca-bao.16k.v1` Merkle trees.
pub const BAO_CHUNK_BYTES: usize = 16_384;

/// Fixed 16 KiB chunk size as `u32`.
pub const BAO_CHUNK_BYTES_U32: u32 = 16_384;

/// Fixed 16 KiB chunk size as `u64`.
pub const BAO_CHUNK_BYTES_U64: u64 = 16_384;

/// Domain separation prefix for `ca-bao.16k.v1` leaf hashes.
pub const BAO_LEAF_DOMAIN: &[u8] = b"ca-bao.16k.leaf.v1\0";

/// Domain separation prefix for `ca-bao.16k.v1` internal parent hashes.
pub const BAO_PARENT_DOMAIN: &[u8] = b"ca-bao.16k.parent.v1\0";

/// Domain separation prefix for `ca-bao.16k.v1` root finalization.
pub const BAO_ROOT_DOMAIN: &[u8] = b"ca-bao.16k.root.v1\0";

/// Canonical BLAKE3 content digest for a 0-byte blob (`BLAKE3("")`).
pub const EMPTY_CONTENT_BLAKE3: &str =
    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";

/// Canonical `ca-bao.16k.v1` Merkle root digest for a 0-byte blob.
pub const EMPTY_BAO_ROOT_BLAKE3: &str =
    "ccc8dd32f79bc0ea599f7c9dc4f656946dc152b6fdd1dbbf6e0e0ccbe05e9dfa";

/// Maximum number of sibling nodes permitted in an `O(log N)` inclusion proof (`log2(u64::MAX)`).
pub const MAX_INCLUSION_PROOF_SIBLINGS: usize = 64;

/// Return `true` iff `value` is exactly 64 lowercase hexadecimal ASCII characters.
#[must_use]
pub const fn is_canonical_blake3_hex(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 64 {
        return false;
    }
    let mut i = 0;
    while i < 64 {
        if !matches!(bytes[i], b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
        i += 1;
    }
    true
}

/// Compute the canonical 64-character lowercase hexadecimal BLAKE3 digest of `bytes`.
#[must_use]
pub fn blake3_hex(bytes: &[u8]) -> String {
    encode_blake3_hex(blake3::hash(bytes).as_bytes())
}

/// Format a 32-byte digest as a canonical 64-character lowercase hexadecimal string.
#[must_use]
pub fn encode_blake3_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

const fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Decode a canonical 64-character lowercase hexadecimal BLAKE3 digest into `[u8; 32]`.
pub fn decode_blake3_hex(field: &'static str, hex: &str) -> Result<[u8; 32], BaoCoreError> {
    if !is_canonical_blake3_hex(hex) {
        return Err(BaoCoreError::InvalidDigestHex {
            field,
            value: String::from(hex),
        });
    }
    let mut out = [0u8; 32];
    let raw = hex.as_bytes();
    for (idx, dst) in out.iter_mut().enumerate() {
        let hi = decode_lower_hex_nibble(raw[idx * 2]).ok_or_else(|| {
            BaoCoreError::InvalidDigestHex {
                field,
                value: String::from(hex),
            }
        })?;
        let lo = decode_lower_hex_nibble(raw[idx * 2 + 1]).ok_or_else(|| {
            BaoCoreError::InvalidDigestHex {
                field,
                value: String::from(hex),
            }
        })?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

/// Constant-time equality comparison for fixed-length byte slices.
#[must_use]
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Compute the canonical `ca-bao.16k.v1` leaf digest for `(chunk_index, chunk_bytes)`.
#[must_use]
pub fn hash_bao_leaf(chunk_index: u64, chunk_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BAO_LEAF_DOMAIN);
    hasher.update(&chunk_index.to_le_bytes());
    let chunk_len = u64::try_from(chunk_bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&chunk_len.to_le_bytes());
    hasher.update(chunk_bytes);
    *hasher.finalize().as_bytes()
}

/// Compute the canonical 64-character lowercase hexadecimal `ca-bao.16k.v1` leaf digest.
#[must_use]
pub fn hash_bao_leaf_hex(chunk_index: u64, chunk_bytes: &[u8]) -> String {
    encode_blake3_hex(&hash_bao_leaf(chunk_index, chunk_bytes))
}

/// Compute the canonical `ca-bao.16k.v1` internal parent digest for a sibling pair.
///
/// `tree_level` is widened to a 4-byte little-endian `u32` (`u32::from(tree_level).to_le_bytes()`)
/// for bit-exact parity with the cross-repository `ca-bao.16k.v1` wire specification.
#[must_use]
pub fn hash_bao_parent(
    tree_level: u8,
    pair_index: u64,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BAO_PARENT_DOMAIN);
    hasher.update(&u32::from(tree_level).to_le_bytes());
    hasher.update(&pair_index.to_le_bytes());
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Finalize the canonical `ca-bao.16k.v1` Merkle root for a non-empty blob from its top node.
#[must_use]
pub fn finalize_bao_root(top_hash: &[u8; 32], total_bytes: u64, total_chunks: u64) -> [u8; 32] {
    finalize_bao_root_opt(Some(top_hash), total_bytes, total_chunks)
}

/// Finalize the canonical `ca-bao.16k.v1` Merkle root from an optional top node.
///
/// Pass `top_hash = None`, `total_bytes = 0`, `total_chunks = 0` for the canonical
/// 0-byte blob root (`EMPTY_BAO_ROOT_BLAKE3`).
#[must_use]
pub fn finalize_bao_root_opt(
    top_hash: Option<&[u8; 32]>,
    total_bytes: u64,
    total_chunks: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BAO_ROOT_DOMAIN);
    hasher.update(&total_bytes.to_le_bytes());
    hasher.update(&total_chunks.to_le_bytes());
    if let Some(top) = top_hash {
        hasher.update(top);
    }
    *hasher.finalize().as_bytes()
}

/// Return the canonical number of 16 KiB chunks for `total_bytes` (`0` when `total_bytes == 0`).
#[must_use]
pub const fn expected_chunk_count(total_bytes: u64) -> u64 {
    total_bytes.div_ceil(BAO_CHUNK_BYTES_U64)
}

/// Return the exact expected byte length of `chunk_index` in a blob of `total_bytes`.
pub fn expected_chunk_len(total_bytes: u64, chunk_index: u64) -> Result<usize, BaoCoreError> {
    let total_chunks = expected_chunk_count(total_bytes);
    if total_chunks == 0 || chunk_index >= total_chunks {
        return Err(BaoCoreError::ChunkIndexOutOfBounds {
            chunk_index,
            total_chunks,
        });
    }
    if chunk_index + 1 < total_chunks {
        return Ok(BAO_CHUNK_BYTES);
    }
    let remainder = total_bytes % BAO_CHUNK_BYTES_U64;
    let len_u64 = if remainder == 0 {
        BAO_CHUNK_BYTES_U64
    } else {
        remainder
    };
    usize::try_from(len_u64).map_err(|_| BaoCoreError::LimitExceeded {
        reason: "chunk length exceeds platform usize",
    })
}

fn fold_level_once(nodes: &[[u8; 32]], tree_level: u8) -> Vec<[u8; 32]> {
    let mut next = Vec::with_capacity(nodes.len().div_ceil(2));
    let (pairs, remainder) = nodes.as_chunks::<2>();
    for (pair_idx, pair) in pairs.iter().enumerate() {
        let pair_index = u64::try_from(pair_idx).unwrap_or(u64::MAX);
        next.push(hash_bao_parent(tree_level, pair_index, &pair[0], &pair[1]));
    }
    if let Some(unpaired) = remainder.first() {
        next.push(*unpaired);
    }
    next
}

/// Fold ordered 16 KiB `ca-bao.16k.v1` leaf digests into the canonical 32-byte Merkle root.
pub fn fold_bao_root_from_leaf_digests(
    leaf_digests: &[[u8; 32]],
    total_bytes: u64,
) -> Result<[u8; 32], BaoCoreError> {
    let expected = expected_chunk_count(total_bytes);
    let actual = u64::try_from(leaf_digests.len()).unwrap_or(u64::MAX);
    if actual != expected {
        return Err(BaoCoreError::ChunkCountMismatch { expected, actual });
    }
    if leaf_digests.is_empty() {
        return Ok(finalize_bao_root_opt(None, 0, 0));
    }

    let mut level = leaf_digests.to_vec();
    let mut tree_level: u8 = 0;
    while level.len() > 1 {
        if usize::from(tree_level) >= MAX_INCLUSION_PROOF_SIBLINGS {
            return Err(BaoCoreError::ProofDepthExceeded {
                actual: usize::from(tree_level).saturating_add(1),
                max: MAX_INCLUSION_PROOF_SIBLINGS,
            });
        }
        level = fold_level_once(&level, tree_level);
        tree_level = tree_level.saturating_add(1);
    }
    Ok(finalize_bao_root(&level[0], total_bytes, actual))
}

/// Fold ordered 64-lowercase-hex `ca-bao.16k.v1` leaf digests into the canonical hex Merkle root.
pub fn fold_bao_root_from_leaf_hexes<S: AsRef<str>>(
    leaf_hexes: &[S],
    total_bytes: u64,
) -> Result<String, BaoCoreError> {
    let expected = expected_chunk_count(total_bytes);
    let actual = u64::try_from(leaf_hexes.len()).unwrap_or(u64::MAX);
    if actual != expected {
        return Err(BaoCoreError::ChunkCountMismatch { expected, actual });
    }
    let mut digests = Vec::with_capacity(leaf_hexes.len());
    for hex in leaf_hexes {
        digests.push(decode_blake3_hex("leaf_hexes", hex.as_ref())?);
    }
    let root = fold_bao_root_from_leaf_digests(&digests, total_bytes)?;
    Ok(encode_blake3_hex(&root))
}

/// Compute ordered 16 KiB `ca-bao.16k.v1` leaf hex digests for `data`.
#[must_use]
pub fn compute_bao_leaf_hexes(data: &[u8]) -> Vec<String> {
    let mut out = Vec::with_capacity(data.len().div_ceil(BAO_CHUNK_BYTES));
    for (idx, chunk) in data.chunks(BAO_CHUNK_BYTES).enumerate() {
        let chunk_index = u64::try_from(idx).unwrap_or(u64::MAX);
        out.push(hash_bao_leaf_hex(chunk_index, chunk));
    }
    out
}

/// Compute the canonical 32-byte `ca-bao.16k.v1` Merkle root directly from raw `data`.
#[must_use]
pub fn compute_bao_root_bytes(data: &[u8]) -> [u8; 32] {
    let total_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if data.is_empty() {
        return finalize_bao_root_opt(None, 0, 0);
    }
    let mut level: Vec<[u8; 32]> = data
        .chunks(BAO_CHUNK_BYTES)
        .enumerate()
        .map(|(idx, chunk)| hash_bao_leaf(u64::try_from(idx).unwrap_or(u64::MAX), chunk))
        .collect();
    let total_chunks = u64::try_from(level.len()).unwrap_or(u64::MAX);
    let mut tree_level: u8 = 0;
    while level.len() > 1 {
        level = fold_level_once(&level, tree_level);
        tree_level = tree_level.saturating_add(1);
    }
    finalize_bao_root(&level[0], total_bytes, total_chunks)
}

/// Compute the canonical 64-character lowercase hex `ca-bao.16k.v1` Merkle root from raw `data`.
#[must_use]
pub fn compute_bao_root_hex(data: &[u8]) -> String {
    encode_blake3_hex(&compute_bao_root_bytes(data))
}

/// Single sibling step along an `O(log N)` `ca-bao.16k.v1` Merkle inclusion path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaoProofSibling {
    /// Zero-based Merkle tree level (`0..64`).
    pub tree_level: u8,
    /// Zero-based pair index at `tree_level`.
    pub pair_index: u64,
    /// `true` when this sibling is the left child (`hash(sibling, current)`),
    /// `false` when this sibling is the right child (`hash(current, sibling)`).
    pub is_left_sibling: bool,
    /// Canonical 64-character lowercase hexadecimal BLAKE3 digest of the sibling subtree.
    pub hash_hex: String,
}

impl BaoProofSibling {
    /// Return `true` when this sibling is the right child (`!self.is_left_sibling`).
    #[must_use]
    pub const fn is_right(&self) -> bool {
        !self.is_left_sibling
    }

    /// Return `self.tree_level` widened to `u32`.
    #[must_use]
    pub const fn tree_level_u32(&self) -> u32 {
        self.tree_level as u32
    }
}

/// Schema-agnostic `O(log N)` `ca-bao.16k.v1` Merkle inclusion proof core for a single 16 KiB chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaoInclusionProofCore {
    /// Canonical 64-character lowercase hexadecimal `ca-bao.16k.v1` Merkle root digest.
    pub bao_root_hex: String,
    /// Exact uncompressed blob length in bytes (`> 0`).
    pub total_bytes: u64,
    /// Exact total 16 KiB chunk count (`ceil(total_bytes / 16_384)`).
    pub total_chunks: u64,
    /// Zero-based index of the proven 16 KiB chunk.
    pub chunk_index: u64,
    /// Bottom-up sibling digests along the promote-unpaired Merkle path (`<= 64` entries).
    pub siblings: Vec<BaoProofSibling>,
}

/// Return the exact number of sibling steps required to prove `chunk_index` in a
/// promote-unpaired tree of `total_chunks` leaves (`0` if `total_chunks <= 1` or out of bounds).
#[must_use]
pub const fn expected_sibling_count(chunk_index: u64, total_chunks: u64) -> usize {
    if total_chunks <= 1 || chunk_index >= total_chunks {
        return 0;
    }
    let mut width = total_chunks;
    let mut pos = chunk_index;
    let mut count: usize = 0;
    while width > 1 {
        let is_unpaired_tail = pos.is_multiple_of(2) && pos + 1 == width;
        if !is_unpaired_tail {
            count += 1;
        }
        pos /= 2;
        width = width.div_ceil(2);
    }
    count
}

/// Validate `O(log N)` proof geometry (`total_bytes`, `total_chunks`, `chunk_index`,
/// sibling count, per-level `tree_level`/`pair_index`/`is_left_sibling`, and canonical hex digests)
/// in `O(log N)` time with zero heap allocations.
pub fn validate_inclusion_proof_geometry(
    total_bytes: u64,
    total_chunks: u64,
    chunk_index: u64,
    siblings: &[BaoProofSibling],
) -> Result<(), BaoCoreError> {
    if total_bytes == 0 {
        return Err(BaoCoreError::EmptyBlobProofUnsupported);
    }
    let expected_chunks = expected_chunk_count(total_bytes);
    if total_chunks != expected_chunks {
        return Err(BaoCoreError::ChunkCountMismatch {
            expected: expected_chunks,
            actual: total_chunks,
        });
    }
    if chunk_index >= total_chunks {
        return Err(BaoCoreError::ChunkIndexOutOfBounds {
            chunk_index,
            total_chunks,
        });
    }
    if siblings.len() > MAX_INCLUSION_PROOF_SIBLINGS {
        return Err(BaoCoreError::ProofDepthExceeded {
            actual: siblings.len(),
            max: MAX_INCLUSION_PROOF_SIBLINGS,
        });
    }

    let mut width = total_chunks;
    let mut pos = chunk_index;
    let mut tree_level: u8 = 0;
    let mut sib_idx: usize = 0;

    while width > 1 {
        let is_unpaired_tail = pos.is_multiple_of(2) && pos + 1 == width;
        if !is_unpaired_tail {
            let Some(sibling) = siblings.get(sib_idx) else {
                return Err(BaoCoreError::ProofSiblingCountMismatch {
                    expected: expected_sibling_count(chunk_index, total_chunks),
                    actual: siblings.len(),
                });
            };
            if sibling.tree_level != tree_level {
                return Err(BaoCoreError::ProofSiblingLevelMismatch {
                    expected_tree_level: tree_level,
                    actual_tree_level: sibling.tree_level,
                });
            }
            let expected_pair_index = pos / 2;
            let expected_is_left_sibling = pos % 2 == 1;
            if sibling.pair_index != expected_pair_index
                || sibling.is_left_sibling != expected_is_left_sibling
            {
                return Err(BaoCoreError::ProofSiblingGeometryMismatch {
                    tree_level,
                    expected_pair_index,
                    actual_pair_index: sibling.pair_index,
                    expected_is_left_sibling,
                    actual_is_left_sibling: sibling.is_left_sibling,
                });
            }
            if !is_canonical_blake3_hex(&sibling.hash_hex) {
                return Err(BaoCoreError::InvalidDigestHex {
                    field: "siblings.hash_hex",
                    value: sibling.hash_hex.clone(),
                });
            }
            sib_idx = sib_idx.saturating_add(1);
        }
        pos /= 2;
        width = width.div_ceil(2);
        tree_level = tree_level.saturating_add(1);
    }

    if sib_idx != siblings.len() {
        return Err(BaoCoreError::ProofSiblingCountMismatch {
            expected: sib_idx,
            actual: siblings.len(),
        });
    }

    Ok(())
}

/// Construct an `O(log N)` [`BaoInclusionProofCore`] for `chunk_index` from ordered leaf digests.
pub fn build_inclusion_proof_from_leaf_digests(
    leaf_digests: &[[u8; 32]],
    total_bytes: u64,
    chunk_index: u64,
) -> Result<BaoInclusionProofCore, BaoCoreError> {
    if total_bytes == 0 {
        return Err(BaoCoreError::EmptyBlobProofUnsupported);
    }
    let total_chunks = expected_chunk_count(total_bytes);
    let actual_chunks = u64::try_from(leaf_digests.len()).unwrap_or(u64::MAX);
    if actual_chunks != total_chunks {
        return Err(BaoCoreError::ChunkCountMismatch {
            expected: total_chunks,
            actual: actual_chunks,
        });
    }
    if chunk_index >= total_chunks {
        return Err(BaoCoreError::ChunkIndexOutOfBounds {
            chunk_index,
            total_chunks,
        });
    }
    let mut pos =
        usize::try_from(chunk_index).map_err(|_| BaoCoreError::ChunkIndexOutOfBounds {
            chunk_index,
            total_chunks,
        })?;

    let mut level = leaf_digests.to_vec();
    let mut tree_level: u8 = 0;
    let mut siblings = Vec::new();

    while level.len() > 1 {
        if siblings.len() >= MAX_INCLUSION_PROOF_SIBLINGS {
            return Err(BaoCoreError::ProofDepthExceeded {
                actual: siblings.len().saturating_add(1),
                max: MAX_INCLUSION_PROOF_SIBLINGS,
            });
        }
        let is_unpaired_tail = pos % 2 == 0 && pos + 1 == level.len();
        if !is_unpaired_tail {
            let is_left_sibling = pos % 2 == 1;
            let sib_pos = if is_left_sibling { pos - 1 } else { pos + 1 };
            let pair_index = u64::try_from(pos / 2).unwrap_or(u64::MAX);
            siblings.push(BaoProofSibling {
                tree_level,
                pair_index,
                is_left_sibling,
                hash_hex: encode_blake3_hex(&level[sib_pos]),
            });
        }
        level = fold_level_once(&level, tree_level);
        pos /= 2;
        tree_level = tree_level.saturating_add(1);
    }

    let root = finalize_bao_root(&level[0], total_bytes, total_chunks);
    Ok(BaoInclusionProofCore {
        bao_root_hex: encode_blake3_hex(&root),
        total_bytes,
        total_chunks,
        chunk_index,
        siblings,
    })
}

/// Construct an `O(log N)` [`BaoInclusionProofCore`] from ordered 64-lowercase-hex leaf digests.
pub fn build_inclusion_proof_from_leaf_hexes<S: AsRef<str>>(
    leaf_hexes: &[S],
    total_bytes: u64,
    chunk_index: u64,
) -> Result<BaoInclusionProofCore, BaoCoreError> {
    if total_bytes == 0 {
        return Err(BaoCoreError::EmptyBlobProofUnsupported);
    }
    let expected = expected_chunk_count(total_bytes);
    let actual = u64::try_from(leaf_hexes.len()).unwrap_or(u64::MAX);
    if actual != expected {
        return Err(BaoCoreError::ChunkCountMismatch { expected, actual });
    }
    let mut digests = Vec::with_capacity(leaf_hexes.len());
    for hex in leaf_hexes {
        digests.push(decode_blake3_hex("leaf_hexes", hex.as_ref())?);
    }
    build_inclusion_proof_from_leaf_digests(&digests, total_bytes, chunk_index)
}

/// Verify an `O(log N)` [`BaoInclusionProofCore`] against a pre-computed 32-byte leaf digest.
pub fn verify_inclusion_proof_with_leaf_digest(
    proof: &BaoInclusionProofCore,
    chunk_leaf_digest: &[u8; 32],
) -> Result<(), BaoCoreError> {
    let expected_root = decode_blake3_hex("bao_root_hex", &proof.bao_root_hex)?;
    validate_inclusion_proof_geometry(
        proof.total_bytes,
        proof.total_chunks,
        proof.chunk_index,
        &proof.siblings,
    )?;

    let mut current = *chunk_leaf_digest;
    for sibling in &proof.siblings {
        let sib_bytes = decode_blake3_hex("siblings.hash_hex", &sibling.hash_hex)?;
        current = if sibling.is_left_sibling {
            hash_bao_parent(sibling.tree_level, sibling.pair_index, &sib_bytes, &current)
        } else {
            hash_bao_parent(sibling.tree_level, sibling.pair_index, &current, &sib_bytes)
        };
    }

    let computed_root = finalize_bao_root(&current, proof.total_bytes, proof.total_chunks);
    if !constant_time_eq(&computed_root, &expected_root) {
        return Err(BaoCoreError::ProofRootMismatch {
            expected: proof.bao_root_hex.clone(),
            actual: encode_blake3_hex(&computed_root),
        });
    }
    Ok(())
}

/// Verify raw `chunk_bytes` for a single 16 KiB slice against `proof` in `O(log N)` time.
pub fn verify_inclusion_proof_bytes(
    proof: &BaoInclusionProofCore,
    chunk_bytes: &[u8],
) -> Result<(), BaoCoreError> {
    let _ = decode_blake3_hex("bao_root_hex", &proof.bao_root_hex)?;
    validate_inclusion_proof_geometry(
        proof.total_bytes,
        proof.total_chunks,
        proof.chunk_index,
        &proof.siblings,
    )?;
    let expected_len = expected_chunk_len(proof.total_bytes, proof.chunk_index)?;
    if chunk_bytes.len() != expected_len {
        return Err(BaoCoreError::ChunkLengthMismatch {
            chunk_index: proof.chunk_index,
            expected: expected_len,
            actual: chunk_bytes.len(),
        });
    }
    let leaf = hash_bao_leaf(proof.chunk_index, chunk_bytes);
    verify_inclusion_proof_with_leaf_digest(proof, &leaf)
}
