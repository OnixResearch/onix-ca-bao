#![no_std]
#![forbid(unsafe_code)]

//! Pure `#![no_std]` + `alloc` implementation of the `ca-bao.16k.v1` content-addressed
//! Merkle specification and companion security primitives:
//!
//! - [`merkle`]: 16 KiB `ca-bao.16k.v1` leaf/parent/root hashing, promote-unpaired binary
//!   Merkle reduction, and `O(log N)` inclusion proofs.
//! - [`bao_range`]: pure byte-range -> 16 KiB Bao chunk-index planner, Polars-free
//!   [`ParquetFooterWindow`] geometry, and verified chunk-slice assembly.
//! - [`bitset`]: bounded [`BaoChunkBitset`] for delta chunk sync with `O(1)` fail-closed
//!   validation against hostile `chunk_count` values.
//! - [`retention`]: orthogonal [`RetentionPolicy`] join-semilattice and legacy
//!   [`WireRetentionPolicy`] migration.
//! - [`envelope`]: sealed [`EnvelopeSalt`], [`ZeroizingSubkey`], keyed BLAKE3 length-prefixed
//!   subkey derivation, length-prefixed AAD construction, and 96-bit / 192-bit chunk nonces.
//! - [`uri`]: canonical `ca://<64-lowercase-hex>` URI parsing with Unicode whitespace,
//!   control (`Cc`), `U+034F` Combining Grapheme Joiner, and format (`Cf`) smuggling rejection.
//! - [`aspen_fabric`]: pure `#![no_std]` Aspen + Iroh security kernel (validated
//!   [`Blake3Hex`], [`IrohEndpointIdHex`] peer pinning, chunked [`IrohBlobManifest`] +
//!   [`VerifiedBlobManifest`], authenticated [`PiiPurgeReceipt`], single-tag Macaroon
//!   [`AspenCapabilityChain`], and content-addressed [`ProllyWorldCommit`] O(Delta) diff).
//! - [`bounded`]: compile-time bounded [`BoundedStr`], [`BoundedVec`], and [`BoundedBTreeMap`]
//!   containers with pre-allocation streaming `serde::Deserialize` OOM guards.

extern crate alloc;

pub mod aspen_fabric;
pub mod bao_range;
pub mod bitset;
pub mod bounded;
pub mod envelope;
pub mod error;
pub mod merkle;
pub mod retention;
pub mod uri;

pub use aspen_fabric::{
    decode_capability_header, diff_world_commits, encode_capability_header, try_diff_world_commits,
    AspenActionScope, AspenAttenuationSpec, AspenCapabilityChain, AspenCapabilityGrant,
    AspenCapabilityWitness, AspenFabricError, AspenRootGrantSpec, Blake3Hex,
    CapabilityVerifyOptions, IrohBlobChunk, IrohBlobManifest, IrohEndpointIdHex, IrohPeerPinPolicy,
    IrohPeerPinWitness, PiiPurgeEntry, PiiPurgeReceipt, ProllyBucket, ProllyWorldCommit,
    ProllyWorldDiff, ReplaceAllRequirement, RetentionPurgeWitness, VerifiedBlobManifest,
    ASPEN_CAPABILITY_HEADER, ASPEN_CAPABILITY_SCHEMA_V1, ASPEN_IROH_BLOB_SCHEMA_V1,
    ASPEN_PROLLY_WORLD_SCHEMA_V1, ASPEN_RETENTION_PURGE_SCHEMA_V1, DEFAULT_IROH_BLOB_CHUNK_SIZE,
    MAX_CAPABILITY_CHAIN_DEPTH, MAX_CAPABILITY_HEADER_DECODED_BYTES,
    MAX_CAPABILITY_HEADER_ENCODED_BYTES, MAX_IDENTIFIER_LEN, MAX_IROH_BLOB_CHUNKS,
    MAX_IROH_SINGLE_BLOB_BYTES, MAX_PROLLY_BUCKETS, MIN_IROH_NON_FINAL_CHUNK_BYTES,
    PROLLY_MAX_BUCKET_ENTRIES,
};
pub use bao_range::{
    assemble_verified_range_from_leaf_hexes, assemble_verified_range_with_proofs, plan_chunk_range,
    plan_chunk_ranges, verify_and_extract_parquet_footer_envelope, verify_chunk_against_leaf_hex,
    BaoRangeMetrics, ByteRange, ChunkSpan, ParquetFooterWindow, DEFAULT_MAX_PARQUET_FOOTER_BYTES,
    DEFAULT_MAX_RANGE_BYTES, MIN_PARQUET_FILE_BYTES, PARQUET_HEADER_LEN, PARQUET_MAGIC,
    PARQUET_TRAILER_LEN,
};
pub use bitset::{BaoChunkBitset, MAX_BAO_BITSET_CHUNKS};
pub use bounded::{BoundedBTreeMap, BoundedStr, BoundedVec, MAX_STREAMING_PREALLOC_CAP};
pub use envelope::{
    build_length_prefixed_aad, derive_192bit_xchacha_nonce, derive_envelope_subkey,
    monotonic_96bit_nonce, EnvelopeSalt, ZeroizingSubkey,
};
pub use error::BaoCoreError;
pub use merkle::{
    blake3_hex, build_inclusion_proof_from_leaf_digests, build_inclusion_proof_from_leaf_hexes,
    compute_bao_leaf_hexes, compute_bao_root_bytes, compute_bao_root_hex, constant_time_eq,
    decode_blake3_hex, encode_blake3_hex, expected_chunk_count, expected_chunk_len,
    expected_sibling_count, finalize_bao_root, finalize_bao_root_opt,
    fold_bao_root_from_leaf_digests, fold_bao_root_from_leaf_hexes, hash_bao_leaf,
    hash_bao_leaf_hex, hash_bao_parent, is_canonical_blake3_hex, validate_inclusion_proof_geometry,
    verify_inclusion_proof_bytes, verify_inclusion_proof_with_leaf_digest, BaoInclusionProofCore,
    BaoProofSibling, BAO_CHUNK_BYTES, BAO_CHUNK_BYTES_U32, BAO_CHUNK_BYTES_U64, BAO_LEAF_DOMAIN,
    BAO_PARENT_DOMAIN, BAO_ROOT_DOMAIN, EMPTY_BAO_ROOT_BLAKE3, EMPTY_CONTENT_BLAKE3,
    MAX_INCLUSION_PROOF_SIBLINGS,
};
pub use retention::{
    validate_epoch_secs, RetentionPolicy, WireRetentionPolicy, MAX_SANE_UNIX_EPOCH_SECS,
};
pub use uri::{is_leading_ca_uri_obfuscation, parse_canonical_ca_uri, CA_URI_PREFIX};
