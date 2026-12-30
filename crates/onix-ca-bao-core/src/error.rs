//! Structured fail-closed error type for `onix-ca-bao-core`.

use alloc::string::String;
use core::fmt;

/// Structured error returned by pure `ca-bao.16k.v1` verification and validation routines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaoCoreError {
    /// A digest string is not a canonical 64-character lowercase hexadecimal BLAKE3 digest.
    InvalidDigestHex {
        /// Logical field name containing the invalid digest.
        field: &'static str,
        /// Observed invalid string value.
        value: String,
    },
    /// Chunk count does not match `ceil(total_bytes / BAO_CHUNK_BYTES)`.
    ChunkCountMismatch {
        /// Expected chunk count derived from `total_bytes`.
        expected: u64,
        /// Actual chunk count supplied by caller or wire payload.
        actual: u64,
    },
    /// Requested chunk index is outside `0..total_chunks`.
    ChunkIndexOutOfBounds {
        /// Requested 0-based chunk index.
        chunk_index: u64,
        /// Total chunk count for the blob.
        total_chunks: u64,
    },
    /// An `O(log N)` chunk inclusion proof was requested or supplied for a 0-byte blob.
    EmptyBlobProofUnsupported,
    /// Supplied chunk byte length does not match the canonical chunk length for `(total_bytes, chunk_index)`.
    ChunkLengthMismatch {
        /// 0-based chunk index.
        chunk_index: u64,
        /// Expected byte length.
        expected: usize,
        /// Actual byte length supplied.
        actual: usize,
    },
    /// Inclusion proof sibling list exceeds [`crate::MAX_INCLUSION_PROOF_SIBLINGS`].
    ProofDepthExceeded {
        /// Actual number of siblings supplied.
        actual: usize,
        /// Maximum permitted siblings (`64`).
        max: usize,
    },
    /// Inclusion proof sibling count does not match the deterministic promote-unpaired tree path.
    ProofSiblingCountMismatch {
        /// Expected sibling count.
        expected: usize,
        /// Actual sibling count.
        actual: usize,
    },
    /// Inclusion proof sibling `tree_level` disagrees with the deterministic Merkle walk.
    ProofSiblingLevelMismatch {
        /// Expected `tree_level` (`0..=63`).
        expected_tree_level: u8,
        /// Actual `tree_level` in the proof.
        actual_tree_level: u8,
    },
    /// Inclusion proof sibling `pair_index` or `is_left_sibling` disagrees with tree geometry.
    ProofSiblingGeometryMismatch {
        /// Merkle tree level where mismatch occurred.
        tree_level: u8,
        /// Expected `pair_index` at `tree_level`.
        expected_pair_index: u64,
        /// Actual `pair_index` supplied.
        actual_pair_index: u64,
        /// Expected `is_left_sibling` orientation at `tree_level`.
        expected_is_left_sibling: bool,
        /// Actual `is_left_sibling` orientation supplied.
        actual_is_left_sibling: bool,
    },
    /// Recomputed `ca-bao.16k.v1` Merkle root does not match `proof.bao_root_hex`.
    ProofRootMismatch {
        /// Expected root digest from the proof.
        expected: String,
        /// Recomputed root digest.
        actual: String,
    },
    /// Bitset `chunk_count` exceeds [`crate::MAX_BAO_BITSET_CHUNKS`] or platform addressable size.
    BitsetChunkCountExceeded {
        /// Requested chunk count.
        chunk_count: u64,
        /// Maximum supported chunk count.
        max_chunks: u64,
    },
    /// Bitset backing byte slice does not match `ceil(chunk_count / 8)`.
    InvalidBitset {
        /// Bitset `chunk_count`.
        chunk_count: u64,
        /// Canonical byte length.
        expected_bytes: usize,
        /// Observed byte length.
        actual_bytes: usize,
    },
    /// Bitset final byte has non-zero trailing padding bits beyond `chunk_count`.
    InvalidBitsetPadding {
        /// Bitset `chunk_count`.
        chunk_count: u64,
        /// Observed final byte.
        trailing_byte: u8,
        /// Bitmask of valid bits in the final byte.
        valid_mask: u8,
    },
    /// Retention policy carries neither `indefinite = true` nor a `hold_until_epoch_secs` deadline.
    VacuousRetentionPolicy,
    /// UNIX epoch timestamp exceeds [`crate::MAX_SANE_UNIX_EPOCH_SECS`].
    TimestampOutOfRange {
        /// Logical field name containing the timestamp.
        field: &'static str,
        /// Observed UNIX epoch seconds.
        epoch_secs: u64,
        /// Maximum accepted UNIX epoch seconds.
        max_epoch_secs: u64,
    },
    /// Envelope salt hex is not a canonical 64-character lowercase hexadecimal string.
    InvalidEnvelopeSaltHex,
    /// Operating system CSPRNG failed while generating cryptographic material.
    CsprngUnavailable(String),
    /// A `ca://` URI failed canonical validation or smuggling checks.
    InvalidCaUri {
        /// Static diagnostic reason for rejection.
        reason: &'static str,
    },
    /// A platform or safety bound was exceeded.
    LimitExceeded {
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// A bounded container (`BoundedStr`, `BoundedVec`, `BoundedBTreeMap`) exceeded its compile-time capacity.
    BoundedCapacityExceeded {
        /// Container kind (`"BoundedStr"`, `"BoundedVec"`, or `"BoundedBTreeMap"`).
        kind: &'static str,
        /// Maximum permitted length or byte size.
        max: usize,
    },
    /// Requested byte range lies outside `0..total_bytes`.
    RangeOutOfBounds {
        /// Starting byte offset.
        offset: u64,
        /// Requested byte length.
        len: u64,
        /// Total blob byte length.
        total_bytes: u64,
    },
    /// Checked integer arithmetic overflowed during range or offset calculation.
    ArithmeticOverflow {
        /// Static description of the overflowing calculation.
        context: &'static str,
    },
    /// Parquet container header, trailer, or footer window failed structural validation.
    InvalidParquetFooter {
        /// Static diagnostic reason for rejection.
        reason: &'static str,
    },
    /// A verified chunk's recomputed `ca-bao.16k.v1` leaf digest disagreed with the manifest.
    ChunkLeafMismatch {
        /// Zero-based chunk index.
        chunk_index: u64,
        /// Expected canonical 64-character lowercase hex leaf digest.
        expected: String,
        /// Recomputed canonical 64-character lowercase hex leaf digest.
        actual: String,
    },
}

impl fmt::Display for BaoCoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDigestHex { field, value } => {
                write!(f, "invalid BLAKE3 hex digest in {field}: {value}")
            }
            Self::ChunkCountMismatch { expected, actual } => {
                write!(f, "chunk count mismatch: expected {expected}, got {actual}")
            }
            Self::ChunkIndexOutOfBounds {
                chunk_index,
                total_chunks,
            } => write!(
                f,
                "chunk_index {chunk_index} out of bounds for total_chunks {total_chunks}"
            ),
            Self::EmptyBlobProofUnsupported => {
                f.write_str("inclusion proof requires a non-empty blob (total_bytes > 0)")
            }
            Self::ChunkLengthMismatch {
                chunk_index,
                expected,
                actual,
            } => write!(
                f,
                "chunk {chunk_index} length mismatch: expected {expected} bytes, got {actual}"
            ),
            Self::ProofDepthExceeded { actual, max } => {
                write!(f, "inclusion proof depth {actual} exceeds maximum {max}")
            }
            Self::ProofSiblingCountMismatch { expected, actual } => write!(
                f,
                "inclusion proof sibling count mismatch: expected {expected}, got {actual}"
            ),
            Self::ProofSiblingLevelMismatch {
                expected_tree_level,
                actual_tree_level,
            } => write!(
                f,
                "inclusion proof tree_level mismatch: expected {expected_tree_level}, got {actual_tree_level}"
            ),
            Self::ProofSiblingGeometryMismatch {
                tree_level,
                expected_pair_index,
                actual_pair_index,
                expected_is_left_sibling,
                actual_is_left_sibling,
            } => write!(
                f,
                "inclusion proof geometry mismatch at tree_level {tree_level}: expected (pair_index={expected_pair_index}, is_left_sibling={expected_is_left_sibling}), got (pair_index={actual_pair_index}, is_left_sibling={actual_is_left_sibling})"
            ),
            Self::ProofRootMismatch { expected, actual } => write!(
                f,
                "inclusion proof root mismatch: expected {expected}, got {actual}"
            ),
            Self::BitsetChunkCountExceeded {
                chunk_count,
                max_chunks,
            } => write!(
                f,
                "Bao chunk bitset chunk_count {chunk_count} exceeds safety cap {max_chunks}"
            ),
            Self::InvalidBitset {
                chunk_count,
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "invalid Bao chunk bitset for {chunk_count} chunks: expected {expected_bytes} bytes, got {actual_bytes}"
            ),
            Self::InvalidBitsetPadding {
                chunk_count,
                trailing_byte,
                valid_mask,
            } => write!(
                f,
                "invalid Bao chunk bitset padding for {chunk_count} chunks: trailing byte 0x{trailing_byte:02x} violates mask 0x{valid_mask:02x}"
            ),
            Self::VacuousRetentionPolicy => f.write_str(
                "vacuous retention policy: neither indefinite nor timed hold_until_epoch_secs is set",
            ),
            Self::TimestampOutOfRange {
                field,
                epoch_secs,
                max_epoch_secs,
            } => write!(
                f,
                "timestamp {field}={epoch_secs} exceeds maximum sane UNIX epoch seconds ({max_epoch_secs})"
            ),
            Self::InvalidEnvelopeSaltHex => {
                f.write_str("envelope salt must be 64 lowercase hexadecimal characters")
            }
            Self::CsprngUnavailable(reason) => {
                write!(f, "OS CSPRNG unavailable: {reason}")
            }
            Self::InvalidCaUri { reason } => write!(f, "invalid ca:// URI: {reason}"),
            Self::LimitExceeded { reason } => write!(f, "limit exceeded: {reason}"),
            Self::BoundedCapacityExceeded { kind, max } => {
                write!(f, "{kind} exceeds maximum capacity of {max}")
            }
            Self::RangeOutOfBounds {
                offset,
                len,
                total_bytes,
            } => write!(
                f,
                "byte range offset={offset} len={len} out of bounds for total_bytes={total_bytes}"
            ),
            Self::ArithmeticOverflow { context } => {
                write!(f, "arithmetic overflow in {context}")
            }
            Self::InvalidParquetFooter { reason } => {
                write!(f, "invalid Parquet footer: {reason}")
            }
            Self::ChunkLeafMismatch {
                chunk_index,
                expected,
                actual,
            } => write!(
                f,
                "chunk {chunk_index} leaf digest mismatch: expected {expected}, got {actual}"
            ),
        }
    }
}

impl core::error::Error for BaoCoreError {}
