//! Pure `#![no_std]` + `alloc` byte-range to 16 KiB `ca-bao.16k.v1` chunk-index planner,
//! Polars-free Parquet footer window calculator, and verified chunk-slice assembly.
//!
//! All arithmetic is overflow-checked, all size caps (`max_bytes`, `max_footer_bytes`) are
//! enforced fail-closed before allocation, and every domain witness (`ByteRange`, `ChunkSpan`,
//! `ParquetFooterWindow`) uses private fields so invalid intervals cannot be constructed directly.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use serde::{Deserialize, Serialize};

use crate::error::BaoCoreError;
use crate::merkle::{
    constant_time_eq, decode_blake3_hex, encode_blake3_hex, expected_chunk_count,
    expected_chunk_len, hash_bao_leaf, verify_inclusion_proof_bytes, BaoInclusionProofCore,
    BAO_CHUNK_BYTES, BAO_CHUNK_BYTES_U64,
};

/// Canonical 4-byte Parquet file magic (`"PAR1"`).
pub const PARQUET_MAGIC: &[u8; 4] = b"PAR1";

/// Byte length of the leading Parquet magic header (`"PAR1"`).
pub const PARQUET_HEADER_LEN: u64 = 4;

/// Byte length of the trailing Parquet footer trailer (`[footer_len: u32 LE]["PAR1"]`).
pub const PARQUET_TRAILER_LEN: u64 = 8;

/// Minimum valid Parquet file length (`PARQUET_HEADER_LEN + PARQUET_TRAILER_LEN = 12`).
pub const MIN_PARQUET_FILE_BYTES: u64 = PARQUET_HEADER_LEN + PARQUET_TRAILER_LEN;

/// Default maximum Parquet footer byte length (metadata + 8-byte trailer = 16 MiB).
pub const DEFAULT_MAX_PARQUET_FOOTER_BYTES: u64 = 16 * 1024 * 1024;

/// Default maximum single range-assembly byte length (256 MiB).
pub const DEFAULT_MAX_RANGE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireByteRange {
    offset: u64,
    len: u64,
}

impl TryFrom<WireByteRange> for ByteRange {
    type Error = BaoCoreError;

    fn try_from(wire: WireByteRange) -> Result<Self, Self::Error> {
        Self::new(wire.offset, wire.len)
    }
}

/// Overflow-checked byte interval `[offset, offset + len)` within a `ca-bao.16k.v1` blob.
///
/// The inner `offset` and `len` fields are private and every constructor (including
/// `serde::Deserialize`) verifies `offset.checked_add(len).is_some()`, so [`ByteRange::end`]
/// can never overflow `u64`.
///
/// Direct struct construction fails to compile:
///
/// ```compile_fail
/// use onix_ca_bao_core::ByteRange;
///
/// let _forged = ByteRange { offset: u64::MAX, len: 1 };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "WireByteRange")]
pub struct ByteRange {
    offset: u64,
    len: u64,
}

impl ByteRange {
    /// Construct an overflow-checked [`ByteRange`] for `[offset, offset + len)`.
    pub fn new(offset: u64, len: u64) -> Result<Self, BaoCoreError> {
        offset
            .checked_add(len)
            .ok_or(BaoCoreError::ArithmeticOverflow {
                context: "ByteRange offset + len",
            })?;
        Ok(Self { offset, len })
    }

    /// Construct a [`ByteRange`] bounded by both `total_bytes` and `max_bytes`.
    pub fn new_bounded(
        offset: u64,
        len: u64,
        total_bytes: u64,
        max_bytes: u64,
    ) -> Result<Self, BaoCoreError> {
        if len > max_bytes {
            return Err(BaoCoreError::LimitExceeded {
                reason: "byte range length exceeds max_bytes cap",
            });
        }
        let range = Self::new(offset, len)?;
        if range.end() > total_bytes {
            return Err(BaoCoreError::RangeOutOfBounds {
                offset,
                len,
                total_bytes,
            });
        }
        Ok(range)
    }

    /// Construct a [`ByteRange`] from half-open endpoints `[start, end)`.
    pub fn from_start_end(start: u64, end: u64) -> Result<Self, BaoCoreError> {
        let len = end
            .checked_sub(start)
            .ok_or(BaoCoreError::RangeOutOfBounds {
                offset: start,
                len: 0,
                total_bytes: end,
            })?;
        Self::new(start, len)
    }

    /// Starting byte offset.
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// Byte length of the interval.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Return `true` iff `len == 0`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Exclusive ending byte offset (`offset + len`, guaranteed not to overflow `u64`).
    #[must_use]
    pub const fn end(&self) -> u64 {
        self.offset.saturating_add(self.len)
    }

    /// Sort and coalesce overlapping or adjacent non-empty [`ByteRange`] intervals while enforcing
    /// a cumulative merged byte cap of `max_total_bytes`.
    pub fn merge_sorted(ranges: &[Self], max_total_bytes: u64) -> Result<Vec<Self>, BaoCoreError> {
        let mut non_empty: Vec<Self> = ranges.iter().copied().filter(|r| !r.is_empty()).collect();
        if non_empty.is_empty() {
            return Ok(Vec::new());
        }
        non_empty.sort_by_key(|r| (r.offset, r.end()));

        let mut merged: Vec<Self> = Vec::with_capacity(non_empty.len());
        let mut cur_start = non_empty[0].offset;
        let mut cur_end = non_empty[0].end();
        let mut cumulative: u64 = 0;

        for r in non_empty.into_iter().skip(1) {
            if r.offset <= cur_end {
                if r.end() > cur_end {
                    cur_end = r.end();
                }
            } else {
                let interval = Self::from_start_end(cur_start, cur_end)?;
                cumulative = cumulative.checked_add(interval.len()).ok_or(
                    BaoCoreError::ArithmeticOverflow {
                        context: "merged ByteRange total bytes",
                    },
                )?;
                if cumulative > max_total_bytes {
                    return Err(BaoCoreError::LimitExceeded {
                        reason: "merged byte ranges exceed max_total_bytes cap",
                    });
                }
                merged.push(interval);
                cur_start = r.offset;
                cur_end = r.end();
            }
        }

        let last = Self::from_start_end(cur_start, cur_end)?;
        cumulative =
            cumulative
                .checked_add(last.len())
                .ok_or(BaoCoreError::ArithmeticOverflow {
                    context: "merged ByteRange total bytes",
                })?;
        if cumulative > max_total_bytes {
            return Err(BaoCoreError::LimitExceeded {
                reason: "merged byte ranges exceed max_total_bytes cap",
            });
        }
        merged.push(last);
        Ok(merged)
    }
}

/// Validated 16 KiB `ca-bao.16k.v1` chunk-index plan covering a [`ByteRange`] inside a blob
/// of `total_bytes`.
///
/// Constructed exclusively by [`plan_chunk_range`] so chunk indices and intra-chunk slice bounds
/// are guaranteed consistent and overflow-free.
///
/// Direct struct construction fails to compile:
///
/// ```compile_fail
/// use onix_ca_bao_core::{ByteRange, ChunkSpan};
///
/// let range = ByteRange::new(0, 16).unwrap();
/// let _forged = ChunkSpan {
///     range,
///     total_bytes: 16,
///     start_chunk: 5,
///     end_chunk_exclusive: 1,
///     first_chunk_offset: 0,
///     last_chunk_end: 16,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ChunkSpan {
    range: ByteRange,
    total_bytes: u64,
    start_chunk: u64,
    end_chunk_exclusive: u64,
    first_chunk_offset: usize,
    last_chunk_end: usize,
}

impl ChunkSpan {
    /// Original byte range covered by this plan.
    #[must_use]
    pub const fn range(&self) -> ByteRange {
        self.range
    }

    /// Total blob byte length this span was planned against.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// First 0-based 16 KiB chunk index required (`0` for empty spans).
    #[must_use]
    pub const fn start_chunk(&self) -> u64 {
        self.start_chunk
    }

    /// Exclusive ending 16 KiB chunk index (`0` for empty spans).
    #[must_use]
    pub const fn end_chunk_exclusive(&self) -> u64 {
        self.end_chunk_exclusive
    }

    /// Number of contiguous 16 KiB chunks required (`0` for empty spans).
    #[must_use]
    pub const fn chunk_count(&self) -> u64 {
        self.end_chunk_exclusive.saturating_sub(self.start_chunk)
    }

    /// Byte offset inside `start_chunk` where the target range begins (`0..BAO_CHUNK_BYTES`).
    #[must_use]
    pub const fn first_chunk_offset(&self) -> usize {
        self.first_chunk_offset
    }

    /// Exclusive byte offset inside the last chunk (`end_chunk_exclusive - 1`) where the target
    /// range ends (`1..=BAO_CHUNK_BYTES`, or `0` for empty spans).
    #[must_use]
    pub const fn last_chunk_end(&self) -> usize {
        self.last_chunk_end
    }

    /// Return `true` iff this span covers zero bytes (`chunk_count() == 0`).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.range.is_empty()
    }

    /// Contiguous half-open chunk index range `start_chunk..end_chunk_exclusive`.
    #[must_use]
    pub const fn chunk_indices(&self) -> Range<u64> {
        self.start_chunk..self.end_chunk_exclusive
    }

    /// Exact intra-chunk byte slice `lo..hi` within `chunk_index` that belongs to `self.range`.
    pub fn slice_bounds_for_chunk(
        &self,
        chunk_index: u64,
        actual_chunk_len: usize,
    ) -> Result<Range<usize>, BaoCoreError> {
        if self.is_empty()
            || chunk_index < self.start_chunk
            || chunk_index >= self.end_chunk_exclusive
        {
            return Err(BaoCoreError::ChunkIndexOutOfBounds {
                chunk_index,
                total_chunks: expected_chunk_count(self.total_bytes),
            });
        }
        let expected_len = expected_chunk_len(self.total_bytes, chunk_index)?;
        if actual_chunk_len != expected_len {
            return Err(BaoCoreError::ChunkLengthMismatch {
                chunk_index,
                expected: expected_len,
                actual: actual_chunk_len,
            });
        }
        let lo = if chunk_index == self.start_chunk {
            self.first_chunk_offset
        } else {
            0
        };
        let hi = if chunk_index + 1 == self.end_chunk_exclusive {
            self.last_chunk_end
        } else {
            actual_chunk_len
        };
        if lo > hi || hi > actual_chunk_len {
            return Err(BaoCoreError::RangeOutOfBounds {
                offset: self.range.offset(),
                len: self.range.len(),
                total_bytes: self.total_bytes,
            });
        }
        Ok(lo..hi)
    }
}

/// Plan the exact contiguous 16 KiB `ca-bao.16k.v1` chunk indices and slice offsets required to
/// read `range` from a blob of `total_bytes`, enforcing `range.len() <= max_bytes`.
pub fn plan_chunk_range(
    range: ByteRange,
    total_bytes: u64,
    max_bytes: u64,
) -> Result<ChunkSpan, BaoCoreError> {
    if range.len() > max_bytes {
        return Err(BaoCoreError::LimitExceeded {
            reason: "requested range exceeds max_bytes cap",
        });
    }
    if range.end() > total_bytes {
        return Err(BaoCoreError::RangeOutOfBounds {
            offset: range.offset(),
            len: range.len(),
            total_bytes,
        });
    }
    if range.is_empty() {
        return Ok(ChunkSpan {
            range,
            total_bytes,
            start_chunk: 0,
            end_chunk_exclusive: 0,
            first_chunk_offset: 0,
            last_chunk_end: 0,
        });
    }

    let start_chunk = range.offset() / BAO_CHUNK_BYTES_U64;
    let last_byte = range.end() - 1;
    let last_chunk = last_byte / BAO_CHUNK_BYTES_U64;
    let end_chunk_exclusive =
        last_chunk
            .checked_add(1)
            .ok_or(BaoCoreError::ArithmeticOverflow {
                context: "ChunkSpan end_chunk_exclusive",
            })?;
    let first_chunk_offset =
        usize::try_from(range.offset() % BAO_CHUNK_BYTES_U64).map_err(|_| {
            BaoCoreError::LimitExceeded {
                reason: "chunk offset exceeds platform usize",
            }
        })?;
    let last_offset_in_chunk = (last_byte % BAO_CHUNK_BYTES_U64) + 1;
    let last_chunk_end =
        usize::try_from(last_offset_in_chunk).map_err(|_| BaoCoreError::LimitExceeded {
            reason: "chunk end offset exceeds platform usize",
        })?;
    if first_chunk_offset >= BAO_CHUNK_BYTES || last_chunk_end > BAO_CHUNK_BYTES {
        return Err(BaoCoreError::ArithmeticOverflow {
            context: "ChunkSpan intra-chunk slice bounds",
        });
    }

    Ok(ChunkSpan {
        range,
        total_bytes,
        start_chunk,
        end_chunk_exclusive,
        first_chunk_offset,
        last_chunk_end,
    })
}

/// Merge overlapping/adjacent [`ByteRange`] intervals and plan their 16 KiB [`ChunkSpan`]s while
/// enforcing `max_total_bytes` across all merged spans.
pub fn plan_chunk_ranges(
    ranges: &[ByteRange],
    total_bytes: u64,
    max_total_bytes: u64,
) -> Result<Vec<ChunkSpan>, BaoCoreError> {
    let merged = ByteRange::merge_sorted(ranges, max_total_bytes)?;
    let mut spans = Vec::with_capacity(merged.len());
    for range in merged {
        spans.push(plan_chunk_range(range, total_bytes, max_total_bytes)?);
    }
    Ok(spans)
}

/// Pure, Polars-free Parquet header, trailing 8-byte `PAR1` + length trailer, and footer window
/// geometry over a `ca-bao.16k.v1` blob.
///
/// Constructed exclusively by [`ParquetFooterWindow::from_trailer`], guaranteeing:
/// - `total_bytes >= 12` (`4`-byte header + `8`-byte trailer),
/// - trailing 4 bytes equal `b"PAR1"`,
/// - `metadata_len > 0` and `footer_len = metadata_len + 8 <= max_footer_bytes`,
/// - `PARQUET_HEADER_LEN + footer_len <= total_bytes` (footer never overlaps leading `PAR1`).
///
/// Direct struct construction fails to compile:
///
/// ```compile_fail
/// use onix_ca_bao_core::{ByteRange, ParquetFooterWindow};
///
/// let _forged = ParquetFooterWindow {
///     total_bytes: 12,
///     metadata_len: 0,
///     footer_len: 8,
///     footer_start: 4,
///     header_span: unreachable!(),
///     footer_span: unreachable!(),
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ParquetFooterWindow {
    total_bytes: u64,
    metadata_len: u64,
    footer_len: u64,
    footer_start: u64,
    header_span: ChunkSpan,
    footer_span: ChunkSpan,
}

impl ParquetFooterWindow {
    /// Plan the 16 KiB [`ChunkSpan`] needed to read and authenticate the leading 4-byte `PAR1`
    /// Parquet header (`0..4`).
    pub fn plan_header_span(total_bytes: u64) -> Result<ChunkSpan, BaoCoreError> {
        if total_bytes < MIN_PARQUET_FILE_BYTES {
            return Err(BaoCoreError::InvalidParquetFooter {
                reason: "blob is smaller than minimum 12-byte Parquet container",
            });
        }
        let header_range = ByteRange::new(0, PARQUET_HEADER_LEN)?;
        plan_chunk_range(header_range, total_bytes, PARQUET_HEADER_LEN)
    }

    /// Plan the 16 KiB [`ChunkSpan`] needed to read the trailing 8-byte Parquet trailer
    /// (`[footer_len: u32 LE]["PAR1"]` at `(total_bytes - 8)..total_bytes`).
    pub fn plan_trailer_span(total_bytes: u64) -> Result<ChunkSpan, BaoCoreError> {
        if total_bytes < MIN_PARQUET_FILE_BYTES {
            return Err(BaoCoreError::InvalidParquetFooter {
                reason: "blob is smaller than minimum 12-byte Parquet container",
            });
        }
        let trailer_start = total_bytes - PARQUET_TRAILER_LEN;
        let trailer_range = ByteRange::new(trailer_start, PARQUET_TRAILER_LEN)?;
        plan_chunk_range(trailer_range, total_bytes, PARQUET_TRAILER_LEN)
    }

    /// Validate that `header` begins with the canonical 4-byte Parquet magic (`"PAR1"`).
    pub fn validate_header_magic(header: &[u8]) -> Result<(), BaoCoreError> {
        if header.len() < 4 || &header[..4] != PARQUET_MAGIC {
            return Err(BaoCoreError::InvalidParquetFooter {
                reason: "Parquet header does not start with PAR1 magic",
            });
        }
        Ok(())
    }

    /// Parse the trailing 8-byte Parquet trailer (`[metadata_len: u32 LE]["PAR1"]`) and compute
    /// the exact validated [`ParquetFooterWindow`] and 16 KiB [`ChunkSpan`]s bounded by
    /// `max_footer_bytes`.
    pub fn from_trailer(
        total_bytes: u64,
        trailer: &[u8; 8],
        max_footer_bytes: u64,
    ) -> Result<Self, BaoCoreError> {
        if total_bytes < MIN_PARQUET_FILE_BYTES {
            return Err(BaoCoreError::InvalidParquetFooter {
                reason: "blob is smaller than minimum 12-byte Parquet container",
            });
        }
        if &trailer[4..8] != PARQUET_MAGIC {
            return Err(BaoCoreError::InvalidParquetFooter {
                reason: "Parquet trailer does not end with PAR1 magic",
            });
        }
        let metadata_len = u64::from(u32::from_le_bytes([
            trailer[0], trailer[1], trailer[2], trailer[3],
        ]));
        if metadata_len == 0 {
            return Err(BaoCoreError::InvalidParquetFooter {
                reason: "Parquet footer metadata length must be non-zero",
            });
        }
        let footer_len = metadata_len.checked_add(PARQUET_TRAILER_LEN).ok_or(
            BaoCoreError::ArithmeticOverflow {
                context: "Parquet footer length",
            },
        )?;
        if footer_len > max_footer_bytes {
            return Err(BaoCoreError::LimitExceeded {
                reason: "Parquet footer length exceeds max_footer_bytes cap",
            });
        }
        let required_min_file =
            footer_len
                .checked_add(PARQUET_HEADER_LEN)
                .ok_or(BaoCoreError::ArithmeticOverflow {
                    context: "Parquet header + footer length",
                })?;
        if required_min_file > total_bytes {
            return Err(BaoCoreError::InvalidParquetFooter {
                reason: "Parquet footer length exceeds available blob payload",
            });
        }

        let footer_start = total_bytes - footer_len;
        let header_span = Self::plan_header_span(total_bytes)?;
        let footer_range = ByteRange::new(footer_start, footer_len)?;
        let footer_span = plan_chunk_range(footer_range, total_bytes, max_footer_bytes)?;

        Ok(Self {
            total_bytes,
            metadata_len,
            footer_len,
            footer_start,
            header_span,
            footer_span,
        })
    }

    /// Total Parquet blob size in bytes.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Byte length of the serialized Thrift `FileMetaData` (excluding the 8-byte trailer).
    #[must_use]
    pub const fn metadata_len(&self) -> u64 {
        self.metadata_len
    }

    /// Total footer length (`metadata_len + 8` bytes).
    #[must_use]
    pub const fn footer_len(&self) -> u64 {
        self.footer_len
    }

    /// Absolute byte offset where Thrift `FileMetaData` begins (`total_bytes - footer_len`).
    #[must_use]
    pub const fn footer_start(&self) -> u64 {
        self.footer_start
    }

    /// Byte range of the 4-byte leading `PAR1` header (`0..4`).
    #[must_use]
    pub const fn header_range(&self) -> ByteRange {
        self.header_span.range()
    }

    /// Byte range of the 8-byte trailing trailer (`(total_bytes - 8)..total_bytes`).
    #[must_use]
    pub const fn trailer_range(&self) -> ByteRange {
        ByteRange {
            offset: self.total_bytes - PARQUET_TRAILER_LEN,
            len: PARQUET_TRAILER_LEN,
        }
    }

    /// Byte range of the raw Thrift `FileMetaData` (`footer_start..(total_bytes - 8)`).
    #[must_use]
    pub const fn metadata_range(&self) -> ByteRange {
        ByteRange {
            offset: self.footer_start,
            len: self.metadata_len,
        }
    }

    /// Byte range covering both Thrift `FileMetaData` and the 8-byte trailer
    /// (`footer_start..total_bytes`).
    #[must_use]
    pub const fn footer_range(&self) -> ByteRange {
        self.footer_span.range()
    }

    /// 16 KiB [`ChunkSpan`] covering the leading `PAR1` header.
    #[must_use]
    pub const fn header_span(&self) -> ChunkSpan {
        self.header_span
    }

    /// 16 KiB [`ChunkSpan`] covering `footer_start..total_bytes`.
    #[must_use]
    pub const fn footer_span(&self) -> ChunkSpan {
        self.footer_span
    }

    /// Sorted, deduplicated list of 16 KiB chunk indices required to verify both the leading
    /// `PAR1` header (chunk 0) and the full trailing footer window.
    #[must_use]
    pub fn required_chunk_indices(&self) -> Vec<u64> {
        let mut out = Vec::new();
        out.push(0);
        for idx in self.footer_span.chunk_indices() {
            if idx != 0 {
                out.push(idx);
            }
        }
        out
    }

    /// Validate that a column-chunk byte range `[offset, offset + len)` lies strictly within the
    /// Parquet data region `[PARQUET_HEADER_LEN, self.footer_start]` and plan its [`ChunkSpan`].
    pub fn plan_column_chunk_span(
        &self,
        offset: u64,
        len: u64,
        max_bytes: u64,
    ) -> Result<ChunkSpan, BaoCoreError> {
        if len > max_bytes {
            return Err(BaoCoreError::LimitExceeded {
                reason: "Parquet column chunk length exceeds max_bytes cap",
            });
        }
        let range = ByteRange::new(offset, len)?;
        if range.offset() < PARQUET_HEADER_LEN || range.end() > self.footer_start {
            return Err(BaoCoreError::InvalidParquetFooter {
                reason: "Parquet column byte range lies outside [4, footer_start)",
            });
        }
        plan_chunk_range(range, self.total_bytes, max_bytes)
    }
}

/// Transfer and bounded-cache accounting DTO for verified Bao range readers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaoRangeMetrics {
    /// Total 16 KiB chunks fetched from the backing store or remote transport.
    pub chunks_fetched: u64,
    /// Total raw chunk bytes fetched from the backing store or remote transport.
    pub bytes_fetched: u64,
    /// Total chunk reads satisfied from an in-memory verified chunk cache.
    pub cache_hits: u64,
    /// Total blob byte length.
    pub total_blob_bytes: u64,
}

impl BaoRangeMetrics {
    /// Fraction of `total_blob_bytes` fetched from the underlying chunk source (`0.0` when empty).
    #[must_use]
    pub fn fetched_fraction(&self) -> f64 {
        if self.total_blob_bytes == 0 {
            return 0.0;
        }
        (self.bytes_fetched as f64) / (self.total_blob_bytes as f64)
    }

    /// Fraction of blob bytes avoided relative to downloading the full blob, clamped to `[0.0, 1.0]`.
    #[must_use]
    pub fn bandwidth_saved_fraction(&self) -> f64 {
        (1.0 - self.fetched_fraction()).clamp(0.0, 1.0)
    }
}

/// Cryptographically verify a single 16 KiB `ca-bao.16k.v1` chunk against its expected canonical
/// 64-character lowercase hex leaf digest and exact byte length.
pub fn verify_chunk_against_leaf_hex(
    total_bytes: u64,
    chunk_index: u64,
    expected_leaf_hex: &str,
    chunk_bytes: &[u8],
) -> Result<(), BaoCoreError> {
    let expected_digest = decode_blake3_hex("expected_leaf_hex", expected_leaf_hex)?;
    let expected_len = expected_chunk_len(total_bytes, chunk_index)?;
    if chunk_bytes.len() != expected_len {
        return Err(BaoCoreError::ChunkLengthMismatch {
            chunk_index,
            expected: expected_len,
            actual: chunk_bytes.len(),
        });
    }
    let actual_digest = hash_bao_leaf(chunk_index, chunk_bytes);
    if !constant_time_eq(&actual_digest, &expected_digest) {
        return Err(BaoCoreError::ChunkLeafMismatch {
            chunk_index,
            expected: String::from(expected_leaf_hex),
            actual: encode_blake3_hex(&actual_digest),
        });
    }
    Ok(())
}

/// Verify and assemble the exact byte slice covered by `span` from ordered `(chunk_index, bytes)`
/// slices authenticated against `leaf_hexes`.
///
/// Every chunk is verified for exact index ordering, canonical length, and `ca-bao.16k.v1` leaf
/// digest BEFORE any byte is copied into the output buffer.
pub fn assemble_verified_range_from_leaf_hexes<S: AsRef<str>>(
    span: &ChunkSpan,
    leaf_hexes: &[S],
    chunks: &[(u64, &[u8])],
) -> Result<Vec<u8>, BaoCoreError> {
    let expected_total_chunks = expected_chunk_count(span.total_bytes());
    let actual_manifest_chunks = u64::try_from(leaf_hexes.len()).unwrap_or(u64::MAX);
    if actual_manifest_chunks != expected_total_chunks {
        return Err(BaoCoreError::ChunkCountMismatch {
            expected: expected_total_chunks,
            actual: actual_manifest_chunks,
        });
    }
    let expected_span_chunks = span.chunk_count();
    let supplied_chunks = u64::try_from(chunks.len()).unwrap_or(u64::MAX);
    if supplied_chunks != expected_span_chunks {
        return Err(BaoCoreError::ChunkCountMismatch {
            expected: expected_span_chunks,
            actual: supplied_chunks,
        });
    }
    if span.is_empty() {
        return Ok(Vec::new());
    }

    let target_len =
        usize::try_from(span.range().len()).map_err(|_| BaoCoreError::LimitExceeded {
            reason: "target byte range exceeds platform usize",
        })?;
    let mut out = Vec::with_capacity(target_len);

    for (expected_idx, &(actual_idx, chunk_bytes)) in span.chunk_indices().zip(chunks.iter()) {
        if actual_idx != expected_idx {
            return Err(BaoCoreError::ChunkIndexOutOfBounds {
                chunk_index: actual_idx,
                total_chunks: expected_total_chunks,
            });
        }
        let leaf_pos =
            usize::try_from(expected_idx).map_err(|_| BaoCoreError::ChunkIndexOutOfBounds {
                chunk_index: expected_idx,
                total_chunks: expected_total_chunks,
            })?;
        let expected_leaf =
            leaf_hexes
                .get(leaf_pos)
                .ok_or(BaoCoreError::ChunkIndexOutOfBounds {
                    chunk_index: expected_idx,
                    total_chunks: expected_total_chunks,
                })?;
        verify_chunk_against_leaf_hex(
            span.total_bytes(),
            expected_idx,
            expected_leaf.as_ref(),
            chunk_bytes,
        )?;
        let bounds = span.slice_bounds_for_chunk(expected_idx, chunk_bytes.len())?;
        let slice = chunk_bytes
            .get(bounds)
            .ok_or(BaoCoreError::RangeOutOfBounds {
                offset: span.range().offset(),
                len: span.range().len(),
                total_bytes: span.total_bytes(),
            })?;
        out.extend_from_slice(slice);
    }

    if out.len() != target_len {
        return Err(BaoCoreError::RangeOutOfBounds {
            offset: span.range().offset(),
            len: span.range().len(),
            total_bytes: span.total_bytes(),
        });
    }
    Ok(out)
}

/// Verify and assemble the exact byte slice covered by `span` from ordered `(proof, chunk_bytes)`
/// pairs authenticated in `O(log N)` time directly against `expected_root_hex`.
pub fn assemble_verified_range_with_proofs(
    span: &ChunkSpan,
    expected_root_hex: &str,
    proven_chunks: &[(&BaoInclusionProofCore, &[u8])],
) -> Result<Vec<u8>, BaoCoreError> {
    let _ = decode_blake3_hex("expected_root_hex", expected_root_hex)?;
    let expected_span_chunks = span.chunk_count();
    let supplied_chunks = u64::try_from(proven_chunks.len()).unwrap_or(u64::MAX);
    if supplied_chunks != expected_span_chunks {
        return Err(BaoCoreError::ChunkCountMismatch {
            expected: expected_span_chunks,
            actual: supplied_chunks,
        });
    }
    if span.is_empty() {
        return Ok(Vec::new());
    }

    let expected_total_chunks = expected_chunk_count(span.total_bytes());
    let target_len =
        usize::try_from(span.range().len()).map_err(|_| BaoCoreError::LimitExceeded {
            reason: "target byte range exceeds platform usize",
        })?;
    let mut out = Vec::with_capacity(target_len);

    for (expected_idx, &(proof, chunk_bytes)) in span.chunk_indices().zip(proven_chunks.iter()) {
        if proof.bao_root_hex != expected_root_hex {
            return Err(BaoCoreError::ProofRootMismatch {
                expected: String::from(expected_root_hex),
                actual: proof.bao_root_hex.clone(),
            });
        }
        if proof.total_bytes != span.total_bytes() || proof.total_chunks != expected_total_chunks {
            return Err(BaoCoreError::ChunkCountMismatch {
                expected: expected_total_chunks,
                actual: proof.total_chunks,
            });
        }
        if proof.chunk_index != expected_idx {
            return Err(BaoCoreError::ChunkIndexOutOfBounds {
                chunk_index: proof.chunk_index,
                total_chunks: expected_total_chunks,
            });
        }
        verify_inclusion_proof_bytes(proof, chunk_bytes)?;
        let bounds = span.slice_bounds_for_chunk(expected_idx, chunk_bytes.len())?;
        let slice = chunk_bytes
            .get(bounds)
            .ok_or(BaoCoreError::RangeOutOfBounds {
                offset: span.range().offset(),
                len: span.range().len(),
                total_bytes: span.total_bytes(),
            })?;
        out.extend_from_slice(slice);
    }

    if out.len() != target_len {
        return Err(BaoCoreError::RangeOutOfBounds {
            offset: span.range().offset(),
            len: span.range().len(),
            total_bytes: span.total_bytes(),
        });
    }
    Ok(out)
}

/// Authenticate chunk 0's leading `PAR1` header and assemble the compact Parquet footer envelope
/// (`[b"PAR1" || thrift_metadata || trailer_8]`) from verified 16 KiB Bao chunks.
///
/// The resulting buffer can be passed directly into a sandboxed Parquet footer parser without
/// fetching or materializing any intermediate row-group chunks.
pub fn verify_and_extract_parquet_footer_envelope<S: AsRef<str>>(
    window: &ParquetFooterWindow,
    leaf_hexes: &[S],
    header_chunk_zero: &[u8],
    footer_chunks: &[(u64, &[u8])],
) -> Result<Vec<u8>, BaoCoreError> {
    let expected_total_chunks = expected_chunk_count(window.total_bytes());
    let actual_manifest_chunks = u64::try_from(leaf_hexes.len()).unwrap_or(u64::MAX);
    if actual_manifest_chunks != expected_total_chunks {
        return Err(BaoCoreError::ChunkCountMismatch {
            expected: expected_total_chunks,
            actual: actual_manifest_chunks,
        });
    }
    let leaf_zero = leaf_hexes
        .first()
        .ok_or(BaoCoreError::ChunkIndexOutOfBounds {
            chunk_index: 0,
            total_chunks: expected_total_chunks,
        })?;
    verify_chunk_against_leaf_hex(
        window.total_bytes(),
        0,
        leaf_zero.as_ref(),
        header_chunk_zero,
    )?;
    ParquetFooterWindow::validate_header_magic(header_chunk_zero)?;

    let footer_bytes =
        assemble_verified_range_from_leaf_hexes(&window.footer_span(), leaf_hexes, footer_chunks)?;
    if footer_bytes.len() < 8 {
        return Err(BaoCoreError::InvalidParquetFooter {
            reason: "assembled Parquet footer shorter than 8-byte trailer",
        });
    }
    let trailer_offset = footer_bytes.len() - 8;
    let trailer = &footer_bytes[trailer_offset..];
    if &trailer[4..8] != PARQUET_MAGIC {
        return Err(BaoCoreError::InvalidParquetFooter {
            reason: "assembled Parquet footer trailer missing PAR1 magic",
        });
    }
    let declared_meta_len = u64::from(u32::from_le_bytes([
        trailer[0], trailer[1], trailer[2], trailer[3],
    ]));
    if declared_meta_len != window.metadata_len() {
        return Err(BaoCoreError::InvalidParquetFooter {
            reason: "assembled Parquet footer trailer length disagrees with planned window",
        });
    }

    let envelope_len =
        4usize
            .checked_add(footer_bytes.len())
            .ok_or(BaoCoreError::ArithmeticOverflow {
                context: "Parquet footer envelope length",
            })?;
    let mut envelope = Vec::with_capacity(envelope_len);
    envelope.extend_from_slice(PARQUET_MAGIC);
    envelope.extend_from_slice(&footer_bytes);
    Ok(envelope)
}
