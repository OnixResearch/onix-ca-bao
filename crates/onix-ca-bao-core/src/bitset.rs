//! Bounded deterministic bitset tracking 16 KiB `ca-bao.16k.v1` chunk presence for delta sync.
//!
//! Chunk `i` (0-based) maps to byte `i / 8`, bit `i % 8` (LSB-first).
//! Unused trailing bits beyond `chunk_count` in the final byte are always zeroed.
//! All fallible operations fail closed in `O(1)` time and memory on hostile `chunk_count`
//! values (`> MAX_BAO_BITSET_CHUNKS`, including `1 << 35` and `u64::MAX`) on both 64-bit
//! and `wasm32` targets.

use alloc::vec;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::error::BaoCoreError;

/// Maximum number of 16 KiB chunks permitted in a [`BaoChunkBitset`]
/// (`16_777_216` chunks = 256 GiB blob = 2 MiB bitset).
pub const MAX_BAO_BITSET_CHUNKS: u64 = 16_777_216;

/// Compact deterministic bitset tracking 16 KiB chunk presence for delta sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaoChunkBitset {
    /// Total number of 16 KiB chunks tracked by this bitset (`<= MAX_BAO_BITSET_CHUNKS`).
    pub chunk_count: u64,
    /// Packed LSB-first presence bits of exact length `ceil(chunk_count / 8)`.
    pub bits: Vec<u8>,
}

impl BaoChunkBitset {
    /// Fallibly compute the canonical backing byte length for `chunk_count` chunks.
    ///
    /// Rejects any `chunk_count > MAX_BAO_BITSET_CHUNKS` or platform `usize` overflow
    /// without ever truncating or defaulting to `0`.
    pub fn expected_byte_len(chunk_count: u64) -> Result<usize, BaoCoreError> {
        if chunk_count > MAX_BAO_BITSET_CHUNKS {
            return Err(BaoCoreError::BitsetChunkCountExceeded {
                chunk_count,
                max_chunks: MAX_BAO_BITSET_CHUNKS,
            });
        }
        usize::try_from(chunk_count.div_ceil(8)).map_err(|_| {
            BaoCoreError::BitsetChunkCountExceeded {
                chunk_count,
                max_chunks: MAX_BAO_BITSET_CHUNKS,
            }
        })
    }

    /// Fallibly construct an empty bitset for `chunk_count` chunks (all bits cleared).
    pub fn try_empty(chunk_count: u64) -> Result<Self, BaoCoreError> {
        let byte_len = Self::expected_byte_len(chunk_count)?;
        Ok(Self {
            chunk_count,
            bits: vec![0u8; byte_len],
        })
    }

    /// Fallibly construct a complete bitset for `chunk_count` chunks (all valid bits set,
    /// trailing padding bits zeroed).
    pub fn try_full(chunk_count: u64) -> Result<Self, BaoCoreError> {
        let byte_len = Self::expected_byte_len(chunk_count)?;
        let mut bits = vec![0xFFu8; byte_len];
        let rem = (chunk_count % 8) as u8;
        if rem > 0 {
            if let Some(last) = bits.last_mut() {
                *last = (1u8 << rem).wrapping_sub(1);
            }
        }
        Ok(Self { chunk_count, bits })
    }

    /// Fallibly construct a bitset marking the given 0-based `present` chunk indices as available.
    pub fn try_from_present_indices(
        chunk_count: u64,
        present: &[u64],
    ) -> Result<Self, BaoCoreError> {
        let mut bitset = Self::try_empty(chunk_count)?;
        for &idx in present {
            let _ = bitset.try_set(idx)?;
        }
        Ok(bitset)
    }

    /// Validate that `chunk_count <= MAX_BAO_BITSET_CHUNKS`, `bits.len()` equals the exact
    /// canonical byte length, and all trailing padding bits beyond `chunk_count` are zeroed.
    pub fn validate(&self) -> Result<(), BaoCoreError> {
        let expected_bytes = Self::expected_byte_len(self.chunk_count)?;
        if self.bits.len() != expected_bytes {
            return Err(BaoCoreError::InvalidBitset {
                chunk_count: self.chunk_count,
                expected_bytes,
                actual_bytes: self.bits.len(),
            });
        }
        let rem = (self.chunk_count % 8) as u8;
        if rem > 0 {
            if let Some(&last) = self.bits.last() {
                let valid_mask = (1u8 << rem).wrapping_sub(1);
                if (last & !valid_mask) != 0 {
                    return Err(BaoCoreError::InvalidBitsetPadding {
                        chunk_count: self.chunk_count,
                        trailing_byte: last,
                        valid_mask,
                    });
                }
            }
        }
        Ok(())
    }

    /// Fallibly mark `chunk_index` as present.
    ///
    /// Validates `self` in `O(1)` before mutating; returns `Ok(false)` if
    /// `chunk_index >= self.chunk_count`.
    pub fn try_set(&mut self, chunk_index: u64) -> Result<bool, BaoCoreError> {
        self.validate()?;
        if chunk_index >= self.chunk_count {
            return Ok(false);
        }
        let Ok(byte_idx) = usize::try_from(chunk_index / 8) else {
            return Ok(false);
        };
        let bit_idx = (chunk_index % 8) as u8;
        if let Some(slot) = self.bits.get_mut(byte_idx) {
            *slot |= 1u8 << bit_idx;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Fallibly mark `chunk_index` as absent.
    ///
    /// Validates `self` in `O(1)` before mutating; returns `Ok(false)` if
    /// `chunk_index >= self.chunk_count`.
    pub fn try_clear(&mut self, chunk_index: u64) -> Result<bool, BaoCoreError> {
        self.validate()?;
        if chunk_index >= self.chunk_count {
            return Ok(false);
        }
        let Ok(byte_idx) = usize::try_from(chunk_index / 8) else {
            return Ok(false);
        };
        let bit_idx = (chunk_index % 8) as u8;
        if let Some(slot) = self.bits.get_mut(byte_idx) {
            *slot &= !(1u8 << bit_idx);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Return `true` iff `self.chunk_count <= MAX_BAO_BITSET_CHUNKS`, `chunk_index < self.chunk_count`,
    /// and its presence bit is set.
    #[must_use]
    pub fn contains(&self, chunk_index: u64) -> bool {
        if self.chunk_count > MAX_BAO_BITSET_CHUNKS || chunk_index >= self.chunk_count {
            return false;
        }
        let Ok(byte_idx) = usize::try_from(chunk_index / 8) else {
            return false;
        };
        let bit_idx = (chunk_index % 8) as u8;
        self.bits
            .get(byte_idx)
            .is_some_and(|byte| (*byte & (1u8 << bit_idx)) != 0)
    }

    /// Count how many valid chunk bits in `0..self.chunk_count` are set.
    ///
    /// Bounded strictly by `self.bits.len()` and never loops over hostile `chunk_count` values.
    #[must_use]
    pub fn present_count(&self) -> u64 {
        if self.chunk_count == 0 || self.chunk_count > MAX_BAO_BITSET_CHUNKS {
            return 0;
        }
        let full_bytes = usize::try_from(self.chunk_count / 8).unwrap_or(usize::MAX);
        let rem_bits = (self.chunk_count % 8) as u8;
        let mut count: u64 = 0;

        for byte in self.bits.iter().take(full_bytes) {
            count = count.saturating_add(u64::from(byte.count_ones()));
        }
        if rem_bits > 0 {
            if let Some(&last_byte) = self.bits.get(full_bytes) {
                let mask = (1u8 << rem_bits).wrapping_sub(1);
                count = count.saturating_add(u64::from((last_byte & mask).count_ones()));
            }
        }
        count
    }

    /// Return `true` iff `self` is structurally valid and every chunk in `0..self.chunk_count` is set.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.validate().is_ok() && self.present_count() == self.chunk_count
    }

    /// Return the fraction of chunks present (`1.0` for a valid 0-chunk bitset, `0.0` if invalid).
    #[must_use]
    pub fn have_fraction(&self) -> f64 {
        if self.validate().is_err() {
            return 0.0;
        }
        if self.chunk_count == 0 {
            return 1.0;
        }
        (self.present_count() as f64) / (self.chunk_count as f64)
    }

    /// Fallibly validate `self` and return sorted 0-based indices of all chunks in
    /// `0..self.chunk_count` absent from `self`.
    ///
    /// Fails closed in `O(1)` time and memory on hostile `chunk_count > MAX_BAO_BITSET_CHUNKS`
    /// or non-canonical backing buffers.
    pub fn try_missing_chunk_indices(&self) -> Result<Vec<u64>, BaoCoreError> {
        self.validate()?;
        let mut missing = Vec::new();
        for (byte_idx, &byte) in self.bits.iter().enumerate() {
            let base = (byte_idx as u64).saturating_mul(8);
            let remaining = self.chunk_count.saturating_sub(base);
            let valid_bits = remaining.min(8) as u8;
            let valid_mask = if valid_bits == 8 {
                0xFFu8
            } else {
                (1u8 << valid_bits).wrapping_sub(1)
            };
            let mut absent_mask = (!byte) & valid_mask;
            while absent_mask != 0 {
                let bit = absent_mask.trailing_zeros() as u64;
                missing.push(base + bit);
                absent_mask &= absent_mask - 1;
            }
        }
        Ok(missing)
    }

    /// Fallibly validate both `self` and `have`, then return sorted 0-based indices present in
    /// `self` that are absent from `have`.
    pub fn try_missing_relative_to(&self, have: &Self) -> Result<Vec<u64>, BaoCoreError> {
        self.validate()?;
        have.validate()?;
        let mut missing = Vec::new();
        for (byte_idx, &want_byte) in self.bits.iter().enumerate() {
            let have_byte = have.bits.get(byte_idx).copied().unwrap_or(0);
            let mut diff = want_byte & !have_byte;
            if diff == 0 {
                continue;
            }
            let base = (byte_idx as u64).saturating_mul(8);
            while diff != 0 {
                let bit = diff.trailing_zeros() as u64;
                let idx = base + bit;
                if idx < self.chunk_count {
                    missing.push(idx);
                }
                diff &= diff - 1;
            }
        }
        Ok(missing)
    }
}
