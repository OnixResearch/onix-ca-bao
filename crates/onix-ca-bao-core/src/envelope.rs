//! Sealed per-envelope 256-bit salt, zeroizing subkey derivation, length-prefixed AAD
//! construction, and chunk nonce derivation for Ciphertext-Bao envelopes.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::BaoCoreError;
use crate::merkle::{constant_time_eq, decode_blake3_hex, encode_blake3_hex};

/// Sealed 256-bit per-envelope cryptographic salt preventing nonce reuse under a shared master key.
///
/// The inner `[u8; 32]` is private and this type intentionally does **not** implement
/// `Default`, `From<[u8; 32]>`, or `serde::Deserialize`, so callers cannot accidentally
/// supply an all-zero or attacker-forged raw byte array without parsing canonical 64-char hex
/// via [`EnvelopeSalt::from_hex`] or sampling the OS CSPRNG via `EnvelopeSalt::generate_csprng`
/// (with `feature = "csprng"`) / `onix_ca_bao_fs::generate_envelope_salt`.
///
/// Direct tuple construction fails to compile:
///
/// ```compile_fail
/// use onix_ca_bao_core::EnvelopeSalt;
///
/// let _forged = EnvelopeSalt([0u8; 32]);
/// ```
///
/// `From<[u8; 32]>` fails to compile:
///
/// ```compile_fail
/// use onix_ca_bao_core::EnvelopeSalt;
///
/// let _forged = EnvelopeSalt::from([0u8; 32]);
/// ```
///
/// `Default` fails to compile:
///
/// ```compile_fail
/// use onix_ca_bao_core::EnvelopeSalt;
///
/// let _forged = EnvelopeSalt::default();
/// ```
///
/// Direct `serde::Deserialize` fails to compile:
///
/// ```compile_fail
/// use onix_ca_bao_core::EnvelopeSalt;
///
/// let _forged: EnvelopeSalt = serde_json::from_str("\"[0]\"").unwrap();
/// ```
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct EnvelopeSalt([u8; 32]);

impl EnvelopeSalt {
    /// Generate a fresh 256-bit salt from the OS CSPRNG (`getrandom`).
    #[cfg(feature = "csprng")]
    pub fn generate_csprng() -> Result<Self, BaoCoreError> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|err| {
            BaoCoreError::CsprngUnavailable(alloc::format!(
                "getrandom failed while generating EnvelopeSalt: {err}"
            ))
        })?;
        Ok(Self(bytes))
    }

    /// Parse a canonical 64-character lowercase hexadecimal string into an [`EnvelopeSalt`].
    pub fn from_hex(hex: &str) -> Result<Self, BaoCoreError> {
        let bytes = decode_blake3_hex("envelope_salt", hex)
            .map_err(|_| BaoCoreError::InvalidEnvelopeSaltHex)?;
        Ok(Self(bytes))
    }

    /// Encode this 256-bit salt as canonical 64-character lowercase hexadecimal.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_blake3_hex(&self.0)
    }

    /// Borrow the underlying 32-byte salt value.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for EnvelopeSalt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("EnvelopeSalt").field(&self.to_hex()).finish()
    }
}

/// Derived 256-bit per-envelope subkey that automatically zeroizes its backing bytes on drop
/// and never reveals key material in [`fmt::Debug`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ZeroizingSubkey([u8; 32]);

impl ZeroizingSubkey {
    /// Borrow the underlying 32-byte derived subkey.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for ZeroizingSubkey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for ZeroizingSubkey {}

impl fmt::Debug for ZeroizingSubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingSubkey([REDACTED])")
    }
}

/// Derive a 256-bit per-envelope subkey using keyed BLAKE3 with 8-byte little-endian length
/// prefixing for every component in `parts`, zeroizing both the intermediate [`blake3::Hasher`]
/// and [`blake3::Hash`] before returning.
#[must_use]
pub fn derive_envelope_subkey(
    master_key: &[u8; 32],
    domain: &[u8],
    parts: &[&[u8]],
) -> ZeroizingSubkey {
    let mut hasher = blake3::Hasher::new_keyed(master_key);
    hasher.update(domain);
    for part in parts {
        let len = u64::try_from(part.len()).unwrap_or(u64::MAX);
        hasher.update(&len.to_le_bytes());
        hasher.update(part);
    }
    let mut derived = hasher.finalize();
    let subkey = ZeroizingSubkey(*derived.as_bytes());
    derived.zeroize();
    hasher.zeroize();
    subkey
}

/// Build a domain-separated, length-prefixed AAD buffer by concatenating `domain`,
/// each `part` prefixed by its 8-byte little-endian length, and each trailing `fixed_u64`
/// encoded as 8-byte little-endian.
#[must_use]
pub fn build_length_prefixed_aad(domain: &[u8], parts: &[&[u8]], fixed_u64s: &[u64]) -> Vec<u8> {
    let mut capacity = domain.len();
    for part in parts {
        capacity = capacity.saturating_add(8).saturating_add(part.len());
    }
    capacity = capacity.saturating_add(fixed_u64s.len().saturating_mul(8));

    let mut aad = Vec::with_capacity(capacity);
    aad.extend_from_slice(domain);
    for part in parts {
        let len = u64::try_from(part.len()).unwrap_or(u64::MAX);
        aad.extend_from_slice(&len.to_le_bytes());
        aad.extend_from_slice(part);
    }
    for &value in fixed_u64s {
        aad.extend_from_slice(&value.to_le_bytes());
    }
    aad
}

/// Construct a deterministic monotonic 96-bit chunk counter nonce
/// `[0, 0, 0, 0] || chunk_index.to_le_bytes()` for AES-256-GCM under a fresh
/// per-envelope [`EnvelopeSalt`]-derived subkey.
#[must_use]
pub const fn monotonic_96bit_nonce(chunk_index: u64) -> [u8; 12] {
    let le = chunk_index.to_le_bytes();
    [
        0, 0, 0, 0, le[0], le[1], le[2], le[3], le[4], le[5], le[6], le[7],
    ]
}

/// Derive a domain-separated 192-bit `XChaCha20-Poly1305` chunk nonce from
/// `(domain, salt, chunk_index)` via `BLAKE3(domain || salt_32 || chunk_index_u64_le)[..24]`.
#[must_use]
pub fn derive_192bit_xchacha_nonce(
    domain: &[u8],
    salt: &EnvelopeSalt,
    chunk_index: u64,
) -> [u8; 24] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(salt.as_bytes());
    hasher.update(&chunk_index.to_le_bytes());
    let digest = hasher.finalize();
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&digest.as_bytes()[..24]);
    nonce
}

#[cfg(all(test, feature = "csprng"))]
mod csprng_tests {
    use super::*;

    #[test]
    fn csprng_generates_distinct_salts() {
        let a = EnvelopeSalt::generate_csprng().expect("salt a");
        let b = EnvelopeSalt::generate_csprng().expect("salt b");
        assert_ne!(a, b);
    }
}
