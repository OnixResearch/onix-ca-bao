//! Deduplicated 16 KiB Content-Addressed Bao Chunk Pool (`ca-bao.16k.v1`) with crash-safe
//! atomic staging, sealed append-only packfiles, Ciphertext-Bao envelope persistence, and
//! monotonic compliance-retention mark-and-sweep GC.
//!
//! All storage mutations execute through [`ChunkPoolEngine`] over any [`CrashFs`], so the
//! hardened POSIX [`BaoChunkPool`] (backed by [`PrivateCaDir`] `0700`/`0600`, `O_NOFOLLOW`,
//! advisory locking, and [`AuthoritativeUtcClock`]) and exhaustive [`crate::verify_crash_points`]
//! model-checker runs execute the exact same crash-safe write/unlink ordering.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use onix_ca_bao_core::bounded::{BoundedStr, BoundedVec};
use onix_ca_bao_core::envelope::{
    build_length_prefixed_aad, derive_192bit_xchacha_nonce, derive_envelope_subkey,
    monotonic_96bit_nonce, EnvelopeSalt, ZeroizingSubkey,
};
use onix_ca_bao_core::merkle::{
    blake3_hex, compute_bao_leaf_hexes, compute_bao_root_hex, constant_time_eq, decode_blake3_hex,
    encode_blake3_hex, expected_chunk_count, expected_chunk_len, fold_bao_root_from_leaf_hexes,
    hash_bao_leaf, is_canonical_blake3_hex, BAO_CHUNK_BYTES, BAO_CHUNK_BYTES_U64,
};
pub use onix_ca_bao_core::retention::{
    validate_epoch_secs, RetentionPolicy, WireRetentionPolicy, MAX_SANE_UNIX_EPOCH_SECS,
};
use serde::{Deserialize, Serialize};

use crate::clock::AuthoritativeUtcClock;
use crate::crash_vfs::CrashFs;
use crate::error::BaoFsError;
#[cfg(unix)]
use crate::private_dir::PrivateCaDir;

/// Canonical schema identifier for [`BaoChunkPoolManifest`].
pub const POOL_MANIFEST_SCHEMA_V1: &str = "onix.ca-bao.pool-manifest.v1";

/// Canonical schema identifier for [`BaoPackIndex`].
pub const PACKFILE_INDEX_SCHEMA_V1: &str = "onix.ca-bao.packfile-index.v1";

/// 8-byte magic header written at offset `0` of every sealed `.baopack` archive.
pub const PACKFILE_MAGIC: &[u8; 8] = b"OBAOPK01";

/// Canonical schema identifier for [`PinSetFile`].
pub const PIN_SET_SCHEMA_V1: &str = "onix.ca-bao.pin-set.v1";

/// Canonical schema identifier for [`CiphertextBaoEnvelope`].
pub const CIPHERTEXT_ENVELOPE_SCHEMA_V1: &str = "onix.ca-bao.ciphertext-envelope.v1";

/// AEAD authentication tag overhead per encrypted chunk (16 bytes for AES-256-GCM / XChaCha20-Poly1305).
pub const CIPHERTEXT_TAG_BYTES: usize = 16;

/// Maximum plaintext bytes per encrypted chunk so each full ciphertext chunk aligns 1:1 with
/// [`BAO_CHUNK_BYTES`] (`16_384 - 16 = 16_368`).
pub const CIPHERTEXT_PLAINTEXT_CHUNK_BYTES: usize = BAO_CHUNK_BYTES - CIPHERTEXT_TAG_BYTES;

/// Default maximum blob payload length accepted by [`BaoChunkPool`] (256 MiB).
pub const DEFAULT_MAX_BLOB_BYTES: usize = 256 * 1024 * 1024;

/// Maximum serialized JSON metadata file length accepted on disk (4 MiB).
pub const MAX_METADATA_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum sealed `.baopack` file size produced by a single pack operation (256 MiB).
pub const MAX_PACKFILE_BYTES: usize = 256 * 1024 * 1024;

/// Maximum number of unique chunks indexed in a single sealed packfile.
pub const MAX_CHUNKS_PER_PACKFILE: usize = 8_192;

/// Maximum length in bytes of identifier strings (`pin_id`, `scope_id`, `key_id`).
pub const MAX_IDENTIFIER_LEN: usize = 128;

/// Maximum length in bytes of human-readable pin `reason` strings.
pub const MAX_REASON_LEN: usize = 512;

const MAX_WIRE_SCHEMA_LEN: usize = 128;
const MAX_WIRE_HEX_LEN: usize = 64;
const MAX_WIRE_MANIFEST_CHUNKS: usize = DEFAULT_MAX_BLOB_BYTES.div_ceil(BAO_CHUNK_BYTES);

const CHUNKS_DIR: &str = "chunks";
const MANIFESTS_DIR: &str = "manifests";
const PACKFILES_DIR: &str = "packfiles";
const ENVELOPES_DIR: &str = "envelopes";
const META_DIR: &str = "meta";
const PINS_REL_PATH: &str = "meta/pins.json";
#[cfg(unix)]
const POOL_LOCK_FILE: &str = ".pool.lock";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBaoChunkPoolManifest {
    schema: BoundedStr<MAX_WIRE_SCHEMA_LEN>,
    bao_root_blake3: BoundedStr<MAX_WIRE_HEX_LEN>,
    content_blake3: BoundedStr<MAX_WIRE_HEX_LEN>,
    total_bytes: u64,
    chunk_bytes: usize,
    chunk_hashes: BoundedVec<BoundedStr<MAX_WIRE_HEX_LEN>, MAX_WIRE_MANIFEST_CHUNKS>,
}

impl From<WireBaoChunkPoolManifest> for BaoChunkPoolManifest {
    fn from(wire: WireBaoChunkPoolManifest) -> Self {
        Self {
            schema: wire.schema.into_inner(),
            bao_root_blake3: wire.bao_root_blake3.into_inner(),
            content_blake3: wire.content_blake3.into_inner(),
            total_bytes: wire.total_bytes,
            chunk_bytes: wire.chunk_bytes,
            chunk_hashes: wire
                .chunk_hashes
                .into_inner()
                .into_iter()
                .map(BoundedStr::into_inner)
                .collect(),
        }
    }
}

/// Content-addressed manifest persisted at `manifests/<bao_root>.json`.
///
/// Deserializes through [`BoundedStr`] and [`BoundedVec`] pre-allocation guards to prevent
/// wire-driven heap amplification before cryptographic verification runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "WireBaoChunkPoolManifest")]
pub struct BaoChunkPoolManifest {
    /// Manifest schema identifier ([`POOL_MANIFEST_SCHEMA_V1`]).
    pub schema: String,
    /// Canonical 64-char lowercase hex `ca-bao.16k.v1` Merkle root digest.
    pub bao_root_blake3: String,
    /// Canonical 64-char lowercase hex whole-blob `BLAKE3` content digest.
    pub content_blake3: String,
    /// Exact uncompressed blob length in bytes.
    pub total_bytes: u64,
    /// Fixed chunk size in bytes (always [`BAO_CHUNK_BYTES`]).
    pub chunk_bytes: usize,
    /// Ordered `ca-bao.16k.v1` leaf digests (64 lowercase hex each).
    pub chunk_hashes: Vec<String>,
}

impl BaoChunkPoolManifest {
    /// Compute the canonical [`BaoChunkPoolManifest`] directly from `bytes`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            schema: String::from(POOL_MANIFEST_SCHEMA_V1),
            bao_root_blake3: compute_bao_root_hex(bytes),
            content_blake3: blake3_hex(bytes),
            total_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            chunk_bytes: BAO_CHUNK_BYTES,
            chunk_hashes: compute_bao_leaf_hexes(bytes),
        }
    }

    /// Verify schema, fixed 16 KiB chunk size, canonical digests, exact chunk count, and full
    /// `ca-bao.16k.v1` Merkle root fold.
    pub fn validate(&self) -> Result<(), BaoFsError> {
        if self.schema != POOL_MANIFEST_SCHEMA_V1 {
            return Err(BaoFsError::Io(format!(
                "manifest schema mismatch: expected {POOL_MANIFEST_SCHEMA_V1}, got {}",
                self.schema
            )));
        }
        if self.chunk_bytes != BAO_CHUNK_BYTES {
            return Err(BaoFsError::Io(format!(
                "manifest chunk_bytes must be {BAO_CHUNK_BYTES}, got {}",
                self.chunk_bytes
            )));
        }
        let _ = decode_blake3_hex("bao_root_blake3", &self.bao_root_blake3)?;
        let _ = decode_blake3_hex("content_blake3", &self.content_blake3)?;
        let folded = fold_bao_root_from_leaf_hexes(&self.chunk_hashes, self.total_bytes)?;
        if !constant_time_eq(folded.as_bytes(), self.bao_root_blake3.as_bytes()) {
            return Err(BaoFsError::Io(format!(
                "manifest folded Merkle root {folded} != declared {}",
                self.bao_root_blake3
            )));
        }
        Ok(())
    }
}

/// Receipt returned by [`BaoChunkPool::put_dedup_blob`] and [`ChunkPoolEngine::put_dedup_blob`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DedupPutSummary {
    /// Canonical `ca-bao.16k.v1` Merkle root digest.
    pub bao_root_blake3: String,
    /// Whole-blob `BLAKE3` digest.
    pub content_blake3: String,
    /// Exact blob length in bytes.
    pub total_bytes: u64,
    /// Total 16 KiB chunks in the blob.
    pub total_chunks: u64,
    /// Unique chunks newly written during this call.
    pub new_chunks_written: u64,
    /// Chunks already present (loose or packed) and deduplicated.
    pub deduplicated_chunks: u64,
    /// Exact bytes saved by chunk deduplication on this call.
    pub bytes_saved: u64,
}

/// Result of comparing two [`BaoChunkPoolManifest`] records strictly by `chunk_hashes` (`O(chunks)`
/// hash comparison with zero unchanged chunk reads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkDiffSummary {
    /// Baseline `ca-bao.16k.v1` Merkle root.
    pub bao_root_a: String,
    /// Target `ca-bao.16k.v1` Merkle root.
    pub bao_root_b: String,
    /// Whether both manifests describe byte-identical blobs.
    pub identical: bool,
    /// Sorted chunk indices in `B` whose leaf digest differs from or is absent in `A`.
    pub changed_chunk_indices: Vec<u64>,
    /// Number of chunks in `B` whose leaf digest matched `A` identically.
    pub unchanged_chunks: u64,
    /// Number of trailing chunks present in `A` that were removed in `B`.
    pub removed_chunks: u64,
    /// Total chunk count in `A`.
    pub total_chunks_a: u64,
    /// Total chunk count in `B`.
    pub total_chunks_b: u64,
    /// Exact byte length of changed chunks in `B`.
    pub delta_bytes: u64,
}

/// Single `O(1)` chunk offset record inside a [`BaoPackIndex`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaoPackEntry {
    /// Byte offset inside `packfiles/<pack_id>.baopack`.
    pub offset: u64,
    /// Exact byte length of the chunk (`1..=BAO_CHUNK_BYTES`).
    pub len: u32,
    /// Whole-chunk `BLAKE3` content digest for fast tamper detection.
    pub raw_blake3: String,
}

/// Sealed append-only packfile index persisted at `packfiles/<pack_id>.idx.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaoPackIndex {
    /// Index schema identifier ([`PACKFILE_INDEX_SCHEMA_V1`]).
    pub schema: String,
    /// Content-addressed packfile ID (equals `packfile_blake3`).
    pub pack_id: String,
    /// Whole-file `BLAKE3` digest of `packfiles/<pack_id>.baopack`.
    pub packfile_blake3: String,
    /// Exact byte size of `packfiles/<pack_id>.baopack`.
    pub total_pack_bytes: u64,
    /// Total unique chunks indexed in this packfile.
    pub chunk_count: u64,
    /// Deterministic sorted map from `ca-bao.16k.v1` leaf digest to [`BaoPackEntry`].
    pub entries: BTreeMap<String, BaoPackEntry>,
}

/// Receipt returned by [`BaoChunkPool::pack_loose_chunks`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackSummary {
    /// Newly sealed packfile ID (`None` if no new loose chunks required packing).
    pub pack_id: Option<String>,
    /// Whole-file `BLAKE3` digest of the newly sealed packfile.
    pub packfile_blake3: Option<String>,
    /// Number of unique chunks sealed into the packfile.
    pub chunks_packed: u64,
    /// Raw chunk payload bytes sealed into the packfile.
    pub bytes_packed: u64,
    /// Loose `chunks/*.bin` files unlinked after packfile + index commit.
    pub loose_chunks_removed: u64,
}

/// AEAD cipher suite bound into a [`CiphertextBaoEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CiphertextCipherSuite {
    /// Per-chunk `AES-256-GCM` with 96-bit monotonic chunk nonces under a salted per-envelope subkey.
    Aes256Gcm,
    /// Per-chunk `XChaCha20-Poly1305` with 192-bit salt-derived chunk nonces under a salted subkey.
    XChaCha20Poly1305,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCiphertextBaoEnvelope {
    schema: BoundedStr<MAX_WIRE_SCHEMA_LEN>,
    cipher_suite: CiphertextCipherSuite,
    scope_id: BoundedStr<MAX_IDENTIFIER_LEN>,
    key_id: BoundedStr<MAX_IDENTIFIER_LEN>,
    envelope_salt_hex: BoundedStr<MAX_WIRE_HEX_LEN>,
    plaintext_chunk_bytes: usize,
    ciphertext_chunk_bytes: usize,
    total_plaintext_bytes: u64,
    total_ciphertext_bytes: u64,
    total_chunks: u64,
    ciphertext_bao_root: BoundedStr<MAX_WIRE_HEX_LEN>,
    ciphertext_content_blake3: BoundedStr<MAX_WIRE_HEX_LEN>,
}

impl From<WireCiphertextBaoEnvelope> for CiphertextBaoEnvelope {
    fn from(wire: WireCiphertextBaoEnvelope) -> Self {
        Self {
            schema: wire.schema.into_inner(),
            cipher_suite: wire.cipher_suite,
            scope_id: wire.scope_id.into_inner(),
            key_id: wire.key_id.into_inner(),
            envelope_salt_hex: wire.envelope_salt_hex.into_inner(),
            plaintext_chunk_bytes: wire.plaintext_chunk_bytes,
            ciphertext_chunk_bytes: wire.ciphertext_chunk_bytes,
            total_plaintext_bytes: wire.total_plaintext_bytes,
            total_ciphertext_bytes: wire.total_ciphertext_bytes,
            total_chunks: wire.total_chunks,
            ciphertext_bao_root: wire.ciphertext_bao_root.into_inner(),
            ciphertext_content_blake3: wire.ciphertext_content_blake3.into_inner(),
        }
    }
}

/// Ciphertext-Bao metadata envelope persisted at `envelopes/<ciphertext_bao_root>.envelope.json`.
///
/// Built directly on [`onix_ca_bao_core::envelope`] and [`onix_ca_bao_core::merkle`], allowing
/// untrusted mirrors to store, deduplicate, and Merkle-verify 16 KiB ciphertext chunks with zero
/// decryption key access while authorized key holders derive salted per-envelope subkeys,
/// length-prefixed AADs, and chunk nonces deterministically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "WireCiphertextBaoEnvelope")]
pub struct CiphertextBaoEnvelope {
    /// Envelope schema identifier ([`CIPHERTEXT_ENVELOPE_SCHEMA_V1`]).
    pub schema: String,
    /// AEAD cipher suite used to encrypt individual chunks.
    pub cipher_suite: CiphertextCipherSuite,
    /// Logical scope identifier (tenant or workspace ID) bound into KDF and AAD.
    pub scope_id: String,
    /// Logical key identifier bound into KDF and AAD.
    pub key_id: String,
    /// Fresh 256-bit CSPRNG salt (64 lowercase hex) parsed via [`EnvelopeSalt::from_hex`].
    pub envelope_salt_hex: String,
    /// Plaintext bytes per full chunk ([`CIPHERTEXT_PLAINTEXT_CHUNK_BYTES`]).
    pub plaintext_chunk_bytes: usize,
    /// Ciphertext bytes per full chunk ([`BAO_CHUNK_BYTES`]).
    pub ciphertext_chunk_bytes: usize,
    /// Exact original plaintext length in bytes.
    pub total_plaintext_bytes: u64,
    /// Exact ciphertext stream length in bytes (`total_plaintext_bytes + total_chunks * 16`).
    pub total_ciphertext_bytes: u64,
    /// Total encrypted chunks (`>= 1`, including empty-plaintext single-tag chunk).
    pub total_chunks: u64,
    /// Canonical `ca-bao.16k.v1` Merkle root digest of the ciphertext stream.
    pub ciphertext_bao_root: String,
    /// Whole-ciphertext-stream `BLAKE3` digest.
    pub ciphertext_content_blake3: String,
}

impl CiphertextBaoEnvelope {
    /// Construct and validate a [`CiphertextBaoEnvelope`] from an already-encrypted chunk stream
    /// produced with `salt`, computing its canonical `ca-bao.16k.v1` Merkle root and `BLAKE3`
    /// digest and verifying exact AEAD tag overhead alignment.
    pub fn from_encrypted_stream(
        cipher_suite: CiphertextCipherSuite,
        scope_id: impl Into<String>,
        key_id: impl Into<String>,
        salt: &EnvelopeSalt,
        total_plaintext_bytes: u64,
        ciphertext_bytes: &[u8],
    ) -> Result<Self, BaoFsError> {
        let total_chunks = expected_ciphertext_chunk_count(total_plaintext_bytes)?;
        let expected_ct_bytes =
            expected_ciphertext_total_bytes(total_plaintext_bytes, total_chunks)?;
        let actual_ct_bytes = u64::try_from(ciphertext_bytes.len()).unwrap_or(u64::MAX);
        if actual_ct_bytes != expected_ct_bytes {
            return Err(BaoFsError::Io(format!(
                "ciphertext length {actual_ct_bytes} != expected {expected_ct_bytes} for {total_plaintext_bytes} plaintext bytes"
            )));
        }
        let envelope = Self {
            schema: String::from(CIPHERTEXT_ENVELOPE_SCHEMA_V1),
            cipher_suite,
            scope_id: scope_id.into(),
            key_id: key_id.into(),
            envelope_salt_hex: salt.to_hex(),
            plaintext_chunk_bytes: CIPHERTEXT_PLAINTEXT_CHUNK_BYTES,
            ciphertext_chunk_bytes: BAO_CHUNK_BYTES,
            total_plaintext_bytes,
            total_ciphertext_bytes: actual_ct_bytes,
            total_chunks,
            ciphertext_bao_root: compute_bao_root_hex(ciphertext_bytes),
            ciphertext_content_blake3: blake3_hex(ciphertext_bytes),
        };
        let _ = envelope.validate()?;
        Ok(envelope)
    }

    /// Validate all structural invariants of this envelope and return its parsed [`EnvelopeSalt`].
    pub fn validate(&self) -> Result<EnvelopeSalt, BaoFsError> {
        if self.schema != CIPHERTEXT_ENVELOPE_SCHEMA_V1 {
            return Err(BaoFsError::Io(format!(
                "unsupported CiphertextBaoEnvelope schema: expected {CIPHERTEXT_ENVELOPE_SCHEMA_V1}, got {}",
                self.schema
            )));
        }
        validate_identifier("scope_id", &self.scope_id)?;
        validate_identifier("key_id", &self.key_id)?;
        let salt = EnvelopeSalt::from_hex(&self.envelope_salt_hex)?;
        if self.plaintext_chunk_bytes != CIPHERTEXT_PLAINTEXT_CHUNK_BYTES {
            return Err(BaoFsError::Io(format!(
                "invalid plaintext_chunk_bytes: expected {CIPHERTEXT_PLAINTEXT_CHUNK_BYTES}, got {}",
                self.plaintext_chunk_bytes
            )));
        }
        if self.ciphertext_chunk_bytes != BAO_CHUNK_BYTES {
            return Err(BaoFsError::Io(format!(
                "invalid ciphertext_chunk_bytes: expected {BAO_CHUNK_BYTES}, got {}",
                self.ciphertext_chunk_bytes
            )));
        }
        let _ = decode_blake3_hex("ciphertext_bao_root", &self.ciphertext_bao_root)?;
        let _ = decode_blake3_hex("ciphertext_content_blake3", &self.ciphertext_content_blake3)?;

        let expected_chunks = expected_ciphertext_chunk_count(self.total_plaintext_bytes)?;
        if self.total_chunks != expected_chunks {
            return Err(BaoFsError::Io(format!(
                "ciphertext envelope total_chunks {} != expected {expected_chunks}",
                self.total_chunks
            )));
        }
        let expected_ct_bytes =
            expected_ciphertext_total_bytes(self.total_plaintext_bytes, expected_chunks)?;
        if self.total_ciphertext_bytes != expected_ct_bytes {
            return Err(BaoFsError::Io(format!(
                "ciphertext envelope total_ciphertext_bytes {} != expected {expected_ct_bytes}",
                self.total_ciphertext_bytes
            )));
        }
        let bao_chunks = expected_chunk_count(self.total_ciphertext_bytes);
        if bao_chunks != self.total_chunks {
            return Err(BaoFsError::Io(format!(
                "ciphertext bao chunk count {bao_chunks} != envelope total_chunks {}",
                self.total_chunks
            )));
        }
        Ok(salt)
    }

    /// Derive the unique 256-bit zeroizing per-envelope AEAD subkey bound to
    /// `(domain, schema, scope_id, key_id, envelope_salt)`.
    pub fn derive_subkey(
        &self,
        master_key: &[u8; 32],
        domain: &[u8],
    ) -> Result<ZeroizingSubkey, BaoFsError> {
        let salt = self.validate()?;
        Ok(derive_envelope_subkey(
            master_key,
            domain,
            &[
                self.schema.as_bytes(),
                self.scope_id.as_bytes(),
                self.key_id.as_bytes(),
                salt.as_bytes(),
            ],
        ))
    }

    /// Build the canonical length-prefixed AAD binding
    /// `(domain, schema, scope_id, key_id, envelope_salt, chunk_index, total_plaintext_bytes)`.
    pub fn build_chunk_aad(&self, domain: &[u8], chunk_index: u64) -> Result<Vec<u8>, BaoFsError> {
        let salt = self.validate()?;
        if chunk_index >= self.total_chunks {
            return Err(BaoFsError::Core(
                onix_ca_bao_core::BaoCoreError::ChunkIndexOutOfBounds {
                    chunk_index,
                    total_chunks: self.total_chunks,
                },
            ));
        }
        Ok(build_length_prefixed_aad(
            domain,
            &[
                self.schema.as_bytes(),
                self.scope_id.as_bytes(),
                self.key_id.as_bytes(),
                salt.as_bytes(),
            ],
            &[chunk_index, self.total_plaintext_bytes],
        ))
    }

    /// Derive the deterministic monotonic 96-bit chunk counter nonce (for `AES-256-GCM`).
    #[must_use]
    pub const fn chunk_nonce_96(&self, chunk_index: u64) -> [u8; 12] {
        monotonic_96bit_nonce(chunk_index)
    }

    /// Derive the domain-separated 192-bit chunk nonce (for `XChaCha20-Poly1305`).
    pub fn chunk_nonce_192(&self, domain: &[u8], chunk_index: u64) -> Result<[u8; 24], BaoFsError> {
        let salt = self.validate()?;
        Ok(derive_192bit_xchacha_nonce(domain, &salt, chunk_index))
    }

    /// Return the exact expected decrypted plaintext length for `chunk_index`.
    pub fn expected_plaintext_chunk_len(&self, chunk_index: u64) -> Result<usize, BaoFsError> {
        if chunk_index >= self.total_chunks {
            return Err(BaoFsError::Core(
                onix_ca_bao_core::BaoCoreError::ChunkIndexOutOfBounds {
                    chunk_index,
                    total_chunks: self.total_chunks,
                },
            ));
        }
        if self.total_plaintext_bytes == 0 {
            return Ok(0);
        }
        let pt_chunk_u64 = u64::try_from(CIPHERTEXT_PLAINTEXT_CHUNK_BYTES).unwrap_or(u64::MAX);
        if chunk_index + 1 < self.total_chunks {
            return Ok(CIPHERTEXT_PLAINTEXT_CHUNK_BYTES);
        }
        let rem = self.total_plaintext_bytes % pt_chunk_u64;
        let len_u64 = if rem == 0 { pt_chunk_u64 } else { rem };
        usize::try_from(len_u64).map_err(|_| BaoFsError::SizeExceeded {
            actual: len_u64,
            max: CIPHERTEXT_PLAINTEXT_CHUNK_BYTES as u64,
        })
    }
}

/// Compliance-aware retention pin persisted in `meta/pins.json`.
///
/// Separates indefinite pins from time-bounded compliance holds via [`RetentionPolicy`]'s
/// monotonic join-semilattice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompliancePin {
    /// Unique identifier for this pin record.
    pub pin_id: String,
    /// Logical scope identifier (workspace or tenant).
    pub scope_id: String,
    /// Target blob's canonical 64-character lowercase `ca-bao.16k.v1` Merkle root digest.
    pub bao_root_blake3: String,
    /// Auditable human-readable reason for pinning or compliance retention.
    pub reason: String,
    /// When `true`, the root survives GC indefinitely even after any timed compliance hold expires.
    pub indefinite: bool,
    /// Optional immutable compliance hold deadline (UNIX epoch seconds).
    /// While `hold_until_epoch_secs > Some(now)`, neither unpin nor GC may remove the root.
    pub hold_until_epoch_secs: Option<u64>,
}

impl CompliancePin {
    /// Construct a validated indefinite [`CompliancePin`].
    pub fn new_indefinite(
        pin_id: impl Into<String>,
        scope_id: impl Into<String>,
        bao_root_blake3: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<Self, BaoFsError> {
        let pin = Self {
            pin_id: pin_id.into(),
            scope_id: scope_id.into(),
            bao_root_blake3: bao_root_blake3.into(),
            reason: reason.into(),
            indefinite: true,
            hold_until_epoch_secs: None,
        };
        pin.validate()?;
        Ok(pin)
    }

    /// Construct a validated time-bounded compliance hold [`CompliancePin`].
    pub fn new_timed_hold(
        pin_id: impl Into<String>,
        scope_id: impl Into<String>,
        bao_root_blake3: impl Into<String>,
        reason: impl Into<String>,
        hold_until_epoch_secs: u64,
    ) -> Result<Self, BaoFsError> {
        let policy = RetentionPolicy::timed_hold(hold_until_epoch_secs)?;
        let pin = Self {
            pin_id: pin_id.into(),
            scope_id: scope_id.into(),
            bao_root_blake3: bao_root_blake3.into(),
            reason: reason.into(),
            indefinite: policy.indefinite,
            hold_until_epoch_secs: policy.hold_until_epoch_secs,
        };
        pin.validate()?;
        Ok(pin)
    }

    /// Extract the orthogonal [`RetentionPolicy`] carried by this pin.
    #[must_use]
    pub const fn retention_policy(&self) -> RetentionPolicy {
        RetentionPolicy {
            indefinite: self.indefinite,
            hold_until_epoch_secs: self.hold_until_epoch_secs,
        }
    }

    /// Validate all identifier, digest, reason, and [`RetentionPolicy`] invariants.
    pub fn validate(&self) -> Result<(), BaoFsError> {
        validate_identifier("pin_id", &self.pin_id)?;
        validate_identifier("scope_id", &self.scope_id)?;
        let _ = decode_blake3_hex("bao_root_blake3", &self.bao_root_blake3)?;
        validate_reason(&self.reason)?;
        self.retention_policy().validate()?;
        Ok(())
    }

    /// Return `true` iff a compliance hold is strictly active at `now_epoch_secs`.
    #[must_use]
    pub const fn has_active_hold_at(&self, now_epoch_secs: u64) -> bool {
        self.retention_policy().has_active_hold_at(now_epoch_secs)
    }

    /// Return `true` iff manual unpinning is permitted at `now_epoch_secs`.
    #[must_use]
    pub const fn can_unpin_at(&self, now_epoch_secs: u64) -> bool {
        self.retention_policy().can_unpin_at(now_epoch_secs)
    }

    /// Return `true` iff this pin keeps its blob alive during GC at `now_epoch_secs`.
    #[must_use]
    pub const fn survives_gc_at(&self, now_epoch_secs: u64) -> bool {
        self.retention_policy().survives_gc_at(now_epoch_secs)
    }

    /// Monotonically strengthen this pin with `incoming` (never weakening `indefinite` or
    /// shortening `hold_until_epoch_secs`).
    pub fn merge_monotonic(&mut self, incoming: RetentionPolicy) -> Result<(), BaoFsError> {
        incoming.validate()?;
        let merged = self.retention_policy().merge_monotonic(incoming);
        self.indefinite = merged.indefinite;
        self.hold_until_epoch_secs = merged.hold_until_epoch_secs;
        Ok(())
    }
}

/// On-disk deterministic `meta/pins.json` representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinSetFile {
    /// Schema identifier ([`PIN_SET_SCHEMA_V1`]).
    pub schema: String,
    /// Deterministic sorted map from `pin_id` to [`CompliancePin`].
    pub pins: BTreeMap<String, CompliancePin>,
}

impl Default for PinSetFile {
    fn default() -> Self {
        Self {
            schema: String::from(PIN_SET_SCHEMA_V1),
            pins: BTreeMap::new(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCompliancePin {
    pin_id: String,
    scope_id: String,
    bao_root_blake3: String,
    reason: String,
    #[serde(default)]
    indefinite: Option<bool>,
    #[serde(default)]
    hold_until_epoch_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePinSetFile {
    schema: String,
    pins: BTreeMap<String, WireCompliancePin>,
}

/// Summary returned by [`BaoChunkPool::gc_unpinned_chunks`] and
/// [`ChunkPoolEngine::gc_unpinned_chunks`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkPoolGcReport {
    /// Evaluation UNIX epoch timestamp in seconds.
    pub now_epoch_secs: u64,
    /// Active pins kept live after GC.
    pub active_pins: usize,
    /// Subset of active pins protected by an unexpired compliance hold.
    pub compliance_held_pins: usize,
    /// Expired compliance hold entries retired or cleared during GC.
    pub expired_holds_retired: usize,
    /// Live manifests marked reachable.
    pub reachable_manifests: usize,
    /// Unique live 16 KiB chunks marked reachable.
    pub reachable_chunks: usize,
    /// Unpinned manifests removed.
    pub removed_manifests: usize,
    /// Unpinned Ciphertext-Bao envelopes removed.
    pub removed_envelopes: usize,
    /// Dead sealed packfiles removed (`.idx.json` first, then `.baopack`).
    pub removed_packs: usize,
    /// Unreferenced loose chunks removed.
    pub removed_loose_chunks: usize,
    /// Total bytes reclaimed across removed envelopes, manifests, packs, and loose chunks.
    pub bytes_reclaimed: u64,
}

/// Aggregate deduplication, packfile, envelope, and pin statistics for a chunk pool.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkPoolStats {
    /// Total committed manifests in `manifests/`.
    pub manifest_count: usize,
    /// Total committed Ciphertext-Bao envelopes in `envelopes/`.
    pub envelope_count: usize,
    /// Total loose chunk files in `chunks/`.
    pub loose_chunk_count: usize,
    /// Total bytes stored in loose chunk files.
    pub loose_chunk_bytes: u64,
    /// Total sealed packfiles in `packfiles/`.
    pub packfile_count: usize,
    /// Total chunk entries indexed across all sealed packfiles.
    pub packed_chunk_count: usize,
    /// Total bytes across sealed `.baopack` files.
    pub packfile_bytes: u64,
    /// Total unique 16 KiB chunks stored (loose + packed).
    pub total_unique_chunks: usize,
    /// Logical chunk references across all manifests.
    pub logical_referenced_chunks: usize,
    /// Logical byte size summed across all manifests.
    pub logical_referenced_bytes: u64,
    /// Physical chunk payload bytes stored (loose + packed payload bytes).
    pub physical_chunk_bytes: u64,
    /// Chunks saved by content-addressed deduplication.
    pub deduplicated_chunks: usize,
    /// Deduplication savings in basis points (`0..=10_000`).
    pub dedup_ratio_bps: u32,
    /// Active pin count in `meta/pins.json`.
    pub active_pin_count: usize,
    /// Active pins carrying a timed compliance hold.
    pub compliance_hold_pin_count: usize,
}

/// Pure, crash-safe chunk-pool engine operating over any [`CrashFs`] backend.
///
/// Both the production POSIX [`BaoChunkPool`] and exhaustive [`crate::verify_crash_points`]
/// VFS crash tests execute these exact methods, guaranteeing identical write/unlink ordering.
pub struct ChunkPoolEngine;

impl ChunkPoolEngine {
    /// Store `data` into the deduplicated 16 KiB chunk pool, writing unique chunks + `sync_dir`
    /// strictly BEFORE committing `manifests/<bao_root>.json` + `sync_dir`.
    pub fn put_dedup_blob<F: CrashFs>(
        fs: &mut F,
        data: &[u8],
        max_blob_bytes: usize,
    ) -> Result<DedupPutSummary, BaoFsError> {
        if data.len() > max_blob_bytes {
            return Err(BaoFsError::SizeExceeded {
                actual: data.len() as u64,
                max: max_blob_bytes as u64,
            });
        }
        let manifest = BaoChunkPoolManifest::from_bytes(data);
        manifest.validate()?;
        let manifest_path = pool_manifest_rel_path(&manifest.bao_root_blake3);

        if fs.exists(&manifest_path) {
            let existing = Self::load_manifest(fs, &manifest.bao_root_blake3)?;
            if existing != manifest {
                return Err(BaoFsError::AlreadyExists(format!(
                    "conflicting manifest already committed for {}",
                    manifest.bao_root_blake3
                )));
            }
            let total_chunks = u64::try_from(manifest.chunk_hashes.len()).unwrap_or(u64::MAX);
            return Ok(DedupPutSummary {
                bao_root_blake3: manifest.bao_root_blake3,
                content_blake3: manifest.content_blake3,
                total_bytes: manifest.total_bytes,
                total_chunks,
                new_chunks_written: 0,
                deduplicated_chunks: total_chunks,
                bytes_saved: manifest.total_bytes,
            });
        }

        let packed_chunks = Self::collect_packed_chunk_set(fs)?;
        let mut new_chunks_written: u64 = 0;
        let mut deduplicated_chunks: u64 = 0;
        let mut bytes_saved: u64 = 0;
        let mut written_this_call: BTreeSet<String> = BTreeSet::new();

        for (idx, (chunk_bytes, leaf_hex)) in data
            .chunks(BAO_CHUNK_BYTES)
            .zip(manifest.chunk_hashes.iter())
            .enumerate()
        {
            let chunk_len_u64 = u64::try_from(chunk_bytes.len()).unwrap_or(0);
            let rel = pool_chunk_rel_path(leaf_hex);
            if written_this_call.contains(leaf_hex) || packed_chunks.contains(leaf_hex) {
                deduplicated_chunks = deduplicated_chunks.saturating_add(1);
                bytes_saved = bytes_saved.saturating_add(chunk_len_u64);
                continue;
            }
            match fs.write_file_create_new(&rel, chunk_bytes) {
                Ok(()) => {
                    written_this_call.insert(leaf_hex.clone());
                    new_chunks_written = new_chunks_written.saturating_add(1);
                }
                Err(BaoFsError::AlreadyExists(_)) => {
                    let existing = fs.read_file(&rel)?;
                    let actual_leaf = encode_blake3_hex(&hash_bao_leaf(idx as u64, &existing));
                    if !constant_time_eq(actual_leaf.as_bytes(), leaf_hex.as_bytes()) {
                        return Err(BaoFsError::Io(format!(
                            "conflicting chunk content already present at {rel}"
                        )));
                    }
                    deduplicated_chunks = deduplicated_chunks.saturating_add(1);
                    bytes_saved = bytes_saved.saturating_add(chunk_len_u64);
                }
                Err(err) => return Err(err),
            }
        }
        if new_chunks_written > 0 {
            fs.sync_dir(CHUNKS_DIR)?;
        }

        let manifest_bytes = serde_json::to_vec(&manifest)
            .map_err(|err| BaoFsError::Io(format!("failed to encode manifest: {err}")))?;
        if manifest_bytes.len() > MAX_METADATA_FILE_BYTES {
            return Err(BaoFsError::SizeExceeded {
                actual: manifest_bytes.len() as u64,
                max: MAX_METADATA_FILE_BYTES as u64,
            });
        }
        match fs.write_file_create_new(&manifest_path, &manifest_bytes) {
            Ok(()) => {}
            Err(BaoFsError::AlreadyExists(_)) => {
                let existing = Self::load_manifest(fs, &manifest.bao_root_blake3)?;
                if existing != manifest {
                    return Err(BaoFsError::AlreadyExists(format!(
                        "conflicting manifest raced for {}",
                        manifest.bao_root_blake3
                    )));
                }
            }
            Err(err) => return Err(err),
        }
        fs.sync_dir(MANIFESTS_DIR)?;

        let total_chunks = u64::try_from(manifest.chunk_hashes.len()).unwrap_or(u64::MAX);
        Ok(DedupPutSummary {
            bao_root_blake3: manifest.bao_root_blake3,
            content_blake3: manifest.content_blake3,
            total_bytes: manifest.total_bytes,
            total_chunks,
            new_chunks_written,
            deduplicated_chunks,
            bytes_saved,
        })
    }

    /// Load and cryptographically verify `manifests/<bao_root>.json`.
    pub fn load_manifest<F: CrashFs>(
        fs: &F,
        bao_root: &str,
    ) -> Result<BaoChunkPoolManifest, BaoFsError> {
        let _ = decode_blake3_hex("bao_root", bao_root)?;
        let raw = fs.read_file(&pool_manifest_rel_path(bao_root))?;
        if raw.len() > MAX_METADATA_FILE_BYTES {
            return Err(BaoFsError::SizeExceeded {
                actual: raw.len() as u64,
                max: MAX_METADATA_FILE_BYTES as u64,
            });
        }
        let manifest: BaoChunkPoolManifest = serde_json::from_slice(&raw)
            .map_err(|err| BaoFsError::Io(format!("corrupt manifest {bao_root}: {err}")))?;
        manifest.validate()?;
        if !constant_time_eq(manifest.bao_root_blake3.as_bytes(), bao_root.as_bytes()) {
            return Err(BaoFsError::Io(format!(
                "manifest root mismatch: expected {bao_root}, got {}",
                manifest.bao_root_blake3
            )));
        }
        Ok(manifest)
    }

    /// Read and cryptographically verify a single 16 KiB chunk at `(bao_root, chunk_index)` from
    /// loose `chunks/` or a sealed packfile via `O(1)` range read.
    pub fn get_verified_chunk<F: CrashFs>(
        fs: &F,
        bao_root: &str,
        chunk_index: u64,
    ) -> Result<Vec<u8>, BaoFsError> {
        let manifest = Self::load_manifest(fs, bao_root)?;
        let pack_lookup = Self::load_pack_lookup(fs)?;
        Self::read_verified_chunk_with_lookup(fs, &manifest, chunk_index, &pack_lookup)
    }

    /// Reconstruct and cryptographically verify a full blob by `bao_root` (checking every chunk
    /// leaf digest, exact byte length, folded Merkle root, and whole-blob `content_blake3`).
    pub fn get_verified_blob<F: CrashFs>(
        fs: &F,
        bao_root: &str,
        max_blob_bytes: usize,
    ) -> Result<Vec<u8>, BaoFsError> {
        let manifest = Self::load_manifest(fs, bao_root)?;
        let expected_len =
            usize::try_from(manifest.total_bytes).map_err(|_| BaoFsError::SizeExceeded {
                actual: manifest.total_bytes,
                max: max_blob_bytes as u64,
            })?;
        if expected_len > max_blob_bytes {
            return Err(BaoFsError::SizeExceeded {
                actual: manifest.total_bytes,
                max: max_blob_bytes as u64,
            });
        }

        let pack_lookup = Self::load_pack_lookup(fs)?;
        let mut out = Vec::with_capacity(expected_len);
        for idx in 0..manifest.chunk_hashes.len() {
            let chunk_idx = u64::try_from(idx).unwrap_or(u64::MAX);
            let chunk =
                Self::read_verified_chunk_with_lookup(fs, &manifest, chunk_idx, &pack_lookup)?;
            out.extend_from_slice(&chunk);
        }
        if out.len() != expected_len {
            return Err(BaoFsError::Io(format!(
                "reconstructed length {} != manifest total_bytes {expected_len}",
                out.len()
            )));
        }
        let actual_content = blake3_hex(&out);
        if !constant_time_eq(
            actual_content.as_bytes(),
            manifest.content_blake3.as_bytes(),
        ) {
            return Err(BaoFsError::Io(format!(
                "reconstructed blob content_blake3 mismatch: expected {}, got {actual_content}",
                manifest.content_blake3
            )));
        }
        Ok(out)
    }

    /// Compare two manifests stored in the pool strictly by `chunk_hashes` (`O(chunks)`).
    pub fn diff_manifests<F: CrashFs>(
        fs: &F,
        bao_root_a: &str,
        bao_root_b: &str,
    ) -> Result<ChunkDiffSummary, BaoFsError> {
        let manifest_a = Self::load_manifest(fs, bao_root_a)?;
        let manifest_b = Self::load_manifest(fs, bao_root_b)?;
        diff_manifests_by_chunks(&manifest_a, &manifest_b)
    }

    /// Seal all loose `chunks/*.bin` files into a content-addressed `.baopack` + `.idx.json` in
    /// strict crash-safe order (`.baopack` + sync -> `.idx.json` + sync -> unlink loose + sync).
    pub fn pack_loose_chunks<F: CrashFs>(fs: &mut F) -> Result<PackSummary, BaoFsError> {
        let existing_packed = Self::collect_packed_chunk_set(fs)?;
        let loose_leaves = list_hex_entries(fs, CHUNKS_DIR, ".bin");
        if loose_leaves.is_empty() {
            return Ok(PackSummary {
                pack_id: None,
                packfile_blake3: None,
                chunks_packed: 0,
                bytes_packed: 0,
                loose_chunks_removed: 0,
            });
        }

        let mut pack_bytes = Vec::new();
        pack_bytes.extend_from_slice(PACKFILE_MAGIC);
        let mut entries = BTreeMap::new();
        let mut packed_loose = Vec::new();
        let mut redundant_loose = Vec::new();
        let mut bytes_packed: u64 = 0;

        for leaf_hex in loose_leaves {
            if existing_packed.contains(&leaf_hex) {
                redundant_loose.push(leaf_hex);
                continue;
            }
            if entries.len() >= MAX_CHUNKS_PER_PACKFILE {
                break;
            }
            let rel = pool_chunk_rel_path(&leaf_hex);
            let chunk = fs.read_file(&rel)?;
            if chunk.is_empty() || chunk.len() > BAO_CHUNK_BYTES {
                return Err(BaoFsError::Io(format!(
                    "loose chunk {leaf_hex} has invalid length {}",
                    chunk.len()
                )));
            }
            if pack_bytes.len().saturating_add(chunk.len()) > MAX_PACKFILE_BYTES {
                break;
            }
            let offset = u64::try_from(pack_bytes.len()).unwrap_or(u64::MAX);
            let len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
            let raw_blake3 = blake3_hex(&chunk);
            pack_bytes.extend_from_slice(&chunk);
            bytes_packed = bytes_packed.saturating_add(u64::from(len));
            entries.insert(
                leaf_hex.clone(),
                BaoPackEntry {
                    offset,
                    len,
                    raw_blake3,
                },
            );
            packed_loose.push(leaf_hex);
        }

        let mut loose_chunks_removed: u64 = 0;
        let (pack_id, packfile_blake3, chunks_packed) = if !entries.is_empty() {
            let digest = blake3_hex(&pack_bytes);
            let chunk_count = u64::try_from(entries.len()).unwrap_or(u64::MAX);
            let total_pack_bytes = u64::try_from(pack_bytes.len()).unwrap_or(u64::MAX);
            let index = BaoPackIndex {
                schema: String::from(PACKFILE_INDEX_SCHEMA_V1),
                pack_id: digest.clone(),
                packfile_blake3: digest.clone(),
                total_pack_bytes,
                chunk_count,
                entries,
            };
            let idx_bytes = serde_json::to_vec(&index)
                .map_err(|err| BaoFsError::Io(format!("failed encoding pack index: {err}")))?;
            if idx_bytes.len() > MAX_METADATA_FILE_BYTES {
                return Err(BaoFsError::SizeExceeded {
                    actual: idx_bytes.len() as u64,
                    max: MAX_METADATA_FILE_BYTES as u64,
                });
            }

            // Step 1: commit `.baopack` payload + sync `packfiles/` FIRST.
            let data_path = pool_pack_data_rel_path(&digest);
            match fs.write_file_create_new(&data_path, &pack_bytes) {
                Ok(()) | Err(BaoFsError::AlreadyExists(_)) => {}
                Err(err) => return Err(err),
            }
            fs.sync_dir(PACKFILES_DIR)?;

            // Step 2: commit `.idx.json` + sync `packfiles/` ONLY AFTER `.baopack` is durable.
            let idx_path = pool_pack_index_rel_path(&digest);
            match fs.write_file_create_new(&idx_path, &idx_bytes) {
                Ok(()) | Err(BaoFsError::AlreadyExists(_)) => {}
                Err(err) => return Err(err),
            }
            fs.sync_dir(PACKFILES_DIR)?;

            // Step 3: unlink packed loose chunks ONLY AFTER `.idx.json` is durable.
            for leaf_hex in &packed_loose {
                fs.remove_file(&pool_chunk_rel_path(leaf_hex))?;
                loose_chunks_removed = loose_chunks_removed.saturating_add(1);
            }
            (Some(digest.clone()), Some(digest), chunk_count)
        } else {
            (None, None, 0)
        };

        for leaf_hex in &redundant_loose {
            fs.remove_file(&pool_chunk_rel_path(leaf_hex))?;
            loose_chunks_removed = loose_chunks_removed.saturating_add(1);
        }
        if loose_chunks_removed > 0 {
            fs.sync_dir(CHUNKS_DIR)?;
        }

        Ok(PackSummary {
            pack_id,
            packfile_blake3,
            chunks_packed,
            bytes_packed,
            loose_chunks_removed,
        })
    }

    /// Cryptographically verify a sealed packfile's magic header, whole-file `BLAKE3` digest,
    /// and every indexed chunk's byte range and `raw_blake3` digest.
    pub fn verify_packfile<F: CrashFs>(fs: &F, pack_id: &str) -> Result<BaoPackIndex, BaoFsError> {
        let index = Self::load_pack_index(fs, pack_id)?;
        let data = fs.read_file(&pool_pack_data_rel_path(pack_id))?;
        if u64::try_from(data.len()).unwrap_or(u64::MAX) != index.total_pack_bytes {
            return Err(BaoFsError::Io(format!(
                "packfile {pack_id} size mismatch: expected {}, got {}",
                index.total_pack_bytes,
                data.len()
            )));
        }
        if data.len() < PACKFILE_MAGIC.len() || &data[..PACKFILE_MAGIC.len()] != PACKFILE_MAGIC {
            return Err(BaoFsError::Io(format!(
                "packfile {pack_id} magic header mismatch"
            )));
        }
        let actual_digest = blake3_hex(&data);
        if !constant_time_eq(actual_digest.as_bytes(), index.packfile_blake3.as_bytes()) {
            return Err(BaoFsError::Io(format!(
                "packfile {pack_id} BLAKE3 digest mismatch: expected {}, got {actual_digest}",
                index.packfile_blake3
            )));
        }
        for (leaf_hex, entry) in &index.entries {
            let start = usize::try_from(entry.offset)
                .map_err(|_| BaoFsError::Io(String::from("pack offset overflow")))?;
            let len = usize::try_from(entry.len)
                .map_err(|_| BaoFsError::Io(String::from("pack len overflow")))?;
            let end = start
                .checked_add(len)
                .ok_or_else(|| BaoFsError::Io(String::from("pack range overflow")))?;
            let chunk = data.get(start..end).ok_or_else(|| {
                BaoFsError::Io(format!("packfile {pack_id} chunk {leaf_hex} out of bounds"))
            })?;
            let actual_raw = blake3_hex(chunk);
            if !constant_time_eq(actual_raw.as_bytes(), entry.raw_blake3.as_bytes()) {
                return Err(BaoFsError::Io(format!(
                    "packfile {pack_id} chunk {leaf_hex} raw BLAKE3 mismatch"
                )));
            }
        }
        Ok(index)
    }

    /// Persist a validated [`CiphertextBaoEnvelope`] and its verified ciphertext chunk stream in
    /// strict bottom-up crash-safe order (chunks + sync -> manifest + sync -> envelope + sync).
    pub fn store_ciphertext_envelope<F: CrashFs>(
        fs: &mut F,
        envelope: &CiphertextBaoEnvelope,
        ciphertext_bytes: &[u8],
        max_blob_bytes: usize,
    ) -> Result<DedupPutSummary, BaoFsError> {
        let _ = envelope.validate()?;
        let ct_len = u64::try_from(ciphertext_bytes.len()).unwrap_or(u64::MAX);
        if ct_len != envelope.total_ciphertext_bytes {
            return Err(BaoFsError::Io(format!(
                "ciphertext stream length {ct_len} != envelope total_ciphertext_bytes {}",
                envelope.total_ciphertext_bytes
            )));
        }
        let actual_root = compute_bao_root_hex(ciphertext_bytes);
        if !constant_time_eq(
            actual_root.as_bytes(),
            envelope.ciphertext_bao_root.as_bytes(),
        ) {
            return Err(BaoFsError::Io(format!(
                "ciphertext Bao root {actual_root} != envelope ciphertext_bao_root {}",
                envelope.ciphertext_bao_root
            )));
        }
        let actual_content = blake3_hex(ciphertext_bytes);
        if !constant_time_eq(
            actual_content.as_bytes(),
            envelope.ciphertext_content_blake3.as_bytes(),
        ) {
            return Err(BaoFsError::Io(format!(
                "ciphertext content_blake3 {actual_content} != envelope ciphertext_content_blake3 {}",
                envelope.ciphertext_content_blake3
            )));
        }

        // Step 1: commit ciphertext chunks + manifest first.
        let put_summary = Self::put_dedup_blob(fs, ciphertext_bytes, max_blob_bytes)?;

        // Step 2: commit envelope metadata only after chunks & manifest are durable.
        let env_path = pool_envelope_rel_path(&envelope.ciphertext_bao_root);
        let env_bytes = serde_json::to_vec(envelope)
            .map_err(|err| BaoFsError::Io(format!("failed encoding envelope: {err}")))?;
        if env_bytes.len() > MAX_METADATA_FILE_BYTES {
            return Err(BaoFsError::SizeExceeded {
                actual: env_bytes.len() as u64,
                max: MAX_METADATA_FILE_BYTES as u64,
            });
        }
        match fs.write_file_create_new(&env_path, &env_bytes) {
            Ok(()) => {}
            Err(BaoFsError::AlreadyExists(_)) => {
                let existing = Self::load_ciphertext_envelope(fs, &envelope.ciphertext_bao_root)?;
                if existing != *envelope {
                    return Err(BaoFsError::AlreadyExists(format!(
                        "conflicting CiphertextBaoEnvelope already exists for {}",
                        envelope.ciphertext_bao_root
                    )));
                }
            }
            Err(err) => return Err(err),
        }
        fs.sync_dir(ENVELOPES_DIR)?;
        Ok(put_summary)
    }

    /// Load and validate `envelopes/<ciphertext_bao_root>.envelope.json`, verifying its backing
    /// ciphertext manifest exists and matches byte length and content digest.
    pub fn load_ciphertext_envelope<F: CrashFs>(
        fs: &F,
        ciphertext_bao_root: &str,
    ) -> Result<CiphertextBaoEnvelope, BaoFsError> {
        let _ = decode_blake3_hex("ciphertext_bao_root", ciphertext_bao_root)?;
        let raw = fs.read_file(&pool_envelope_rel_path(ciphertext_bao_root))?;
        if raw.len() > MAX_METADATA_FILE_BYTES {
            return Err(BaoFsError::SizeExceeded {
                actual: raw.len() as u64,
                max: MAX_METADATA_FILE_BYTES as u64,
            });
        }
        let envelope: CiphertextBaoEnvelope = serde_json::from_slice(&raw).map_err(|err| {
            BaoFsError::Io(format!(
                "corrupt CiphertextBaoEnvelope {ciphertext_bao_root}: {err}"
            ))
        })?;
        let _ = envelope.validate()?;
        if !constant_time_eq(
            envelope.ciphertext_bao_root.as_bytes(),
            ciphertext_bao_root.as_bytes(),
        ) {
            return Err(BaoFsError::Io(format!(
                "envelope root mismatch: expected {ciphertext_bao_root}, got {}",
                envelope.ciphertext_bao_root
            )));
        }
        let manifest = Self::load_manifest(fs, ciphertext_bao_root)?;
        if manifest.total_bytes != envelope.total_ciphertext_bytes
            || !constant_time_eq(
                manifest.content_blake3.as_bytes(),
                envelope.ciphertext_content_blake3.as_bytes(),
            )
            || u64::try_from(manifest.chunk_hashes.len()).unwrap_or(u64::MAX)
                != envelope.total_chunks
        {
            return Err(BaoFsError::Io(String::from(
                "CiphertextBaoEnvelope metadata disagrees with committed ciphertext manifest",
            )));
        }
        Ok(envelope)
    }

    /// Zero-key seeder/mirror verification of an entire persisted [`CiphertextBaoEnvelope`]:
    /// verifies envelope structure, backing manifest, every 16 KiB ciphertext chunk leaf hash,
    /// Merkle root, and `ciphertext_content_blake3` without requiring any decryption key.
    pub fn verify_ciphertext_envelope_zero_key<F: CrashFs>(
        fs: &F,
        ciphertext_bao_root: &str,
        max_blob_bytes: usize,
    ) -> Result<CiphertextBaoEnvelope, BaoFsError> {
        let envelope = Self::load_ciphertext_envelope(fs, ciphertext_bao_root)?;
        let _ = Self::get_verified_blob(fs, ciphertext_bao_root, max_blob_bytes)?;
        Ok(envelope)
    }

    /// Read and Merkle-verify ONLY `chunk_index` of a persisted [`CiphertextBaoEnvelope`].
    pub fn read_verified_ciphertext_chunk<F: CrashFs>(
        fs: &F,
        envelope: &CiphertextBaoEnvelope,
        chunk_index: u64,
    ) -> Result<Vec<u8>, BaoFsError> {
        let _ = envelope.validate()?;
        if chunk_index >= envelope.total_chunks {
            return Err(BaoFsError::Core(
                onix_ca_bao_core::BaoCoreError::ChunkIndexOutOfBounds {
                    chunk_index,
                    total_chunks: envelope.total_chunks,
                },
            ));
        }
        let manifest = Self::load_manifest(fs, &envelope.ciphertext_bao_root)?;
        if manifest.total_bytes != envelope.total_ciphertext_bytes
            || !constant_time_eq(
                manifest.content_blake3.as_bytes(),
                envelope.ciphertext_content_blake3.as_bytes(),
            )
        {
            return Err(BaoFsError::Io(String::from(
                "CiphertextBaoEnvelope metadata disagrees with committed manifest",
            )));
        }
        let pack_lookup = Self::load_pack_lookup(fs)?;
        Self::read_verified_chunk_with_lookup(fs, &manifest, chunk_index, &pack_lookup)
    }

    /// Add a new [`CompliancePin`] to `meta/pins.json`, failing closed if the target manifest does
    /// not exist or fails verification, or if `pin.pin_id` already exists (preventing downgrade).
    pub fn pin_blob<F: CrashFs>(fs: &mut F, pin: CompliancePin) -> Result<(), BaoFsError> {
        pin.validate()?;
        let _ = Self::load_manifest(fs, &pin.bao_root_blake3)?;
        let mut pin_set = Self::load_pin_set(fs)?;
        if pin_set.pins.contains_key(&pin.pin_id) {
            return Err(BaoFsError::AlreadyExists(format!(
                "pin '{}' already exists; use extend_pin_hold to monotonically strengthen retention",
                pin.pin_id
            )));
        }
        pin_set.pins.insert(pin.pin_id.clone(), pin);
        Self::save_pin_set(fs, &pin_set)
    }

    /// Monotonically strengthen an existing pin's [`RetentionPolicy`] (never clearing `indefinite`
    /// and never shortening `hold_until_epoch_secs`).
    pub fn extend_pin_hold<F: CrashFs>(
        fs: &mut F,
        pin_id: &str,
        incoming: RetentionPolicy,
    ) -> Result<CompliancePin, BaoFsError> {
        validate_identifier("pin_id", pin_id)?;
        incoming.validate()?;
        let mut pin_set = Self::load_pin_set(fs)?;
        let updated = {
            let existing = pin_set
                .pins
                .get_mut(pin_id)
                .ok_or_else(|| BaoFsError::NotFound(format!("pin '{pin_id}' not found")))?;
            existing.merge_monotonic(incoming)?;
            existing.clone()
        };
        Self::save_pin_set(fs, &pin_set)?;
        Ok(updated)
    }

    /// Remove `pin_id` at `now_epoch_secs`, failing closed if `now_epoch_secs` exceeds
    /// [`MAX_SANE_UNIX_EPOCH_SECS`] or if an immutable compliance hold is still active.
    pub fn unpin_blob<F: CrashFs>(
        fs: &mut F,
        pin_id: &str,
        now_epoch_secs: u64,
    ) -> Result<CompliancePin, BaoFsError> {
        validate_identifier("pin_id", pin_id)?;
        validate_epoch_secs("now_epoch_secs", now_epoch_secs)?;
        let mut pin_set = Self::load_pin_set(fs)?;
        let existing = pin_set
            .pins
            .get(pin_id)
            .ok_or_else(|| BaoFsError::NotFound(format!("pin '{pin_id}' not found")))?;
        if !existing.can_unpin_at(now_epoch_secs) {
            return Err(BaoFsError::PermissionDenied(format!(
                "compliance hold active on pin '{pin_id}' until {:?}; refusing unpin at {now_epoch_secs}",
                existing.hold_until_epoch_secs
            )));
        }
        let removed = pin_set
            .pins
            .remove(pin_id)
            .ok_or_else(|| BaoFsError::NotFound(format!("pin '{pin_id}' not found")))?;
        Self::save_pin_set(fs, &pin_set)?;
        Ok(removed)
    }

    /// Load and validate `meta/pins.json` (migrating legacy wire entries through
    /// [`WireRetentionPolicy::into_retention_policy`] and failing closed on vacuous pins).
    pub fn load_pin_set<F: CrashFs>(fs: &F) -> Result<PinSetFile, BaoFsError> {
        if !fs.exists(PINS_REL_PATH) {
            return Ok(PinSetFile::default());
        }
        let raw = fs.read_file(PINS_REL_PATH)?;
        if raw.len() > MAX_METADATA_FILE_BYTES {
            return Err(BaoFsError::SizeExceeded {
                actual: raw.len() as u64,
                max: MAX_METADATA_FILE_BYTES as u64,
            });
        }
        let wire: WirePinSetFile = serde_json::from_slice(&raw)
            .map_err(|err| BaoFsError::Io(format!("corrupt pins.json: {err}")))?;
        if wire.schema != PIN_SET_SCHEMA_V1 {
            return Err(BaoFsError::Io(format!(
                "pins.json schema mismatch: expected {PIN_SET_SCHEMA_V1}, got {}",
                wire.schema
            )));
        }
        let mut pins = BTreeMap::new();
        for (key, wp) in wire.pins {
            if key != wp.pin_id {
                return Err(BaoFsError::Io(format!(
                    "pins.json key '{key}' disagrees with pin_id '{}'",
                    wp.pin_id
                )));
            }
            let policy = WireRetentionPolicy {
                indefinite: wp.indefinite,
                hold_until_epoch_secs: wp.hold_until_epoch_secs,
            }
            .into_retention_policy()?;
            let pin = CompliancePin {
                pin_id: wp.pin_id,
                scope_id: wp.scope_id,
                bao_root_blake3: wp.bao_root_blake3,
                reason: wp.reason,
                indefinite: policy.indefinite,
                hold_until_epoch_secs: policy.hold_until_epoch_secs,
            };
            pin.validate()?;
            pins.insert(key, pin);
        }
        Ok(PinSetFile {
            schema: wire.schema,
            pins,
        })
    }

    /// Fail-closed compliance-aware mark-and-sweep GC at `now_epoch_secs`.
    ///
    /// Strict crash-safe order:
    /// 1. Validate `now_epoch_secs <= MAX_SANE_UNIX_EPOCH_SECS`.
    /// 2. Mark phase: verify EVERY live pinned manifest BEFORE touching disk.
    /// 3. Sweep unreferenced envelopes + `sync_dir("envelopes")`.
    /// 4. Sweep unreferenced manifests + `sync_dir("manifests")`.
    /// 5. Sweep dead packfiles: unlink `.idx.json` + `sync_dir("packfiles")` FIRST, then `.baopack`
    ///    + `sync_dir("packfiles")`.
    /// 6. Sweep unreferenced loose chunks + `sync_dir("chunks")`.
    /// 7. Atomically rewrite `meta/pins.json` + `sync_dir("meta")` LAST.
    pub fn gc_unpinned_chunks<F: CrashFs>(
        fs: &mut F,
        now_epoch_secs: u64,
    ) -> Result<ChunkPoolGcReport, BaoFsError> {
        validate_epoch_secs("now_epoch_secs", now_epoch_secs)?;
        let existing_pins = Self::load_pin_set(fs)?;
        let mut next_pins = PinSetFile::default();
        let mut live_roots = BTreeSet::new();
        let mut active_pins: usize = 0;
        let mut compliance_held_pins: usize = 0;
        let mut expired_holds_retired: usize = 0;

        for (pin_id, pin) in &existing_pins.pins {
            let policy = pin.retention_policy();
            match policy.expire_hold_at(now_epoch_secs) {
                Some(retained) => {
                    active_pins = active_pins.saturating_add(1);
                    if retained.has_active_hold_at(now_epoch_secs) {
                        compliance_held_pins = compliance_held_pins.saturating_add(1);
                    }
                    if retained != policy {
                        expired_holds_retired = expired_holds_retired.saturating_add(1);
                    }
                    live_roots.insert(pin.bao_root_blake3.clone());
                    let mut updated = pin.clone();
                    updated.indefinite = retained.indefinite;
                    updated.hold_until_epoch_secs = retained.hold_until_epoch_secs;
                    next_pins.pins.insert(pin_id.clone(), updated);
                }
                None => {
                    expired_holds_retired = expired_holds_retired.saturating_add(1);
                }
            }
        }

        // Mark phase: every live pinned manifest MUST load & verify cleanly before ANY sweep.
        let mut reachable_chunks = BTreeSet::new();
        for root_hex in &live_roots {
            let manifest = Self::load_manifest(fs, root_hex)?;
            for leaf_hex in manifest.chunk_hashes {
                reachable_chunks.insert(leaf_hex);
            }
        }

        let mut bytes_reclaimed: u64 = 0;

        // Step 1: unlink unreferenced envelopes.
        let mut removed_envelopes: usize = 0;
        for env_root in list_hex_entries(fs, ENVELOPES_DIR, ".envelope.json") {
            if !live_roots.contains(&env_root) {
                let rel = pool_envelope_rel_path(&env_root);
                if let Ok(raw) = fs.read_file(&rel) {
                    bytes_reclaimed = bytes_reclaimed.saturating_add(raw.len() as u64);
                }
                fs.remove_file(&rel)?;
                removed_envelopes = removed_envelopes.saturating_add(1);
            }
        }
        if removed_envelopes > 0 {
            fs.sync_dir(ENVELOPES_DIR)?;
        }

        // Step 2: unlink unreferenced manifests.
        let mut removed_manifests: usize = 0;
        for root_hex in list_hex_entries(fs, MANIFESTS_DIR, ".json") {
            if !live_roots.contains(&root_hex) {
                let rel = pool_manifest_rel_path(&root_hex);
                if let Ok(raw) = fs.read_file(&rel) {
                    bytes_reclaimed = bytes_reclaimed.saturating_add(raw.len() as u64);
                }
                fs.remove_file(&rel)?;
                removed_manifests = removed_manifests.saturating_add(1);
            }
        }
        if removed_manifests > 0 {
            fs.sync_dir(MANIFESTS_DIR)?;
        }

        // Step 3: unlink dead packfiles (`.idx.json` + sync BEFORE `.baopack` + sync).
        let mut dead_packs = Vec::new();
        for pack_id in list_hex_entries(fs, PACKFILES_DIR, ".idx.json") {
            let idx = Self::load_pack_index(fs, &pack_id)?;
            let any_live = idx
                .entries
                .keys()
                .any(|leaf| reachable_chunks.contains(leaf));
            if !any_live {
                dead_packs.push((pack_id, idx.total_pack_bytes));
            }
        }
        let mut removed_packs: usize = 0;
        for (pack_id, pack_size) in dead_packs {
            let idx_path = pool_pack_index_rel_path(&pack_id);
            let data_path = pool_pack_data_rel_path(&pack_id);
            if let Ok(raw) = fs.read_file(&idx_path) {
                bytes_reclaimed = bytes_reclaimed.saturating_add(raw.len() as u64);
            }
            fs.remove_file(&idx_path)?;
            fs.sync_dir(PACKFILES_DIR)?;
            if fs.exists(&data_path) {
                fs.remove_file(&data_path)?;
                fs.sync_dir(PACKFILES_DIR)?;
                bytes_reclaimed = bytes_reclaimed.saturating_add(pack_size);
            }
            removed_packs = removed_packs.saturating_add(1);
        }

        // Step 4: unlink unreferenced loose chunks.
        let mut removed_loose_chunks: usize = 0;
        for leaf_hex in list_hex_entries(fs, CHUNKS_DIR, ".bin") {
            if !reachable_chunks.contains(&leaf_hex) {
                let rel = pool_chunk_rel_path(&leaf_hex);
                if let Ok(raw) = fs.read_file(&rel) {
                    bytes_reclaimed = bytes_reclaimed.saturating_add(raw.len() as u64);
                }
                fs.remove_file(&rel)?;
                removed_loose_chunks = removed_loose_chunks.saturating_add(1);
            }
        }
        if removed_loose_chunks > 0 {
            fs.sync_dir(CHUNKS_DIR)?;
        }

        // Step 5: rewrite `meta/pins.json` LAST.
        if next_pins != existing_pins {
            Self::save_pin_set(fs, &next_pins)?;
        }

        Ok(ChunkPoolGcReport {
            now_epoch_secs,
            active_pins,
            compliance_held_pins,
            expired_holds_retired,
            reachable_manifests: live_roots.len(),
            reachable_chunks: reachable_chunks.len(),
            removed_manifests,
            removed_envelopes,
            removed_packs,
            removed_loose_chunks,
            bytes_reclaimed,
        })
    }

    /// Compute aggregate deduplication, packfile, envelope, and pin statistics.
    pub fn stats<F: CrashFs>(fs: &F) -> Result<ChunkPoolStats, BaoFsError> {
        let manifest_roots = list_hex_entries(fs, MANIFESTS_DIR, ".json");
        let envelope_roots = list_hex_entries(fs, ENVELOPES_DIR, ".envelope.json");
        let mut logical_referenced_chunks: usize = 0;
        let mut logical_referenced_bytes: u64 = 0;
        for root_hex in &manifest_roots {
            let manifest = Self::load_manifest(fs, root_hex)?;
            logical_referenced_chunks =
                logical_referenced_chunks.saturating_add(manifest.chunk_hashes.len());
            logical_referenced_bytes =
                logical_referenced_bytes.saturating_add(manifest.total_bytes);
        }

        let mut unique_chunks = BTreeSet::new();
        let loose_leaves = list_hex_entries(fs, CHUNKS_DIR, ".bin");
        let mut loose_chunk_bytes: u64 = 0;
        for leaf_hex in &loose_leaves {
            let raw = fs.read_file(&pool_chunk_rel_path(leaf_hex))?;
            loose_chunk_bytes = loose_chunk_bytes.saturating_add(raw.len() as u64);
            unique_chunks.insert(leaf_hex.clone());
        }

        let pack_ids = list_hex_entries(fs, PACKFILES_DIR, ".idx.json");
        let mut packed_chunk_count: usize = 0;
        let mut packfile_bytes: u64 = 0;
        let mut packed_payload_bytes: u64 = 0;
        for pack_id in &pack_ids {
            let idx = Self::load_pack_index(fs, pack_id)?;
            packfile_bytes = packfile_bytes.saturating_add(idx.total_pack_bytes);
            for (leaf_hex, entry) in idx.entries {
                packed_chunk_count = packed_chunk_count.saturating_add(1);
                packed_payload_bytes = packed_payload_bytes.saturating_add(u64::from(entry.len));
                unique_chunks.insert(leaf_hex);
            }
        }

        let physical_chunk_bytes = loose_chunk_bytes.saturating_add(packed_payload_bytes);
        let total_unique_chunks = unique_chunks.len();
        let deduplicated_chunks = logical_referenced_chunks.saturating_sub(total_unique_chunks);
        let dedup_ratio_bps = if logical_referenced_bytes > 0 {
            let saved = logical_referenced_bytes.saturating_sub(physical_chunk_bytes);
            let bps = saved
                .saturating_mul(10_000)
                .checked_div(logical_referenced_bytes)
                .unwrap_or(0);
            u32::try_from(bps.min(10_000)).unwrap_or(10_000)
        } else {
            0
        };

        let pin_set = Self::load_pin_set(fs)?;
        let compliance_hold_pin_count = pin_set
            .pins
            .values()
            .filter(|p| p.hold_until_epoch_secs.is_some())
            .count();

        Ok(ChunkPoolStats {
            manifest_count: manifest_roots.len(),
            envelope_count: envelope_roots.len(),
            loose_chunk_count: loose_leaves.len(),
            loose_chunk_bytes,
            packfile_count: pack_ids.len(),
            packed_chunk_count,
            packfile_bytes,
            total_unique_chunks,
            logical_referenced_chunks,
            logical_referenced_bytes,
            physical_chunk_bytes,
            deduplicated_chunks,
            dedup_ratio_bps,
            active_pin_count: pin_set.pins.len(),
            compliance_hold_pin_count,
        })
    }

    /// Assert all crash-recovery invariants on `fs` after a crash at `crash_op`:
    /// 1. Zero orphaned `.idx.json` files referencing a missing or truncated `.baopack`.
    /// 2. Every committed manifest resolves all its chunks and Merkle-verifies bit-for-bit.
    /// 3. Every committed Ciphertext-Bao envelope resolves its backing manifest & chunks.
    /// 4. Every `(root_hex, expected_bytes)` in `must_survive_blobs` is intact and readable.
    /// 5. `meta/pins.json` parses cleanly and retains every required compliance hold.
    pub fn check_invariants<F: CrashFs>(
        fs: &F,
        must_survive_blobs: &[(String, Vec<u8>)],
        must_retain_holds_at: Option<(u64, &[String])>,
    ) -> Result<(), BaoFsError> {
        // 1. Every committed `.idx.json` must have a valid backing `.baopack`.
        for pack_id in list_hex_entries(fs, PACKFILES_DIR, ".idx.json") {
            let _ = Self::verify_packfile(fs, &pack_id)?;
        }

        // 2. Every committed manifest resolves and verifies bit-for-bit.
        for root_hex in list_hex_entries(fs, MANIFESTS_DIR, ".json") {
            let _ = Self::get_verified_blob(fs, &root_hex, DEFAULT_MAX_BLOB_BYTES)?;
        }

        // 3. Every committed envelope resolves its backing ciphertext manifest & chunks.
        for env_root in list_hex_entries(fs, ENVELOPES_DIR, ".envelope.json") {
            let _ =
                Self::verify_ciphertext_envelope_zero_key(fs, &env_root, DEFAULT_MAX_BLOB_BYTES)?;
        }

        // 4. Every required surviving blob matches expected bytes bit-for-bit.
        for (root_hex, expected_bytes) in must_survive_blobs {
            let actual = Self::get_verified_blob(fs, root_hex, DEFAULT_MAX_BLOB_BYTES)?;
            if actual != *expected_bytes {
                return Err(BaoFsError::Io(format!(
                    "required blob {root_hex} content mismatch after crash"
                )));
            }
        }

        // 5. `meta/pins.json` parses cleanly and retains all required holds.
        let pins = Self::load_pin_set(fs)?;
        if let Some((now_epoch_secs, required_roots)) = must_retain_holds_at {
            for root_hex in required_roots {
                let held = pins.pins.values().any(|pin| {
                    pin.bao_root_blake3 == *root_hex && pin.survives_gc_at(now_epoch_secs)
                });
                if !held {
                    return Err(BaoFsError::Io(format!(
                        "required compliance retention for {root_hex} lost at epoch {now_epoch_secs}"
                    )));
                }
            }
        }

        Ok(())
    }

    fn save_pin_set<F: CrashFs>(fs: &mut F, pin_set: &PinSetFile) -> Result<(), BaoFsError> {
        let encoded = serde_json::to_vec(pin_set)
            .map_err(|err| BaoFsError::Io(format!("failed encoding pins.json: {err}")))?;
        if encoded.len() > MAX_METADATA_FILE_BYTES {
            return Err(BaoFsError::SizeExceeded {
                actual: encoded.len() as u64,
                max: MAX_METADATA_FILE_BYTES as u64,
            });
        }
        fs.write_file_atomic(PINS_REL_PATH, &encoded)?;
        fs.sync_dir(META_DIR)
    }

    fn load_pack_index<F: CrashFs>(fs: &F, pack_id: &str) -> Result<BaoPackIndex, BaoFsError> {
        let _ = decode_blake3_hex("pack_id", pack_id)?;
        let raw = fs.read_file(&pool_pack_index_rel_path(pack_id))?;
        if raw.len() > MAX_METADATA_FILE_BYTES {
            return Err(BaoFsError::SizeExceeded {
                actual: raw.len() as u64,
                max: MAX_METADATA_FILE_BYTES as u64,
            });
        }
        let idx: BaoPackIndex = serde_json::from_slice(&raw)
            .map_err(|err| BaoFsError::Io(format!("corrupt pack index {pack_id}: {err}")))?;
        validate_pack_index(&idx, pack_id)?;
        Ok(idx)
    }

    fn load_pack_lookup<F: CrashFs>(
        fs: &F,
    ) -> Result<BTreeMap<String, (String, BaoPackEntry)>, BaoFsError> {
        let mut lookup = BTreeMap::new();
        for pack_id in list_hex_entries(fs, PACKFILES_DIR, ".idx.json") {
            let idx = Self::load_pack_index(fs, &pack_id)?;
            for (leaf_hex, entry) in idx.entries {
                lookup
                    .entry(leaf_hex)
                    .or_insert_with(|| (pack_id.clone(), entry));
            }
        }
        Ok(lookup)
    }

    fn collect_packed_chunk_set<F: CrashFs>(fs: &F) -> Result<BTreeSet<String>, BaoFsError> {
        let mut set = BTreeSet::new();
        for pack_id in list_hex_entries(fs, PACKFILES_DIR, ".idx.json") {
            if !fs.exists(&pool_pack_data_rel_path(&pack_id)) {
                continue;
            }
            let idx = Self::load_pack_index(fs, &pack_id)?;
            for leaf_hex in idx.entries.into_keys() {
                set.insert(leaf_hex);
            }
        }
        Ok(set)
    }

    fn read_verified_chunk_with_lookup<F: CrashFs>(
        fs: &F,
        manifest: &BaoChunkPoolManifest,
        chunk_index: u64,
        pack_lookup: &BTreeMap<String, (String, BaoPackEntry)>,
    ) -> Result<Vec<u8>, BaoFsError> {
        let expected_len = expected_chunk_len(manifest.total_bytes, chunk_index)?;
        let idx_usize = usize::try_from(chunk_index).map_err(|_| {
            BaoFsError::Core(onix_ca_bao_core::BaoCoreError::ChunkIndexOutOfBounds {
                chunk_index,
                total_chunks: expected_chunk_count(manifest.total_bytes),
            })
        })?;
        let expected_leaf = manifest
            .chunk_hashes
            .get(idx_usize)
            .ok_or(BaoFsError::Core(
                onix_ca_bao_core::BaoCoreError::ChunkIndexOutOfBounds {
                    chunk_index,
                    total_chunks: expected_chunk_count(manifest.total_bytes),
                },
            ))?;

        let loose_path = pool_chunk_rel_path(expected_leaf);
        let raw_chunk = if fs.exists(&loose_path) {
            fs.read_file(&loose_path)?
        } else if let Some((pack_id, entry)) = pack_lookup.get(expected_leaf) {
            let chunk_len = usize::try_from(entry.len).map_err(|_| {
                BaoFsError::Io(String::from("packfile entry len exceeds platform usize"))
            })?;
            let chunk =
                fs.read_file_range(&pool_pack_data_rel_path(pack_id), entry.offset, chunk_len)?;
            let actual_raw = blake3_hex(&chunk);
            if !constant_time_eq(actual_raw.as_bytes(), entry.raw_blake3.as_bytes()) {
                return Err(BaoFsError::Io(format!(
                    "packfile {pack_id} chunk {expected_leaf} raw BLAKE3 mismatch"
                )));
            }
            chunk
        } else {
            return Err(BaoFsError::NotFound(format!(
                "chunk {expected_leaf} missing from loose chunks and packfiles"
            )));
        };

        if raw_chunk.len() != expected_len {
            return Err(BaoFsError::Core(
                onix_ca_bao_core::BaoCoreError::ChunkLengthMismatch {
                    chunk_index,
                    expected: expected_len,
                    actual: raw_chunk.len(),
                },
            ));
        }
        let actual_leaf = encode_blake3_hex(&hash_bao_leaf(chunk_index, &raw_chunk));
        if !constant_time_eq(actual_leaf.as_bytes(), expected_leaf.as_bytes()) {
            return Err(BaoFsError::Core(
                onix_ca_bao_core::BaoCoreError::ChunkLeafMismatch {
                    chunk_index,
                    expected: expected_leaf.clone(),
                    actual: actual_leaf,
                },
            ));
        }
        Ok(raw_chunk)
    }
}

/// Compare two [`BaoChunkPoolManifest`] records strictly by `chunk_hashes` (`O(chunks)`).
pub fn diff_manifests_by_chunks(
    manifest_a: &BaoChunkPoolManifest,
    manifest_b: &BaoChunkPoolManifest,
) -> Result<ChunkDiffSummary, BaoFsError> {
    manifest_a.validate()?;
    manifest_b.validate()?;

    let total_chunks_a = u64::try_from(manifest_a.chunk_hashes.len()).unwrap_or(u64::MAX);
    let total_chunks_b = u64::try_from(manifest_b.chunk_hashes.len()).unwrap_or(u64::MAX);

    if manifest_a.bao_root_blake3 == manifest_b.bao_root_blake3
        && manifest_a.total_bytes == manifest_b.total_bytes
        && total_chunks_a == total_chunks_b
    {
        return Ok(ChunkDiffSummary {
            bao_root_a: manifest_a.bao_root_blake3.clone(),
            bao_root_b: manifest_b.bao_root_blake3.clone(),
            identical: true,
            changed_chunk_indices: Vec::new(),
            unchanged_chunks: total_chunks_b,
            removed_chunks: 0,
            total_chunks_a,
            total_chunks_b,
            delta_bytes: 0,
        });
    }

    let mut changed_chunk_indices = Vec::new();
    let mut unchanged_chunks: u64 = 0;
    let mut delta_bytes: u64 = 0;

    for (idx, hash_b) in manifest_b.chunk_hashes.iter().enumerate() {
        if manifest_a.chunk_hashes.get(idx) == Some(hash_b) {
            unchanged_chunks = unchanged_chunks.saturating_add(1);
        } else {
            let chunk_idx = u64::try_from(idx).unwrap_or(u64::MAX);
            changed_chunk_indices.push(chunk_idx);
            let chunk_len = expected_chunk_len(manifest_b.total_bytes, chunk_idx)?;
            delta_bytes = delta_bytes.saturating_add(chunk_len as u64);
        }
    }

    let removed_chunks = total_chunks_a.saturating_sub(total_chunks_b);
    let identical = changed_chunk_indices.is_empty()
        && removed_chunks == 0
        && manifest_a.bao_root_blake3 == manifest_b.bao_root_blake3;

    Ok(ChunkDiffSummary {
        bao_root_a: manifest_a.bao_root_blake3.clone(),
        bao_root_b: manifest_b.bao_root_blake3.clone(),
        identical,
        changed_chunk_indices,
        unchanged_chunks,
        removed_chunks,
        total_chunks_a,
        total_chunks_b,
        delta_bytes,
    })
}

#[cfg(unix)]
static PROCESS_POOL_LOCKS: LazyLock<Mutex<BTreeMap<PathBuf, Weak<Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

#[cfg(unix)]
fn process_pool_lock(root: &Path) -> Arc<Mutex<()>> {
    let key = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut table = PROCESS_POOL_LOCKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    table.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = table.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    let created = Arc::new(Mutex::new(()));
    table.insert(key, Arc::downgrade(&created));
    created
}

/// Adapter mapping verified [`PrivateCaDir`] subdirectories onto [`CrashFs`].
#[cfg(unix)]
struct PrivateDirFs {
    chunks: PrivateCaDir,
    manifests: PrivateCaDir,
    packfiles: PrivateCaDir,
    envelopes: PrivateCaDir,
    meta: PrivateCaDir,
}

#[cfg(unix)]
impl PrivateDirFs {
    fn open_or_ensure(root: &PrivateCaDir, create: bool) -> Result<Self, BaoFsError> {
        let open_sub = |name: &str| -> Result<PrivateCaDir, BaoFsError> {
            if create {
                root.ensure_subdir(name)
            } else {
                PrivateCaDir::open_existing(&root.root().join(name))
            }
        };
        Ok(Self {
            chunks: open_sub(CHUNKS_DIR)?,
            manifests: open_sub(MANIFESTS_DIR)?,
            packfiles: open_sub(PACKFILES_DIR)?,
            envelopes: open_sub(ENVELOPES_DIR)?,
            meta: open_sub(META_DIR)?,
        })
    }

    fn resolve_dir(&self, dir_name: &str) -> Result<&PrivateCaDir, BaoFsError> {
        match dir_name {
            CHUNKS_DIR => Ok(&self.chunks),
            MANIFESTS_DIR => Ok(&self.manifests),
            PACKFILES_DIR => Ok(&self.packfiles),
            ENVELOPES_DIR => Ok(&self.envelopes),
            META_DIR => Ok(&self.meta),
            other => Err(BaoFsError::UnsafePath(format!(
                "unknown chunk pool directory '{other}'"
            ))),
        }
    }

    fn split_rel<'a>(
        &self,
        rel_path: &'a str,
    ) -> Result<(&PrivateCaDir, &'a str, usize), BaoFsError> {
        let (dir_name, file_name) = rel_path.split_once('/').ok_or_else(|| {
            BaoFsError::UnsafePath(format!("expected '<subdir>/<filename>', got '{rel_path}'"))
        })?;
        let max_bytes = match dir_name {
            CHUNKS_DIR => BAO_CHUNK_BYTES,
            PACKFILES_DIR if file_name.ends_with(".baopack") => MAX_PACKFILE_BYTES,
            MANIFESTS_DIR | PACKFILES_DIR | ENVELOPES_DIR | META_DIR => MAX_METADATA_FILE_BYTES,
            _ => MAX_METADATA_FILE_BYTES,
        };
        let dir = self.resolve_dir(dir_name)?;
        Ok((dir, file_name, max_bytes))
    }
}

#[cfg(unix)]
impl CrashFs for PrivateDirFs {
    fn write_file_atomic(&mut self, rel_path: &str, bytes: &[u8]) -> Result<(), BaoFsError> {
        let (dir, name, _) = self.split_rel(rel_path)?;
        dir.write_atomic(name, bytes)
    }

    fn write_file_create_new(&mut self, rel_path: &str, bytes: &[u8]) -> Result<(), BaoFsError> {
        let (dir, name, _) = self.split_rel(rel_path)?;
        dir.write_create_new(name, bytes)
    }

    fn remove_file(&mut self, rel_path: &str) -> Result<(), BaoFsError> {
        let (dir, name, _) = self.split_rel(rel_path)?;
        dir.remove_file(name)
    }

    fn sync_dir(&mut self, rel_dir: &str) -> Result<(), BaoFsError> {
        let dir = self.resolve_dir(rel_dir)?;
        dir.sync()
    }

    fn read_file(&self, rel_path: &str) -> Result<Vec<u8>, BaoFsError> {
        let (dir, name, max_bytes) = self.split_rel(rel_path)?;
        dir.read_bounded(name, max_bytes)
    }

    fn read_file_range(
        &self,
        rel_path: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, BaoFsError> {
        let (dir, name, _) = self.split_rel(rel_path)?;
        dir.read_slice_bounded(name, offset, len)
    }

    fn exists(&self, rel_path: &str) -> bool {
        let Ok((dir, name, _)) = self.split_rel(rel_path) else {
            return false;
        };
        dir.file_exists(name).unwrap_or(false)
    }

    fn list_files(&self, rel_dir: &str) -> Vec<String> {
        let Ok(dir) = self.resolve_dir(rel_dir) else {
            return Vec::new();
        };
        let Ok(entries) = dir.list_entries() else {
            return Vec::new();
        };
        entries
            .into_iter()
            .map(|name| format!("{rel_dir}/{name}"))
            .collect()
    }
}

/// Hardened POSIX owner-only (`0700`/`0600`, `O_NOFOLLOW`, advisory-locked) deduplicated 16 KiB
/// `ca-bao.16k.v1` chunk pool with sealed packfiles, Ciphertext-Bao envelope persistence, and
/// [`AuthoritativeUtcClock`]-witnessed compliance retention GC.
#[cfg(unix)]
#[derive(Debug)]
pub struct BaoChunkPool {
    root: PrivateCaDir,
    process_lock: Arc<Mutex<()>>,
    max_blob_bytes: usize,
}

#[cfg(unix)]
impl BaoChunkPool {
    /// Initialize (idempotently) an owner-only (`0700`) deduplicated [`BaoChunkPool`] at `path`,
    /// creating `chunks/`, `manifests/`, `packfiles/`, `envelopes/`, and `meta/` atomically.
    pub fn init(path: &Path) -> Result<Self, BaoFsError> {
        let root = PrivateCaDir::ensure_root_dir(path)?;
        let process_lock = process_pool_lock(root.root());
        let pool = Self {
            root,
            process_lock,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
        };
        pool.with_locked_fs(true, |fs| {
            if !fs.exists(PINS_REL_PATH) {
                let empty = PinSetFile::default();
                let bytes = serde_json::to_vec(&empty).map_err(|err| {
                    BaoFsError::Io(format!("failed encoding initial pins.json: {err}"))
                })?;
                fs.write_file_atomic(PINS_REL_PATH, &bytes)?;
                fs.sync_dir(META_DIR)?;
            }
            Ok(())
        })?;
        Ok(pool)
    }

    /// Open an existing owner-only (`0700`) [`BaoChunkPool`], failing closed on symlinks or
    /// permissive modes.
    pub fn open(path: &Path) -> Result<Self, BaoFsError> {
        let root = PrivateCaDir::open_existing(path)?;
        let _ = PrivateDirFs::open_or_ensure(&root, false)?;
        let process_lock = process_pool_lock(root.root());
        Ok(Self {
            root,
            process_lock,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
        })
    }

    /// Override the maximum accepted blob byte size (default: [`DEFAULT_MAX_BLOB_BYTES`]).
    #[must_use]
    pub fn with_max_blob_bytes(mut self, max_blob_bytes: usize) -> Self {
        self.max_blob_bytes = max_blob_bytes.min(DEFAULT_MAX_BLOB_BYTES);
        self
    }

    /// Return the verified canonical root path of this chunk pool.
    #[must_use]
    pub fn root(&self) -> &Path {
        self.root.root()
    }

    /// Store `data` deduplicated across loose chunks and sealed packfiles.
    pub fn put_dedup_blob(&self, data: &[u8]) -> Result<DedupPutSummary, BaoFsError> {
        let cap = self.max_blob_bytes;
        self.with_locked_fs(false, |fs| ChunkPoolEngine::put_dedup_blob(fs, data, cap))
    }

    /// Load and cryptographically verify `manifests/<bao_root>.json`.
    pub fn load_manifest(&self, bao_root: &str) -> Result<BaoChunkPoolManifest, BaoFsError> {
        self.with_locked_fs(false, |fs| ChunkPoolEngine::load_manifest(fs, bao_root))
    }

    /// Read and Merkle-verify a single 16 KiB chunk at `(bao_root, chunk_index)`.
    pub fn get_verified_chunk(
        &self,
        bao_root: &str,
        chunk_index: u64,
    ) -> Result<Vec<u8>, BaoFsError> {
        self.with_locked_fs(false, |fs| {
            ChunkPoolEngine::get_verified_chunk(fs, bao_root, chunk_index)
        })
    }

    /// Reassemble and cryptographically verify an entire blob by `bao_root`.
    pub fn get_verified_blob(&self, bao_root: &str) -> Result<Vec<u8>, BaoFsError> {
        let cap = self.max_blob_bytes;
        self.with_locked_fs(false, |fs| {
            ChunkPoolEngine::get_verified_blob(fs, bao_root, cap)
        })
    }

    /// Compute an `O(chunks)` Merkle diff between two committed manifests without reading chunks.
    pub fn diff_manifests(
        &self,
        bao_root_a: &str,
        bao_root_b: &str,
    ) -> Result<ChunkDiffSummary, BaoFsError> {
        self.with_locked_fs(false, |fs| {
            ChunkPoolEngine::diff_manifests(fs, bao_root_a, bao_root_b)
        })
    }

    /// Seal loose `chunks/*.bin` files into a content-addressed `.baopack` + `.idx.json`.
    pub fn pack_loose_chunks(&self) -> Result<PackSummary, BaoFsError> {
        self.with_locked_fs(false, ChunkPoolEngine::pack_loose_chunks)
    }

    /// Cryptographically verify a sealed packfile on disk.
    pub fn verify_packfile(&self, pack_id: &str) -> Result<BaoPackIndex, BaoFsError> {
        self.with_locked_fs(false, |fs| ChunkPoolEngine::verify_packfile(fs, pack_id))
    }

    /// Persist a validated [`CiphertextBaoEnvelope`] and its verified ciphertext chunks.
    pub fn store_ciphertext_envelope(
        &self,
        envelope: &CiphertextBaoEnvelope,
        ciphertext_bytes: &[u8],
    ) -> Result<DedupPutSummary, BaoFsError> {
        let cap = self.max_blob_bytes;
        self.with_locked_fs(false, |fs| {
            ChunkPoolEngine::store_ciphertext_envelope(fs, envelope, ciphertext_bytes, cap)
        })
    }

    /// Load and validate a persisted [`CiphertextBaoEnvelope`].
    pub fn load_ciphertext_envelope(
        &self,
        ciphertext_bao_root: &str,
    ) -> Result<CiphertextBaoEnvelope, BaoFsError> {
        self.with_locked_fs(false, |fs| {
            ChunkPoolEngine::load_ciphertext_envelope(fs, ciphertext_bao_root)
        })
    }

    /// Zero-key seeder/mirror verification of a persisted [`CiphertextBaoEnvelope`] and all chunks.
    pub fn verify_ciphertext_envelope_zero_key(
        &self,
        ciphertext_bao_root: &str,
    ) -> Result<CiphertextBaoEnvelope, BaoFsError> {
        let cap = self.max_blob_bytes;
        self.with_locked_fs(false, |fs| {
            ChunkPoolEngine::verify_ciphertext_envelope_zero_key(fs, ciphertext_bao_root, cap)
        })
    }

    /// Read and Merkle-verify a single 16 KiB ciphertext chunk of `envelope`.
    pub fn read_verified_ciphertext_chunk(
        &self,
        envelope: &CiphertextBaoEnvelope,
        chunk_index: u64,
    ) -> Result<Vec<u8>, BaoFsError> {
        self.with_locked_fs(false, |fs| {
            ChunkPoolEngine::read_verified_ciphertext_chunk(fs, envelope, chunk_index)
        })
    }

    /// Add a compliance-aware retention pin to `meta/pins.json`.
    pub fn pin_blob(&self, pin: CompliancePin) -> Result<(), BaoFsError> {
        self.with_locked_fs(false, |fs| ChunkPoolEngine::pin_blob(fs, pin))
    }

    /// Monotonically strengthen an existing pin's [`RetentionPolicy`].
    pub fn extend_pin_hold(
        &self,
        pin_id: &str,
        incoming: RetentionPolicy,
    ) -> Result<CompliancePin, BaoFsError> {
        self.with_locked_fs(false, |fs| {
            ChunkPoolEngine::extend_pin_hold(fs, pin_id, incoming)
        })
    }

    /// Remove `pin_id` evaluated against a sealed [`AuthoritativeUtcClock`] witness.
    pub fn unpin_blob_with_clock(
        &self,
        pin_id: &str,
        clock: &AuthoritativeUtcClock,
    ) -> Result<CompliancePin, BaoFsError> {
        self.with_locked_fs(false, |fs| {
            ChunkPoolEngine::unpin_blob(fs, pin_id, clock.as_epoch_secs())
        })
    }

    /// Remove `pin_id` evaluated against the authoritative host wall clock.
    pub fn unpin_blob_now(&self, pin_id: &str) -> Result<CompliancePin, BaoFsError> {
        let clock = AuthoritativeUtcClock::now()?;
        self.unpin_blob_with_clock(pin_id, &clock)
    }

    /// List all persisted [`CompliancePin`] records in deterministic sorted order.
    pub fn list_pins(&self) -> Result<BTreeMap<String, CompliancePin>, BaoFsError> {
        self.with_locked_fs(false, |fs| Ok(ChunkPoolEngine::load_pin_set(fs)?.pins))
    }

    /// Execute fail-closed compliance-aware mark-and-sweep GC evaluated against a sealed
    /// [`AuthoritativeUtcClock`] witness (preventing forged timestamps).
    pub fn gc_unpinned_chunks(
        &self,
        clock: &AuthoritativeUtcClock,
    ) -> Result<ChunkPoolGcReport, BaoFsError> {
        self.with_locked_fs(false, |fs| {
            ChunkPoolEngine::gc_unpinned_chunks(fs, clock.as_epoch_secs())
        })
    }

    /// Execute fail-closed GC against the authoritative host wall clock ([`AuthoritativeUtcClock::now`]).
    pub fn gc_unpinned_chunks_now(&self) -> Result<ChunkPoolGcReport, BaoFsError> {
        let clock = AuthoritativeUtcClock::now()?;
        self.gc_unpinned_chunks(&clock)
    }

    /// Compute aggregate deduplication, packfile, envelope, and pin statistics.
    pub fn stats(&self) -> Result<ChunkPoolStats, BaoFsError> {
        self.with_locked_fs(false, |fs| ChunkPoolEngine::stats(fs))
    }

    fn with_locked_fs<T, F>(&self, create_subdirs: bool, op: F) -> Result<T, BaoFsError>
    where
        F: FnOnce(&mut PrivateDirFs) -> Result<T, BaoFsError>,
    {
        let _proc_guard = self
            .process_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _file_lock = self.root.lock_exclusive(POOL_LOCK_FILE)?;
        let mut fs = PrivateDirFs::open_or_ensure(&self.root, create_subdirs)?;
        op(&mut fs)
    }
}

fn validate_identifier(field: &'static str, value: &str) -> Result<(), BaoFsError> {
    if value.is_empty()
        || value.len() > MAX_IDENTIFIER_LEN
        || value.trim() != value
        || value.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Err(BaoFsError::UnsafePath(format!(
            "{field} must be 1..={MAX_IDENTIFIER_LEN} trimmed non-control characters"
        )));
    }
    Ok(())
}

fn validate_reason(reason: &str) -> Result<(), BaoFsError> {
    if reason.trim().is_empty()
        || reason.len() > MAX_REASON_LEN
        || reason.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Err(BaoFsError::UnsafePath(format!(
            "reason must be non-empty <= {MAX_REASON_LEN} bytes without control characters"
        )));
    }
    Ok(())
}

fn expected_ciphertext_chunk_count(total_plaintext_bytes: u64) -> Result<u64, BaoFsError> {
    if total_plaintext_bytes == 0 {
        return Ok(1);
    }
    let pt_chunk = u64::try_from(CIPHERTEXT_PLAINTEXT_CHUNK_BYTES).unwrap_or(u64::MAX);
    Ok(total_plaintext_bytes.div_ceil(pt_chunk))
}

fn expected_ciphertext_total_bytes(
    total_plaintext_bytes: u64,
    total_chunks: u64,
) -> Result<u64, BaoFsError> {
    let tag_bytes = u64::try_from(CIPHERTEXT_TAG_BYTES).unwrap_or(16);
    let overhead = total_chunks
        .checked_mul(tag_bytes)
        .ok_or_else(|| BaoFsError::Io(String::from("ciphertext AEAD tag overhead overflow")))?;
    total_plaintext_bytes
        .checked_add(overhead)
        .ok_or_else(|| BaoFsError::Io(String::from("ciphertext total byte length overflow")))
}

fn validate_pack_index(index: &BaoPackIndex, expected_pack_id: &str) -> Result<(), BaoFsError> {
    if index.schema != PACKFILE_INDEX_SCHEMA_V1 {
        return Err(BaoFsError::Io(format!(
            "pack index schema mismatch: expected {PACKFILE_INDEX_SCHEMA_V1}, got {}",
            index.schema
        )));
    }
    let _ = decode_blake3_hex("pack_id", &index.pack_id)?;
    let _ = decode_blake3_hex("packfile_blake3", &index.packfile_blake3)?;
    if index.pack_id != expected_pack_id || index.packfile_blake3 != expected_pack_id {
        return Err(BaoFsError::Io(format!(
            "pack index id/digest mismatch for {expected_pack_id}"
        )));
    }
    let header_len = u64::try_from(PACKFILE_MAGIC.len()).unwrap_or(8);
    if index.total_pack_bytes < header_len || index.total_pack_bytes > MAX_PACKFILE_BYTES as u64 {
        return Err(BaoFsError::SizeExceeded {
            actual: index.total_pack_bytes,
            max: MAX_PACKFILE_BYTES as u64,
        });
    }
    if index.entries.len() > MAX_CHUNKS_PER_PACKFILE {
        return Err(BaoFsError::SizeExceeded {
            actual: index.entries.len() as u64,
            max: MAX_CHUNKS_PER_PACKFILE as u64,
        });
    }
    let expected_count = u64::try_from(index.entries.len()).unwrap_or(u64::MAX);
    if index.chunk_count != expected_count {
        return Err(BaoFsError::Io(format!(
            "pack index chunk_count {} != entries.len() {expected_count}",
            index.chunk_count
        )));
    }
    for (leaf_hex, entry) in &index.entries {
        let _ = decode_blake3_hex("pack.entry.leaf", leaf_hex)?;
        let _ = decode_blake3_hex("pack.entry.raw_blake3", &entry.raw_blake3)?;
        if entry.len == 0 || u64::from(entry.len) > BAO_CHUNK_BYTES_U64 {
            return Err(BaoFsError::Io(format!(
                "pack index entry {leaf_hex} has invalid length {}",
                entry.len
            )));
        }
        let end = entry
            .offset
            .checked_add(u64::from(entry.len))
            .ok_or_else(|| BaoFsError::Io(String::from("pack index entry offset overflow")))?;
        if entry.offset < header_len || end > index.total_pack_bytes {
            return Err(BaoFsError::Io(format!(
                "pack index entry {leaf_hex} range [{}, {end}) exceeds packfile size {}",
                entry.offset, index.total_pack_bytes
            )));
        }
    }
    Ok(())
}

fn list_hex_entries<F: CrashFs>(fs: &F, dir: &str, suffix: &str) -> Vec<String> {
    let prefix = format!("{dir}/");
    let mut out = Vec::new();
    for rel in fs.list_files(dir) {
        let Some(name) = rel.strip_prefix(&prefix) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let Some(stem) = name.strip_suffix(suffix) else {
            continue;
        };
        if is_canonical_blake3_hex(stem) && fs.exists(&rel) {
            out.push(stem.to_owned());
        }
    }
    out.sort();
    out
}

fn pool_chunk_rel_path(leaf_hex: &str) -> String {
    format!("{CHUNKS_DIR}/{leaf_hex}.bin")
}

fn pool_manifest_rel_path(root_hex: &str) -> String {
    format!("{MANIFESTS_DIR}/{root_hex}.json")
}

fn pool_envelope_rel_path(root_hex: &str) -> String {
    format!("{ENVELOPES_DIR}/{root_hex}.envelope.json")
}

fn pool_pack_data_rel_path(pack_id: &str) -> String {
    format!("{PACKFILES_DIR}/{pack_id}.baopack")
}

fn pool_pack_index_rel_path(pack_id: &str) -> String {
    format!("{PACKFILES_DIR}/{pack_id}.idx.json")
}
