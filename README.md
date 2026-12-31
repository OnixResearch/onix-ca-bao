# `onix-ca-bao`

Canonical shared Rust workspace for the `ca-bao.16k.v1` content-addressed Merkle format and supporting cryptographic, retention, URI, and host-clock primitives.

## Crates

- **`onix-ca-bao-core`** (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, WASM-safe):
  - `merkle`: 16 KiB `ca-bao.16k.v1` leaf/parent/root hashing, promote-unpaired binary Merkle reduction, and `O(log N)` inclusion proof generation and verification.
  - `aspen_fabric`: pure `#![no_std]` Aspen + Iroh security kernel — validated `Blake3Hex` & `IrohEndpointIdHex` peer pinning (`IrohPeerPinPolicy`, `IrohPeerPinWitness`), chunked BLAKE3 blob manifests (`IrohBlobChunk`, `IrohBlobManifest`, `VerifiedBlobManifest`), keyed-BLAKE3 authenticated zero-retention PII purge receipts (`PiiPurgeEntry`, `PiiPurgeReceipt`, `RetentionPurgeWitness`), single-tag Macaroon UCAN capability chains (`AspenActionScope`, `ReplaceAllRequirement`, `AspenRootGrantSpec`, `AspenAttenuationSpec`, `AspenCapabilityGrant`, `AspenCapabilityChain`, `CapabilityVerifyOptions`, `AspenCapabilityWitness`, `encode_capability_header`, `decode_capability_header`), and content-addressed Prolly world commits with `O(Delta)` structural diff (`ProllyBucket`, `ProllyWorldCommit`, `ProllyWorldDiff`, `diff_world_commits`, `try_diff_world_commits`).
  - `bao_range`: overflow-checked byte-range -> 16 KiB chunk-index planner (`ByteRange`, `ChunkSpan`, `plan_chunk_range`, `plan_chunk_ranges`), Polars-free `ParquetFooterWindow` geometry, and verified chunk-slice assembly (`assemble_verified_range_from_leaf_hexes`, `assemble_verified_range_with_proofs`, `verify_and_extract_parquet_footer_envelope`).
  - `bitset`: bounded `BaoChunkBitset` (`MAX_BAO_BITSET_CHUNKS = 16_777_216`) with `O(1)` fail-closed validation against `u64::MAX` and non-canonical padding.
  - `retention`: orthogonal `RetentionPolicy` join-semilattice (`indefinite` pins + time-bounded holds) and `WireRetentionPolicy` legacy migration.
  - `envelope`: sealed `EnvelopeSalt`, `ZeroizingSubkey`, keyed BLAKE3 length-prefixed subkey derivation, length-prefixed AAD construction, and 96-bit / 192-bit nonce derivation.
  - `uri`: canonical `ca://<64-lowercase-hex>` parser with Unicode whitespace, control (`Cc`), Combining Grapheme Joiner (`U+034F`), and format (`Cf`) smuggling rejection.
  - `bounded`: compile-time bounded `BoundedStr<MAX>`, `BoundedVec<T, MAX>`, and `BoundedBTreeMap<K, V, MAX>` with pre-allocation streaming `serde::Deserialize` OOM guards.
- **`onix-ca-bao-fs`** (`std`, `#![forbid(unsafe_code)]`):
  - `clock`: sealed `AuthoritativeUtcClock` host wall-clock witness bounded by `MAX_SANE_UNIX_EPOCH_SECS`.
  - `csprng`: OS CSPRNG `EnvelopeSalt` generation via `getrandom`.
  - `path`: clean absolute path, plain filename, and ancestor non-symlink verification helpers.
  - `private_dir` (`cfg(unix)`): hardened `0700` `PrivateCaDir` with `setgid`-safe atomic staging, CSPRNG `0600` atomic/create-new writes, bounded `0600` reads/slices, TOCTOU-checked directory listing, and `PrivateLockGuard`.
  - `crash_vfs`: deterministic syscall-level `FaultInjectingFs` crash-point model checker (`verify_crash_points`) and `CrashCheckedCaPool` reference model.
  - `chunk_pool`: deduplicated 16 KiB `ca-bao.16k.v1` chunk pool (`BaoChunkPool`, `ChunkPoolEngine`), sealed append-only `.baopack` archives, Ciphertext-Bao envelope persistence (`CiphertextBaoEnvelope`), and monotonic compliance-retention pin + fail-closed GC (`CompliancePin`, `WireRetentionPolicy`, `gc_unpinned_chunks`).
  - `handoff`: zero-copy `ca_bao` handoff staging & verification (`CaBaoBlobRef`, `CaBaoHandoffManifest`, `CA_BAO_MANIFEST_MAX_BYTES`, `stage_ca_bao_payload`, `resolve_ca_bao_payload_bytes`, `verify_ca_bao_manifest_and_bytes`, plus `_with_schema` variants) built on `PrivateCaDir` (`0700`/`0600`, `O_NOFOLLOW`, bounded reads), alongside zero-`unsafe` Linux `memfd_sealed` helpers (`validate_memfd_sealed_path_syntax`, `create_sealed_memfd_with_bytes`, `verify_sealed_memfd_fd`, `read_verified_sealed_memfd_path`) with non-Linux fail-closed stubs.
  - `sandboxed_parquet`: bounded length-prefixed Parquet sandbox IPC framing (`write_request_frame`, `read_request_frame`, `write_response_frame`, `read_response_frame`), wire DTOs (`ParquetFooterSummary`, `SandboxedParquetLimits`, `SandboxRequestMode`, `SandboxSelfTestMode`, `SandboxRequestHeader`, `SandboxWorkerErrorKind`, `SandboxResponse`), and hardened OS-isolated subprocess runner (`SandboxedParquetRunner` with `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `RLIMIT_CORE=0`, `env_clear()`, bounded pipes, wall-clock timeout, and child reaping).
- **`fuzz/`**: standalone `cargo-fuzz` (`libfuzzer-sys`) coverage-guided fuzz targets (`fuzz_merkle_proof`, `fuzz_chunk_bitset`, `fuzz_bounded_serde`, `fuzz_ca_uri_retention`) runnable via `./scripts/run-fuzz.sh`.

## Verification

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --doc
```
