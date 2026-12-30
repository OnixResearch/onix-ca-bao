# `onix-ca-bao`

Canonical shared Rust workspace for the `ca-bao.16k.v1` content-addressed Merkle format and supporting cryptographic, retention, URI, and host-clock primitives.

## Crates

- **`onix-ca-bao-core`** (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, WASM-safe):
  - `merkle`: 16 KiB `ca-bao.16k.v1` leaf/parent/root hashing, promote-unpaired binary Merkle reduction, and `O(log N)` inclusion proof generation and verification.
  - `bitset`: bounded `BaoChunkBitset` (`MAX_BAO_BITSET_CHUNKS = 16_777_216`) with `O(1)` fail-closed validation against `u64::MAX` and non-canonical padding.
  - `retention`: orthogonal `RetentionPolicy` join-semilattice (`indefinite` pins + time-bounded holds) and `WireRetentionPolicy` legacy migration.
  - `envelope`: sealed `EnvelopeSalt`, `ZeroizingSubkey`, keyed BLAKE3 length-prefixed subkey derivation, length-prefixed AAD construction, and 96-bit / 192-bit nonce derivation.
  - `uri`: canonical `ca://<64-lowercase-hex>` parser with Unicode whitespace, control (`Cc`), Combining Grapheme Joiner (`U+034F`), and format (`Cf`) smuggling rejection.
  - `bounded`: compile-time bounded `BoundedStr<MAX>`, `BoundedVec<T, MAX>`, and `BoundedBTreeMap<K, V, MAX>` with pre-allocation streaming `serde::Deserialize` OOM guards.
- **`onix-ca-bao-fs`** (`std`, `#![forbid(unsafe_code)]`):
  - `clock`: sealed `AuthoritativeUtcClock` host wall-clock witness bounded by `MAX_SANE_UNIX_EPOCH_SECS`.
  - `csprng`: OS CSPRNG `EnvelopeSalt` generation via `getrandom`.
  - `path`: clean absolute path, plain filename, and ancestor non-symlink verification helpers.
  - `private_dir` (`cfg(unix)`): hardened `0700` `PrivateCaDir` with `setgid`-safe atomic staging, CSPRNG `0600` atomic/create-new writes, bounded `0600` reads, and `PrivateLockGuard`.
  - `crash_vfs`: deterministic syscall-level `FaultInjectingFs` crash-point model checker (`verify_crash_points`) and `CrashCheckedCaPool` reference model.
- **`fuzz/`**: standalone `cargo-fuzz` (`libfuzzer-sys`) coverage-guided fuzz targets (`fuzz_merkle_proof`, `fuzz_chunk_bitset`, `fuzz_bounded_serde`, `fuzz_ca_uri_retention`) runnable via `./scripts/run-fuzz.sh`.

## Verification

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --doc
```
