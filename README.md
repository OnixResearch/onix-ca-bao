# `onix-ca-bao`

Canonical shared Rust workspace for the `ca-bao.16k.v1` content-addressed Merkle format and supporting cryptographic, retention, URI, and host-clock primitives.

## Crates

- **`onix-ca-bao-core`** (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, WASM-safe):
  - `merkle`: 16 KiB `ca-bao.16k.v1` leaf/parent/root hashing, promote-unpaired binary Merkle reduction, and `O(log N)` inclusion proof generation and verification.
  - `bitset`: bounded `BaoChunkBitset` (`MAX_BAO_BITSET_CHUNKS = 16_777_216`) with `O(1)` fail-closed validation against `u64::MAX` and non-canonical padding.
  - `retention`: orthogonal `RetentionPolicy` join-semilattice (`indefinite` pins + time-bounded holds) and `WireRetentionPolicy` legacy migration.
  - `envelope`: sealed `EnvelopeSalt`, `ZeroizingSubkey`, keyed BLAKE3 length-prefixed subkey derivation, length-prefixed AAD construction, and 96-bit / 192-bit nonce derivation.
  - `uri`: canonical `ca://<64-lowercase-hex>` parser with Unicode whitespace, control (`Cc`), and format (`Cf`) smuggling rejection.
- **`onix-ca-bao-fs`** (`std`, `#![forbid(unsafe_code)]`):
  - `clock`: sealed `AuthoritativeUtcClock` host wall-clock witness bounded by `MAX_SANE_UNIX_EPOCH_SECS`.
  - `csprng`: OS CSPRNG `EnvelopeSalt` generation via `getrandom`.
  - `path`: clean absolute path, plain filename, and ancestor non-symlink verification helpers.

## Verification

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --doc
```
