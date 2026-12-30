#![forbid(unsafe_code)]

//! Host-side `std` security primitives for `ca-bao.16k.v1` stores:
//!
//! - [`clock::AuthoritativeUtcClock`]: sealed host UTC wall-clock witness bounded by
//!   [`onix_ca_bao_core::MAX_SANE_UNIX_EPOCH_SECS`].
//! - [`csprng::generate_envelope_salt`]: OS CSPRNG 256-bit [`onix_ca_bao_core::EnvelopeSalt`]
//!   generation via `getrandom`.
//! - [`path`]: clean absolute path, plain filename, and ancestor non-symlink hygiene checks.
//! - [`private_dir`] (`cfg(unix)`): hardened `0700` private directory handle, `setgid`-safe atomic
//!   directory staging, CSPRNG atomic / create-new writes, bounded `0600` reads, and exclusive
//!   advisory lockfile guards.
//! - [`crash_vfs`]: deterministic syscall-level fault-injecting virtual filesystem
//!   ([`FaultInjectingFs`]), exhaustive crash-point verifier ([`verify_crash_points`]), and
//!   [`CrashCheckedCaPool`] reference model.

pub mod clock;
pub mod crash_vfs;
pub mod csprng;
pub mod error;
pub mod path;
#[cfg(unix)]
pub mod private_dir;

pub use clock::AuthoritativeUtcClock;
pub use crash_vfs::{
    verify_crash_points, CrashCheckedCaPool, CrashFs, CrashVerificationReport, FaultInjectingFs,
    GcSummary, PackIndex, PackIndexEntry, PinTable, PoolManifest,
};
pub use csprng::generate_envelope_salt;
pub use error::BaoFsError;
pub use onix_ca_bao_core;
pub use path::{check_ancestors_no_symlinks, is_clean_absolute_path, validate_plain_filename};
#[cfg(unix)]
pub use private_dir::{PrivateCaDir, PrivateLockGuard};
