#![forbid(unsafe_code)]

//! Host-side `std` security primitives for `ca-bao.16k.v1` stores:
//!
//! - [`clock::AuthoritativeUtcClock`]: sealed host UTC wall-clock witness bounded by
//!   [`onix_ca_bao_core::MAX_SANE_UNIX_EPOCH_SECS`].
//! - [`csprng::generate_envelope_salt`]: OS CSPRNG 256-bit [`onix_ca_bao_core::EnvelopeSalt`]
//!   generation via `getrandom`.
//! - [`path`]: clean absolute path, plain filename, and ancestor non-symlink hygiene checks.

pub mod clock;
pub mod csprng;
pub mod error;
pub mod path;

pub use clock::AuthoritativeUtcClock;
pub use csprng::generate_envelope_salt;
pub use error::BaoFsError;
pub use onix_ca_bao_core;
pub use path::{check_ancestors_no_symlinks, is_clean_absolute_path, validate_plain_filename};
