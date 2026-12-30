//! OS CSPRNG [`EnvelopeSalt`] generation backed by `getrandom`.

use onix_ca_bao_core::{BaoCoreError, EnvelopeSalt};

use crate::error::BaoFsError;

/// Generate a fresh 256-bit [`EnvelopeSalt`] from the OS CSPRNG (`getrandom::fill`).
pub fn generate_envelope_salt() -> Result<EnvelopeSalt, BaoFsError> {
    EnvelopeSalt::generate_csprng().map_err(|err| match err {
        BaoCoreError::CsprngUnavailable(reason) => BaoFsError::CsprngUnavailable(reason),
        other => BaoFsError::Core(other),
    })
}
