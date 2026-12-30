//! Sealed host UTC wall-clock witness preventing caller-forged GC/hold-expiry timestamps.

use std::time::{SystemTime, UNIX_EPOCH};

use onix_ca_bao_core::MAX_SANE_UNIX_EPOCH_SECS;

use crate::error::BaoFsError;

/// Sealed host-clock witness certifying that a UNIX epoch timestamp (in seconds) came from
/// the authoritative host wall clock and passed the [`MAX_SANE_UNIX_EPOCH_SECS`] sanity guard.
///
/// The inner `u64` field is private and this type intentionally does **not** implement
/// `serde::Deserialize`, `From<u64>`, or `Default`. Outside of `test` or `feature = "test-clock"`
/// builds, callers can only obtain an instance through [`AuthoritativeUtcClock::now`], making it
/// impossible at compile time to deserialize or forge `u64::MAX` to bypass timed retention holds.
///
/// ```
/// use onix_ca_bao_fs::AuthoritativeUtcClock;
///
/// let clock = AuthoritativeUtcClock::now().expect("host clock within sane UTC range");
/// assert!(clock.as_epoch_secs() > 0);
/// ```
///
/// Direct tuple construction fails to compile:
///
/// ```compile_fail
/// use onix_ca_bao_fs::AuthoritativeUtcClock;
///
/// let _forged = AuthoritativeUtcClock(u64::MAX);
/// ```
///
/// Deserializing from untrusted JSON fails to compile:
///
/// ```compile_fail
/// use onix_ca_bao_fs::AuthoritativeUtcClock;
///
/// let _forged: AuthoritativeUtcClock = serde_json::from_str("1700000000").unwrap();
/// ```
///
/// `From<u64>` fails to compile:
///
/// ```compile_fail
/// use onix_ca_bao_fs::AuthoritativeUtcClock;
///
/// let _forged = AuthoritativeUtcClock::from(u64::MAX);
/// ```
///
/// `Default` fails to compile:
///
/// ```compile_fail
/// use onix_ca_bao_fs::AuthoritativeUtcClock;
///
/// let _forged = AuthoritativeUtcClock::default();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuthoritativeUtcClock(u64);

impl AuthoritativeUtcClock {
    /// Sample the authoritative host UTC wall clock in UNIX epoch seconds.
    ///
    /// Fails closed if the host clock precedes `UNIX_EPOCH` or exceeds
    /// [`MAX_SANE_UNIX_EPOCH_SECS`].
    pub fn now() -> Result<Self, BaoFsError> {
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| BaoFsError::ClockBeforeUnixEpoch)?;
        let secs = duration.as_secs();
        if secs > MAX_SANE_UNIX_EPOCH_SECS {
            return Err(BaoFsError::ClockOutOfRange {
                epoch_secs: secs,
                max_epoch_secs: MAX_SANE_UNIX_EPOCH_SECS,
            });
        }
        Ok(Self(secs))
    }

    /// Construct a deterministic UTC clock witness strictly for tests and
    /// `feature = "test-clock"` builds (never compiled into production binaries).
    ///
    /// Still enforces `epoch_secs <= MAX_SANE_UNIX_EPOCH_SECS`.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn from_test_epoch_secs(epoch_secs: u64) -> Result<Self, BaoFsError> {
        if epoch_secs > MAX_SANE_UNIX_EPOCH_SECS {
            return Err(BaoFsError::ClockOutOfRange {
                epoch_secs,
                max_epoch_secs: MAX_SANE_UNIX_EPOCH_SECS,
            });
        }
        Ok(Self(epoch_secs))
    }

    /// Return the witnessed UNIX epoch timestamp in seconds (`<= MAX_SANE_UNIX_EPOCH_SECS`).
    #[must_use]
    pub const fn as_epoch_secs(self) -> u64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clock_enforces_max_sane_epoch_secs() {
        let ok = AuthoritativeUtcClock::from_test_epoch_secs(MAX_SANE_UNIX_EPOCH_SECS)
            .expect("boundary epoch accepted");
        assert_eq!(ok.as_epoch_secs(), MAX_SANE_UNIX_EPOCH_SECS);

        let err = AuthoritativeUtcClock::from_test_epoch_secs(MAX_SANE_UNIX_EPOCH_SECS + 1);
        assert_eq!(
            err,
            Err(BaoFsError::ClockOutOfRange {
                epoch_secs: MAX_SANE_UNIX_EPOCH_SECS + 1,
                max_epoch_secs: MAX_SANE_UNIX_EPOCH_SECS,
            })
        );
    }
}
