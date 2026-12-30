//! Pure monotonic retention join-semilattice separating indefinite pins from
//! time-bounded compliance holds.
//!
//! Algebraic properties guaranteed for all policies `a, b, c` and all timestamps `t`:
//! - Commutativity: `a.merge_monotonic(b) == b.merge_monotonic(a)`
//! - Associativity: `a.merge_monotonic(b).merge_monotonic(c) == a.merge_monotonic(b.merge_monotonic(c))`
//! - Idempotence: `a.merge_monotonic(a) == a`
//! - Monotonicity:
//!   - `a.merge_monotonic(b).has_active_hold_at(t) == (a.has_active_hold_at(t) || b.has_active_hold_at(t))`
//!   - `a.merge_monotonic(b).survives_gc_at(t) == (a.survives_gc_at(t) || b.survives_gc_at(t))`
//!   - `a.merge_monotonic(b).can_unpin_at(t) == (a.can_unpin_at(t) && b.can_unpin_at(t))`

use serde::{Deserialize, Serialize};

use crate::error::BaoCoreError;

/// Maximum valid UNIX epoch seconds accepted by retention policy and clock guards
/// (`3000-01-01T00:00:00Z`), failing closed on millisecond timestamps and `u64::MAX`.
pub const MAX_SANE_UNIX_EPOCH_SECS: u64 = 32_503_680_000;

/// Validate that a UNIX epoch seconds timestamp does not exceed [`MAX_SANE_UNIX_EPOCH_SECS`].
pub fn validate_epoch_secs(field: &'static str, epoch_secs: u64) -> Result<(), BaoCoreError> {
    if epoch_secs > MAX_SANE_UNIX_EPOCH_SECS {
        return Err(BaoCoreError::TimestampOutOfRange {
            field,
            epoch_secs,
            max_epoch_secs: MAX_SANE_UNIX_EPOCH_SECS,
        });
    }
    Ok(())
}

/// Orthogonal retention policy separating indefinite pins from time-bounded holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionPolicy {
    /// When `true`, the root survives GC indefinitely even after any timed hold expires.
    pub indefinite: bool,
    /// Optional immutable retention hold deadline (UNIX epoch seconds).
    /// While `hold_until_epoch_secs > Some(now)`, neither manual unpin nor GC may remove the root.
    pub hold_until_epoch_secs: Option<u64>,
}

impl RetentionPolicy {
    /// Construct an indefinite-only retention policy with no timed compliance hold.
    #[must_use]
    pub const fn indefinite_only() -> Self {
        Self {
            indefinite: true,
            hold_until_epoch_secs: None,
        }
    }

    /// Construct a validated time-bounded hold policy expiring at `until_epoch_secs`.
    pub fn timed_hold(until_epoch_secs: u64) -> Result<Self, BaoCoreError> {
        validate_epoch_secs("hold_until_epoch_secs", until_epoch_secs)?;
        Ok(Self {
            indefinite: false,
            hold_until_epoch_secs: Some(until_epoch_secs),
        })
    }

    /// Validate that this policy is non-vacuous and that any hold deadline is within
    /// [`MAX_SANE_UNIX_EPOCH_SECS`].
    pub fn validate(&self) -> Result<(), BaoCoreError> {
        if !self.indefinite && self.hold_until_epoch_secs.is_none() {
            return Err(BaoCoreError::VacuousRetentionPolicy);
        }
        if let Some(until) = self.hold_until_epoch_secs {
            validate_epoch_secs("hold_until_epoch_secs", until)?;
        }
        Ok(())
    }

    /// Join two retention policies monotonically: preserves `indefinite` once set and never
    /// shortens `hold_until_epoch_secs`.
    #[must_use]
    pub const fn merge_monotonic(self, other: Self) -> Self {
        let hold_until_epoch_secs = match (self.hold_until_epoch_secs, other.hold_until_epoch_secs)
        {
            (Some(a), Some(b)) => Some(if a >= b { a } else { b }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        Self {
            indefinite: self.indefinite || other.indefinite,
            hold_until_epoch_secs,
        }
    }

    /// Return `true` iff a timed compliance hold is strictly active at `now_epoch_secs`
    /// (`hold_until_epoch_secs > Some(now_epoch_secs)`).
    #[must_use]
    pub const fn has_active_hold_at(&self, now_epoch_secs: u64) -> bool {
        match self.hold_until_epoch_secs {
            Some(until) => until > now_epoch_secs,
            None => false,
        }
    }

    /// Return `true` iff manual unpinning is permitted at `now_epoch_secs`
    /// (i.e., no timed compliance hold is active).
    #[must_use]
    pub const fn can_unpin_at(&self, now_epoch_secs: u64) -> bool {
        !self.has_active_hold_at(now_epoch_secs)
    }

    /// Return `true` iff the pinned root MUST survive GC at `now_epoch_secs`.
    #[must_use]
    pub const fn survives_gc_at(&self, now_epoch_secs: u64) -> bool {
        self.indefinite || self.has_active_hold_at(now_epoch_secs)
    }

    /// Expire any elapsed timed hold at `now_epoch_secs`:
    /// - If a timed hold is still active (`until > now_epoch_secs`), returns `Some(*self)`.
    /// - Otherwise clears `hold_until_epoch_secs` to `None`, returning `Some(indefinite_only)`
    ///   when `self.indefinite` is `true`, and `None` when `!self.indefinite`.
    #[must_use]
    pub const fn expire_hold_at(&self, now_epoch_secs: u64) -> Option<Self> {
        if self.has_active_hold_at(now_epoch_secs) {
            Some(*self)
        } else if self.indefinite {
            Some(Self::indefinite_only())
        } else {
            None
        }
    }
}

/// Wire-compatible legacy migration DTO for [`RetentionPolicy`].
///
/// Legacy records omitted `indefinite`, encoding indefinite pins as
/// `{ hold_until_epoch_secs: null }` and timed holds as `{ hold_until_epoch_secs: <u64> }`.
/// When `indefinite` is `None`, it defaults to `hold_until_epoch_secs.is_none()`.
/// Explicit `Some(false)` is preserved verbatim so a vacuous
/// `{ indefinite: false, hold_until_epoch_secs: null }` fails closed on validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireRetentionPolicy {
    /// Optional indefinite retention flag (`None` triggers legacy inference).
    #[serde(default)]
    pub indefinite: Option<bool>,
    /// Optional timed hold deadline in UNIX epoch seconds.
    #[serde(default)]
    pub hold_until_epoch_secs: Option<u64>,
}

impl WireRetentionPolicy {
    /// Migrate this wire representation into a validated [`RetentionPolicy`], failing closed on
    /// vacuous `{ indefinite: Some(false), hold_until_epoch_secs: None }` or out-of-range deadlines.
    pub fn into_retention_policy(self) -> Result<RetentionPolicy, BaoCoreError> {
        let indefinite = self
            .indefinite
            .unwrap_or_else(|| self.hold_until_epoch_secs.is_none());
        let policy = RetentionPolicy {
            indefinite,
            hold_until_epoch_secs: self.hold_until_epoch_secs,
        };
        policy.validate()?;
        Ok(policy)
    }
}

impl TryFrom<WireRetentionPolicy> for RetentionPolicy {
    type Error = BaoCoreError;

    fn try_from(wire: WireRetentionPolicy) -> Result<Self, Self::Error> {
        wire.into_retention_policy()
    }
}

impl From<RetentionPolicy> for WireRetentionPolicy {
    fn from(policy: RetentionPolicy) -> Self {
        Self {
            indefinite: Some(policy.indefinite),
            hold_until_epoch_secs: policy.hold_until_epoch_secs,
        }
    }
}
