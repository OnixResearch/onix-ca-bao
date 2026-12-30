//! Compile-time bounded `alloc` containers with pre-allocation streaming `serde::Deserialize`
//! guards against untrusted payload OOM amplification.
//!
//! Each container keeps its backing collection private so callers cannot construct an
//! oversized instance bypassing the `const` bound:
//!
//! - [`BoundedStr<MAX_BYTES>`]: UTF-8 string bounded to at most `MAX_BYTES` bytes.
//! - [`BoundedVec<T, MAX_LEN>`]: vector bounded to at most `MAX_LEN` elements, with
//!   streaming `SeqAccess` deserialization that caps initial pre-allocation and aborts before
//!   deserializing element `MAX_LEN + 1`.
//! - [`BoundedBTreeMap<K, V, MAX_LEN>`]: ordered map bounded to at most `MAX_LEN` entries,
//!   rejecting oversized `size_hint` and aborting before deserializing entry `MAX_LEN + 1`.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::fmt;
use core::marker::PhantomData;
use core::ops::Deref;

use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};

use crate::error::BaoCoreError;

/// Upper bound on initial `Vec::with_capacity` pre-allocation during streaming deserialization,
/// preventing hostile `size_hint()` values from causing immediate heap spikes even when
/// `MAX_LEN` is large.
pub const MAX_STREAMING_PREALLOC_CAP: usize = 4_096;

/// UTF-8 string guaranteed to contain at most `MAX_BYTES` bytes.
///
/// The inner `String` is private so bounds cannot be bypassed by struct literal construction:
///
/// ```compile_fail
/// use onix_ca_bao_core::BoundedStr;
///
/// let _forged: BoundedStr<4> = BoundedStr(String::from("too-long"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BoundedStr<const MAX_BYTES: usize>(String);

impl<const MAX_BYTES: usize> BoundedStr<MAX_BYTES> {
    /// Compile-time maximum byte length for this string.
    #[must_use]
    pub const fn max_bytes() -> usize {
        MAX_BYTES
    }

    /// Construct a bounded string from an owned `String`, rejecting values exceeding `MAX_BYTES`.
    pub fn new(value: String) -> Result<Self, BaoCoreError> {
        if value.len() > MAX_BYTES {
            return Err(BaoCoreError::BoundedCapacityExceeded {
                kind: "BoundedStr",
                max: MAX_BYTES,
            });
        }
        Ok(Self(value))
    }

    /// Construct a bounded string from a borrowed `&str`, checking `value.len() <= MAX_BYTES`
    /// **before** allocating.
    pub fn try_from_str(value: &str) -> Result<Self, BaoCoreError> {
        if value.len() > MAX_BYTES {
            return Err(BaoCoreError::BoundedCapacityExceeded {
                kind: "BoundedStr",
                max: MAX_BYTES,
            });
        }
        Ok(Self(value.to_owned()))
    }

    /// Borrow the underlying `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return the byte length of the string (`<= MAX_BYTES`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Return `true` iff the string is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Consume the wrapper and return the inner `String`.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl<const MAX_BYTES: usize> Deref for BoundedStr<MAX_BYTES> {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const MAX_BYTES: usize> AsRef<str> for BoundedStr<MAX_BYTES> {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl<const MAX_BYTES: usize> Borrow<str> for BoundedStr<MAX_BYTES> {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl<const MAX_BYTES: usize> fmt::Display for BoundedStr<MAX_BYTES> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<const MAX_BYTES: usize> TryFrom<String> for BoundedStr<MAX_BYTES> {
    type Error = BaoCoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl<const MAX_BYTES: usize> TryFrom<&str> for BoundedStr<MAX_BYTES> {
    type Error = BaoCoreError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_str(value)
    }
}

impl<const MAX_BYTES: usize> Serialize for BoundedStr<MAX_BYTES> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de, const MAX_BYTES: usize> Deserialize<'de> for BoundedStr<MAX_BYTES> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedStrVisitor<const MAX_BYTES: usize>;

        impl<const MAX_BYTES: usize> Visitor<'_> for BoundedStrVisitor<MAX_BYTES> {
            type Value = BoundedStr<MAX_BYTES>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a UTF-8 string of at most {MAX_BYTES} bytes")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if v.len() > MAX_BYTES {
                    return Err(E::custom(format_args!(
                        "string length {} exceeds maximum of {MAX_BYTES} bytes",
                        v.len()
                    )));
                }
                Ok(BoundedStr(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if v.len() > MAX_BYTES {
                    return Err(E::custom(format_args!(
                        "string length {} exceeds maximum of {MAX_BYTES} bytes",
                        v.len()
                    )));
                }
                Ok(BoundedStr(v))
            }
        }

        deserializer.deserialize_str(BoundedStrVisitor::<MAX_BYTES>)
    }
}

/// Vector guaranteed to contain at most `MAX_LEN` elements.
///
/// The inner `Vec<T>` is private so bounds cannot be bypassed by struct literal construction:
///
/// ```compile_fail
/// use onix_ca_bao_core::BoundedVec;
///
/// let _forged: BoundedVec<u8, 2> = BoundedVec(vec![1, 2, 3]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedVec<T, const MAX_LEN: usize>(Vec<T>);

impl<T, const MAX_LEN: usize> Default for BoundedVec<T, MAX_LEN> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T, const MAX_LEN: usize> BoundedVec<T, MAX_LEN> {
    /// Compile-time maximum element count for this vector.
    #[must_use]
    pub const fn max_len() -> usize {
        MAX_LEN
    }

    /// Construct a bounded vector from a `Vec<T>`, rejecting lengths exceeding `MAX_LEN`.
    pub fn new(value: Vec<T>) -> Result<Self, BaoCoreError> {
        if value.len() > MAX_LEN {
            return Err(BaoCoreError::BoundedCapacityExceeded {
                kind: "BoundedVec",
                max: MAX_LEN,
            });
        }
        Ok(Self(value))
    }

    /// Push `value` if `self.len() < MAX_LEN`, failing closed otherwise.
    pub fn try_push(&mut self, value: T) -> Result<(), BaoCoreError> {
        if self.0.len() >= MAX_LEN {
            return Err(BaoCoreError::BoundedCapacityExceeded {
                kind: "BoundedVec",
                max: MAX_LEN,
            });
        }
        self.0.push(value);
        Ok(())
    }

    /// Borrow the underlying slice.
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    /// Return the element count (`<= MAX_LEN`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Return `true` iff the vector is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Consume the wrapper and return the inner `Vec<T>`.
    #[must_use]
    pub fn into_inner(self) -> Vec<T> {
        self.0
    }
}

impl<T, const MAX_LEN: usize> Deref for BoundedVec<T, MAX_LEN> {
    type Target = [T];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T, const MAX_LEN: usize> AsRef<[T]> for BoundedVec<T, MAX_LEN> {
    fn as_ref(&self) -> &[T] {
        &self.0
    }
}

impl<T, const MAX_LEN: usize> TryFrom<Vec<T>> for BoundedVec<T, MAX_LEN> {
    type Error = BaoCoreError;

    fn try_from(value: Vec<T>) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl<T, const MAX_LEN: usize> IntoIterator for BoundedVec<T, MAX_LEN> {
    type Item = T;
    type IntoIter = alloc::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<T, const MAX_LEN: usize> Serialize for BoundedVec<T, MAX_LEN>
where
    T: Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de, T, const MAX_LEN: usize> Deserialize<'de> for BoundedVec<T, MAX_LEN>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedVecVisitor<T, const MAX_LEN: usize>(PhantomData<fn() -> T>);

        impl<'de, T, const MAX_LEN: usize> Visitor<'de> for BoundedVecVisitor<T, MAX_LEN>
        where
            T: Deserialize<'de>,
        {
            type Value = BoundedVec<T, MAX_LEN>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a sequence of at most {MAX_LEN} elements")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let initial_cap = match seq.size_hint() {
                    Some(hint) if hint > MAX_LEN => {
                        return Err(de::Error::custom(format_args!(
                            "sequence size hint {hint} exceeds maximum of {MAX_LEN} elements"
                        )));
                    }
                    Some(hint) => hint.min(MAX_LEN).min(MAX_STREAMING_PREALLOC_CAP),
                    None => 0,
                };
                let mut elements = Vec::with_capacity(initial_cap);
                for _ in 0..MAX_LEN {
                    let Some(elem) = seq.next_element::<T>()? else {
                        return Ok(BoundedVec(elements));
                    };
                    elements.push(elem);
                }
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom(format_args!(
                        "sequence length exceeds maximum of {MAX_LEN} elements"
                    )));
                }
                Ok(BoundedVec(elements))
            }
        }

        deserializer.deserialize_seq(BoundedVecVisitor::<T, MAX_LEN>(PhantomData))
    }
}

/// Ordered map guaranteed to contain at most `MAX_LEN` entries.
///
/// During streaming deserialization, both `size_hint()` and total wire entries are strictly
/// bounded by `MAX_LEN`, preventing both memory exhaustion and duplicate-key CPU floods.
///
/// The inner `BTreeMap<K, V>` is private so bounds cannot be bypassed by struct literal
/// construction:
///
/// ```compile_fail
/// use std::collections::BTreeMap;
/// use onix_ca_bao_core::BoundedBTreeMap;
///
/// let mut raw = BTreeMap::new();
/// raw.insert(1u8, 1u8);
/// raw.insert(2u8, 2u8);
/// let _forged: BoundedBTreeMap<u8, u8, 1> = BoundedBTreeMap(raw);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedBTreeMap<K, V, const MAX_LEN: usize>(BTreeMap<K, V>);

impl<K, V, const MAX_LEN: usize> Default for BoundedBTreeMap<K, V, MAX_LEN> {
    fn default() -> Self {
        Self(BTreeMap::new())
    }
}

impl<K, V, const MAX_LEN: usize> BoundedBTreeMap<K, V, MAX_LEN> {
    /// Compile-time maximum entry count for this map.
    #[must_use]
    pub const fn max_len() -> usize {
        MAX_LEN
    }

    /// Construct a bounded map from a `BTreeMap<K, V>`, rejecting lengths exceeding `MAX_LEN`.
    pub fn new(value: BTreeMap<K, V>) -> Result<Self, BaoCoreError> {
        if value.len() > MAX_LEN {
            return Err(BaoCoreError::BoundedCapacityExceeded {
                kind: "BoundedBTreeMap",
                max: MAX_LEN,
            });
        }
        Ok(Self(value))
    }

    /// Insert `(key, value)` if the key already exists or `self.len() < MAX_LEN`.
    pub fn try_insert(&mut self, key: K, value: V) -> Result<Option<V>, BaoCoreError>
    where
        K: Ord,
    {
        if !self.0.contains_key(&key) && self.0.len() >= MAX_LEN {
            return Err(BaoCoreError::BoundedCapacityExceeded {
                kind: "BoundedBTreeMap",
                max: MAX_LEN,
            });
        }
        Ok(self.0.insert(key, value))
    }

    /// Borrow the underlying `BTreeMap<K, V>`.
    #[must_use]
    pub fn as_map(&self) -> &BTreeMap<K, V> {
        &self.0
    }

    /// Return the entry count (`<= MAX_LEN`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Return `true` iff the map is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Consume the wrapper and return the inner `BTreeMap<K, V>`.
    #[must_use]
    pub fn into_inner(self) -> BTreeMap<K, V> {
        self.0
    }
}

impl<K, V, const MAX_LEN: usize> Deref for BoundedBTreeMap<K, V, MAX_LEN> {
    type Target = BTreeMap<K, V>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<K, V, const MAX_LEN: usize> AsRef<BTreeMap<K, V>> for BoundedBTreeMap<K, V, MAX_LEN> {
    fn as_ref(&self) -> &BTreeMap<K, V> {
        &self.0
    }
}

impl<K, V, const MAX_LEN: usize> TryFrom<BTreeMap<K, V>> for BoundedBTreeMap<K, V, MAX_LEN> {
    type Error = BaoCoreError;

    fn try_from(value: BTreeMap<K, V>) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl<K, V, const MAX_LEN: usize> IntoIterator for BoundedBTreeMap<K, V, MAX_LEN> {
    type Item = (K, V);
    type IntoIter = alloc::collections::btree_map::IntoIter<K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<K, V, const MAX_LEN: usize> Serialize for BoundedBTreeMap<K, V, MAX_LEN>
where
    K: Serialize + Ord,
    V: Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de, K, V, const MAX_LEN: usize> Deserialize<'de> for BoundedBTreeMap<K, V, MAX_LEN>
where
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedBTreeMapVisitor<K, V, const MAX_LEN: usize>(PhantomData<fn() -> (K, V)>);

        impl<'de, K, V, const MAX_LEN: usize> Visitor<'de> for BoundedBTreeMapVisitor<K, V, MAX_LEN>
        where
            K: Deserialize<'de> + Ord,
            V: Deserialize<'de>,
        {
            type Value = BoundedBTreeMap<K, V, MAX_LEN>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a map with at most {MAX_LEN} entries")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                if let Some(hint) = map.size_hint() {
                    if hint > MAX_LEN {
                        return Err(de::Error::custom(format_args!(
                            "map size hint {hint} exceeds maximum of {MAX_LEN} entries"
                        )));
                    }
                }
                let mut entries = BTreeMap::new();
                for _ in 0..MAX_LEN {
                    let Some((key, value)) = map.next_entry::<K, V>()? else {
                        return Ok(BoundedBTreeMap(entries));
                    };
                    entries.insert(key, value);
                }
                if map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom(format_args!(
                        "map entry count exceeds maximum of {MAX_LEN} entries"
                    )));
                }
                Ok(BoundedBTreeMap(entries))
            }
        }

        deserializer.deserialize_map(BoundedBTreeMapVisitor::<K, V, MAX_LEN>(PhantomData))
    }
}
