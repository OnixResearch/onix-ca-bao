//! Canonical `ca://<64-lowercase-hex>` URI parser with Unicode smuggling rejection.
//!
//! Rejects leading Unicode `White_Space`, control (`Cc`), and format (`Cf` — zero-width,
//! bidi overrides/isolates, soft hyphen, BOM) obfuscation before `ca://`, rejects non-lowercase
//! `CA://`/`Ca://` schemes, and rejects any non-canonical digest, while leaving normal prose
//! strings (e.g., `"See ca://..."`) untouched as `Ok(None)`.

use crate::error::BaoCoreError;
use crate::merkle::is_canonical_blake3_hex;

/// Canonical URI scheme prefix for content-addressed `ca-bao.16k.v1` root pointers.
pub const CA_URI_PREFIX: &str = "ca://";

/// Return `true` iff `c` is a Unicode `White_Space`, control (`Cc`), Combining Grapheme Joiner
/// (`U+034F`, `Default_Ignorable`), or format (`Cf` — zero-width, bidi control/isolate, soft
/// hyphen, BOM, tag) character that could be used to smuggle a `ca://` URI past naive
/// `starts_with("ca://")` checks.
#[must_use]
pub fn is_leading_ca_uri_obfuscation(c: char) -> bool {
    c.is_whitespace() || c.is_control() || is_unicode_format_cf(c)
}

const fn is_unicode_format_cf(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}' // SOFT HYPHEN
            | '\u{034F}' // COMBINING GRAPHEME JOINER (Default_Ignorable)
            | '\u{0600}'..='\u{0605}' // Arabic number signs
            | '\u{061C}' // ARABIC LETTER MARK
            | '\u{06DD}' // ARABIC END OF AYAH
            | '\u{070F}' // SYRIAC ABBREVIATION MARK
            | '\u{0890}'..='\u{0891}' // Arabic pound/piastre marks
            | '\u{08E2}' // ARABIC DISPUTED END OF AYAH
            | '\u{180E}' // MONGOLIAN VOWEL SEPARATOR
            | '\u{200B}'..='\u{200F}' // ZWSP, ZWNJ, ZWJ, LRM, RLM
            | '\u{202A}'..='\u{202E}' // Bidi embeddings and overrides (LRE..RLO)
            | '\u{2060}'..='\u{2064}' // WORD JOINER and invisible math operators
            | '\u{2066}'..='\u{206F}' // Bidi isolates (LRI..PDI) and deprecated format chars
            | '\u{FEFF}' // ZERO WIDTH NO-BREAK SPACE / BOM
            | '\u{FFF9}'..='\u{FFFB}' // Interlinear annotation controls
            | '\u{110BD}'
            | '\u{110CD}' // Kaithi number signs
            | '\u{13430}'..='\u{1343F}' // Egyptian hieroglyph format controls
            | '\u{1BCA0}'..='\u{1BCA3}' // Shorthand format controls
            | '\u{1D173}'..='\u{1D17A}' // Musical symbol format controls
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}' // Tag characters
    )
}

/// Inspect `text` for a `ca://` URI, failing closed on smuggling attempts and malformed digests.
///
/// - Returns `Ok(Some(digest_hex))` when `text` is strictly `"ca://<64-lowercase-hex>"`.
/// - Returns `Ok(None)` for ordinary non-`ca://` strings and prose (e.g., `"See ca://..."`).
/// - Returns `Err(BaoCoreError::InvalidCaUri { .. })` when:
///   - leading whitespace / `Cc` / `Cf` obfuscation precedes a `ca://` (any ASCII case) scheme,
///   - the `ca://` scheme uses uppercase characters (e.g., `"CA://..."`, `"Ca://..."`), or
///   - the payload after `"ca://"` is not a canonical 64-character lowercase hex digest.
pub fn parse_canonical_ca_uri(text: &str) -> Result<Option<&str>, BaoCoreError> {
    let trimmed = text.trim_start_matches(is_leading_ca_uri_obfuscation);
    let had_leading_obfuscation = trimmed.len() != text.len();

    let starts_with_ca_scheme = trimmed
        .get(..CA_URI_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(CA_URI_PREFIX));

    if !starts_with_ca_scheme {
        return Ok(None);
    }

    if had_leading_obfuscation {
        return Err(BaoCoreError::InvalidCaUri {
            reason: "ca:// URI must not contain leading whitespace, control, or Unicode format obfuscation",
        });
    }

    let Some(digest) = text.strip_prefix(CA_URI_PREFIX) else {
        return Err(BaoCoreError::InvalidCaUri {
            reason: "ca:// URI scheme must be strictly lowercase 'ca://'",
        });
    };

    if !is_canonical_blake3_hex(digest) {
        return Err(BaoCoreError::InvalidCaUri {
            reason: "ca:// URI digest must be exactly 64 lowercase hexadecimal characters",
        });
    }

    Ok(Some(digest))
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use crate::merkle::EMPTY_BAO_ROOT_BLAKE3;

    use super::*;

    #[test]
    fn combining_grapheme_joiner_u034f_prefix_is_rejected() {
        assert!(is_leading_ca_uri_obfuscation('\u{034F}'));
        let lower = format!("\u{034f}ca://{EMPTY_BAO_ROOT_BLAKE3}");
        assert!(matches!(
            parse_canonical_ca_uri(&lower),
            Err(BaoCoreError::InvalidCaUri { .. })
        ));
        let upper = format!("\u{034f}CA://{EMPTY_BAO_ROOT_BLAKE3}");
        assert!(matches!(
            parse_canonical_ca_uri(&upper),
            Err(BaoCoreError::InvalidCaUri { .. })
        ));
        // Ordinary prose with U+034F remains benign Ok(None).
        assert_eq!(parse_canonical_ca_uri("\u{034f}hello"), Ok(None));
    }
}
