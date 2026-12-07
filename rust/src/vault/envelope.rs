//! detection of embedded ciphertext fields (port of envelope.py).
//!
//! Shape of an encrypted field::
//!
//!     base64( 0x04 0x01 | nonce[24] | XSalsa20-Poly1305(ciphertext + MAC) )
//!
//! An encrypted field is identified by its **version header**, never by a
//! "looks like base64" heuristic.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::GeneralPurpose;
use base64::engine::{DecodePaddingMode, GeneralPurposeConfig};

/// The only version header observed so far. Anything else means Termius
/// changed its scheme, which must be reported loudly rather than guessed at.
pub const KNOWN_HEADER: [u8; 2] = [0x04, 0x01];

pub const NONCE_SIZE: usize = 24;
pub const MAC_SIZE: usize = 16;
/// Ciphertext length for empty plaintext: 2-byte header + 24-byte nonce + 16-byte MAC.
pub const MIN_CIPHERTEXT_LEN: usize = 2 + NONCE_SIZE + MAC_SIZE;

/// `base64.b64decode(value, validate=True)` equivalent.
///
/// Like python's strict mode, non-zero trailing bits in the last quantum are
/// tolerated (`"AB==" -> b"\x00"`), but the alphabet and the padding are not.
fn strict_engine() -> GeneralPurpose {
    GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
    )
}

/// `base64.b64decode(value)` equivalent (validate=False): characters outside
/// the alphabet are discarded instead of being an error.
fn lenient_decode(value: &str) -> Option<Vec<u8>> {
    let cleaned: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=')
        .collect();
    strict_engine().decode(cleaned.as_bytes()).ok()
}

/// Base64-decode `value` if it could be an envelope *by length alone*, else None.
#[must_use]
pub fn decode_candidate(value: &str) -> Option<Vec<u8>> {
    if value.len() < 24 || value.len() % 4 != 0 {
        return None;
    }
    let raw = strict_engine().decode(value.as_bytes()).ok()?;
    if raw.len() >= MIN_CIPHERTEXT_LEN {
        Some(raw)
    } else {
        None
    }
}

/// `base64.b64decode(value, validate=True)` with no length floor.
///
/// This is the shape test a localKey candidate must pass (python's
/// `_looks_like_local_key`), which deliberately does not share the envelope's
/// 42-byte minimum.
#[must_use]
pub fn decode_strict(value: &str) -> Option<Vec<u8>> {
    strict_engine().decode(value.as_bytes()).ok()
}

#[must_use]
pub fn has_known_header(raw: &[u8]) -> bool {
    raw.len() >= KNOWN_HEADER.len() && raw[..KNOWN_HEADER.len()] == KNOWN_HEADER
}

/// Whether `value` is a field this scheme encrypted, judged by the version header.
#[must_use]
pub fn is_envelope(value: &str) -> bool {
    decode_candidate(value).is_some_and(|raw| has_known_header(&raw))
}

/// One encrypted field from anywhere in a nested structure, or None.
///
/// Returning a non-envelope here would be quietly disastrous rather than
/// noisy: decrypting a plaintext field succeeds under *any* key, so every
/// candidate would validate and key selection would silently revert to
/// first-one-wins. Hence the header check.
pub fn first_ciphertext(node: &serde_json::Value) -> Option<String> {
    match node {
        serde_json::Value::String(s) => is_envelope(s).then(|| s.clone()),
        serde_json::Value::Object(map) => map.values().find_map(first_ciphertext),
        serde_json::Value::Array(arr) => arr.iter().find_map(first_ciphertext),
        _ => None,
    }
}

/// Whether unknown-header bytes are worth raising about.
///
/// Only lengths in the "overhead + plausible plaintext" range are treated as
/// suspicious, so unrelated base64 blobs are not misreported as an unknown
/// cipher version.
#[must_use]
pub fn plausible_envelope(raw: &[u8]) -> bool {
    (MIN_CIPHERTEXT_LEN..=MIN_CIPHERTEXT_LEN + 8192).contains(&raw.len())
}

/// Decode a base64 localKey candidate, mirroring python's lenient
/// `b64decode(value.strip())`.
pub fn decode_local_key_b64(value: &str) -> Option<Vec<u8>> {
    lenient_decode(value.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn envelope(plain_len: usize) -> String {
        let mut raw = vec![0x04, 0x01];
        raw.extend((0..24u8).map(|i| i + 1)); // nonce
        raw.extend(std::iter::repeat_n(0xABu8, MAC_SIZE + plain_len)); // MAC + ct
        b64(&raw)
    }

    #[test]
    fn decode_candidate_accepts_minimum_length_and_rejects_one_byte_less() {
        assert_eq!(decode_candidate(&envelope(0)).map(|v| v.len()), Some(42));
        // 41 decoded bytes: header + nonce + 15 of MAC -> below the minimum.
        let mut raw = vec![0x04, 0x01];
        raw.extend((0..24u8).map(|i| i + 1));
        raw.extend(std::iter::repeat_n(0xABu8, 15));
        assert!(decode_candidate(&b64(&raw)).is_none(), "41 decoded bytes rejected");
    }

    #[test]
    fn decode_candidate_enforces_str_shape_rules() {
        assert!(decode_candidate("").is_none(), "too short");
        assert!(decode_candidate(&"A".repeat(23)).is_none(), "len < 24");
        assert!(decode_candidate(&"A".repeat(25)).is_none(), "len % 4 != 0");
        assert!(decode_candidate(&"A".repeat(24)).is_none(), "valid b64, too few bytes");
        assert!(decode_candidate(&"*".repeat(24)).is_none(), "non-alphabet");
        assert!(decode_candidate(&"=".repeat(24)).is_none(), "leading padding");
    }

    #[test]
    fn plausible_envelope_bounds_are_inclusive() {
        assert!(plausible_envelope(&vec![0u8; MIN_CIPHERTEXT_LEN]), "42 accepted");
        assert!(plausible_envelope(&vec![0u8; 8234]), "42+8192 accepted");
        assert!(!plausible_envelope(&vec![0u8; 41]), "41 rejected");
        assert!(!plausible_envelope(&vec![0u8; 8235]), "one past the ceiling rejected");
    }

    #[test]
    fn header_check_is_the_only_envelope_test() {
        assert!(is_envelope(&envelope(32)));
        let mut raw = vec![0x04, 0x02]; // unknown version
        raw.extend((0..24u8).map(|i| i + 1));
        raw.extend(std::iter::repeat_n(0xABu8, MAC_SIZE));
        assert!(!is_envelope(&b64(&raw)), "unknown header is not an envelope");
    }

    #[test]
    fn first_ciphertext_scans_nested_values() {
        let hit = envelope(8);
        let nested = serde_json::json!({
            "a": 1,
            "b": ["plain", {"c": null}, [hit.clone()]],
        });
        assert_eq!(first_ciphertext(&nested).as_deref(), Some(hit.as_str()));

        // What does NOT count: plain strings, numbers, and shaped-but-headerless base64.
        let miss = serde_json::json!({"a": "hello", "b": 42, "c": b64(&[7u8; 50]), "d": true});
        assert_eq!(first_ciphertext(&miss), None);
        assert_eq!(first_ciphertext(&serde_json::Value::Null), None);
    }

    #[test]
    fn local_key_decode_is_lenient_like_python() {
        let key = b64(&[7u8; 32]);
        assert_eq!(decode_local_key_b64(&format!("  {key}\n")).map(|v| v.len()), Some(32));
        assert_eq!(decode_local_key_b64("not base64 at all!").map(|v| v.len()), None);
    }
}
