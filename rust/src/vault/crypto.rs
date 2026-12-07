//! field-level libsodium secretbox decryption (port of crypto.py).
//!
//! ```text
//! base64( 0x04 0x01 | nonce[24] | XSalsa20-Poly1305(ciphertext + MAC) )
//! ```
//!
//! i.e. a standard NaCl secretbox with a two-byte version header prepended.
//! Note the body is ``MAC || ciphertext`` (libsodium order);
//! ``xsalsa20poly1305``'s in-place API uses exactly that layout, so the body
//! is handed to it unchanged.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use xsalsa20poly1305::{AeadInPlace, Key, KeyInit, Nonce, XSalsa20Poly1305};

use super::envelope::{
    KNOWN_HEADER, MAC_SIZE, NONCE_SIZE, decode_candidate, decode_local_key_b64, has_known_header,
    plausible_envelope,
};

/// Length in bytes of the account localKey (`SecretBox.KEY_SIZE`).
pub const KEY_BYTES: usize = 32;

/// Decrypts Termius field-level ciphertexts with a 32-byte localKey.
///
/// Counters reproduce python's ``stats`` dict (decrypted / plain / failed).
/// Python raises out of ``walk`` on the first strict failure; because
/// [`super::normalize::build_model``] cannot fail, the first message is
/// recorded instead and surfaced by [`Decryptor::take_error`] so the caller
/// can still exit 4 with the python message.
pub struct Decryptor {
    key: [u8; 32],
    decrypted: AtomicU64,
    plain: AtomicU64,
    failed: AtomicU64,
    error: Mutex<Option<String>>,
}

impl Decryptor {
    /// Decode a base64 localKey, validating shape (exactly 32 raw bytes).
    pub fn from_base64(b64: &str) -> Result<Self, String> {
        let key = decode_local_key_b64(b64)
            .ok_or_else(|| "Invalid base64 localKey".to_string())?;
        if key.len() != KEY_BYTES {
            return Err(format!("localKey must be {KEY_BYTES} bytes, got {}", key.len()));
        }
        let mut bytes = [0u8; KEY_BYTES];
        bytes.copy_from_slice(&key);
        Ok(Self {
            key: bytes,
            decrypted: AtomicU64::new(0),
            plain: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            error: Mutex::new(None),
        })
    }

    /// Decrypt one field ciphertext (b64). Non-envelopes are returned unchanged.
    pub fn field(&self, ct_b64: &str) -> Result<String, String> {
        let Some(raw) = self.envelope(ct_b64)? else {
            self.plain.fetch_add(1, Ordering::Relaxed);
            return Ok(ct_b64.to_string());
        };
        let header = KNOWN_HEADER.len();
        let nonce_bytes: [u8; NONCE_SIZE] = raw[header..header + NONCE_SIZE]
            .try_into()
            .map_err(|_| "truncated envelope nonce".to_string())?;
        // MAC || ciphertext, the layout this crate's decrypt_in_place expects.
        let mut body = raw[header + NONCE_SIZE..].to_vec();
        // decode_candidate's MIN_CIPHERTEXT_LEN floor guarantees a full MAC is present, so
        // decrypt_in_place cannot panic splitting the tag off the front.
        debug_assert!(body.len() >= MAC_SIZE, "envelope body must carry the MAC");

        let cipher = XSalsa20Poly1305::new(&Key::clone_from_slice(&self.key));
        match cipher.decrypt_in_place(Nonce::from_slice(&nonce_bytes), b"", &mut body) {
            Ok(()) => {
                self.decrypted.fetch_add(1, Ordering::Relaxed);
                // May legitimately be an empty string (the user never named the
                // host). Never treat a falsy result as failure.
                Ok(String::from_utf8_lossy(&body).into_owned())
            }
            Err(_) => {
                self.failed.fetch_add(1, Ordering::Relaxed);
                let msg = "field failed MAC verification; the key may be wrong";
                self.record(msg);
                Err(msg.to_string())
            }
        }
    }

    /// `Decryptor._envelope`: decoded envelope bytes, `Some(vec![])`-free None
    /// when the field is not encrypted, or Err on an unknown version header.
    fn envelope(&self, value: &str) -> Result<Option<Vec<u8>>, String> {
        let Some(raw) = decode_candidate(value) else { return Ok(None) };
        if !has_known_header(&raw) {
            // Shaped like an envelope but with an unfamiliar header: in strict
            // mode fail rather than silently leaving the field undecrypted.
            if plausible_envelope(&raw) {
                let hex = raw[..KNOWN_HEADER.len()]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                let msg = format!(
                    "Unknown cipher version header {hex} (only {:02x}{:02x} is known). \
                     Termius may have changed its encryption scheme; do not trust this export.",
                    KNOWN_HEADER[0], KNOWN_HEADER[1]
                );
                self.record(&msg);
                return Err(msg);
            }
            return Ok(None);
        }
        Ok(Some(raw))
    }

    /// Recursively decrypt every string in a decoded value (`Decryptor.walk`).
    pub fn walk(&self, node: &serde_json::Value) -> serde_json::Value {
        use serde_json::Value;
        match node {
            Value::Object(map) => {
                Value::Object(map.iter().map(|(k, v)| (k.clone(), self.walk(v))).collect())
            }
            Value::Array(arr) => Value::Array(arr.iter().map(|v| self.walk(v)).collect()),
            Value::String(s) => Value::String(self.field(s).unwrap_or_else(|_| s.clone())),
            other => other.clone(),
        }
    }

    fn record(&self, msg: &str) {
        let mut guard = self.error.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(msg.to_string());
        }
    }

    /// First strict-mode error seen (MAC failure / unknown cipher version).
    pub fn take_error(&self) -> Option<String> {
        let mut guard = self.error.lock().unwrap_or_else(|e| e.into_inner());
        guard.take()
    }

    /// `(decrypted, plain, failed)` — python's ``Decryptor.stats``.
    /// Kept for the parity self-check; the frozen CLI does not print it.
    #[allow(dead_code)]
    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.decrypted.load(Ordering::Relaxed),
            self.plain.load(Ordering::Relaxed),
            self.failed.load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    /// Encrypt like Termius does: header | nonce | MAC || ciphertext.
    fn seal(key: &[u8; 32], nonce: &[u8; NONCE_SIZE], plain: &[u8]) -> String {
        let cipher = XSalsa20Poly1305::new(&Key::clone_from_slice(key));
        // This crate's AeadInPlace::encrypt_in_place prepends the tag, giving
        // the libsodium (MAC-first) body layout Termius uses.
        let mut body = plain.to_vec();
        cipher.encrypt_in_place(Nonce::from_slice(nonce), b"", &mut body).expect("encrypt");
        let mut raw = Vec::with_capacity(2 + NONCE_SIZE + body.len());
        raw.extend_from_slice(&KNOWN_HEADER);
        raw.extend_from_slice(nonce);
        raw.extend_from_slice(&body);
        b64(&raw)
    }

    const KEY: [u8; 32] = [7u8; 32];
    const NONCE: [u8; NONCE_SIZE] = [3u8; NONCE_SIZE];

    fn dec() -> Decryptor {
        Decryptor::from_base64(&b64(&KEY)).expect("key")
    }

    #[test]
    fn roundtrip_through_field() {
        let d = dec();
        let ct = seal(&KEY, &NONCE, b"root");
        assert_eq!(d.field(&ct).unwrap(), "root");
        assert_eq!(d.stats(), (1, 0, 0));
    }

    #[test]
    fn empty_plaintext_is_not_a_failure() {
        let d = dec();
        let ct = seal(&KEY, &NONCE, b"");
        assert_eq!(d.field(&ct).unwrap(), "");
        assert_eq!(d.stats(), (1, 0, 0), "empty plaintext counts as decrypted");
    }

    #[test]
    fn wrong_key_is_an_error() {
        let d = Decryptor::from_base64(&b64(&[9u8; 32])).expect("key");
        let ct = seal(&KEY, &NONCE, b"secret");
        assert!(d.field(&ct).is_err(), "MAC must reject the wrong key");
        assert_eq!(d.stats().2, 1, "MAC failure counts as failed");
        assert_eq!(
            d.take_error().as_deref(),
            Some("field failed MAC verification; the key may be wrong")
        );
    }

    #[test]
    fn non_envelopes_pass_through_and_count_as_plain() {
        let d = dec();
        assert_eq!(d.field("just a label").unwrap(), "just a label");
        // Valid base64, plausible header position, but below the 42-byte envelope floor.
        let shaped = b64(&[0xAAu8; 41]);
        assert_eq!(d.field(&shaped).unwrap(), shaped);
        assert_eq!(d.stats(), (0, 2, 0));
        assert!(d.take_error().is_none(), "implausible blobs are not errors");
    }

    #[test]
    fn unknown_header_in_plausible_range_is_an_error() {
        let d = dec();
        let mut raw = vec![0x04, 0x09];
        raw.extend((0..24u8).map(|i| i + 1));
        raw.extend(std::iter::repeat_n(0xABu8, MAC_SIZE + 8));
        let ct = b64(&raw);
        let err = d.field(&ct).unwrap_err();
        assert!(err.starts_with("Unknown cipher version header 0409 "), "{err}");
        assert!(err.contains("do not trust this export"), "{err}");
        assert_eq!(d.stats(), (0, 0, 0), "no counter moves on an unknown version");
    }

    #[test]
    fn invalid_local_key_shape() {
        assert!(Decryptor::from_base64("!!!not base64!!!").is_err());
        let short = Decryptor::from_base64(&b64(&[1u8; 16]));
        assert_eq!(short.err().as_deref(), Some("localKey must be 32 bytes, got 16"));
    }

    #[test]
    fn lossy_utf8_like_python_errors_replace() {
        let d = dec();
        let ct = seal(&KEY, &NONCE, &[b'a', 0xff, 0xfe, b'b']);
        assert_eq!(d.field(&ct).unwrap(), "a\u{fffd}\u{fffd}b");
    }

    #[test]
    fn walk_descends_dicts_and_lists() {
        let d = dec();
        let ct = seal(&KEY, &NONCE, b"op");
        let node = serde_json::json!({"a": {"b": [ct, "x"]}, "n": 5, "z": null});
        let out = d.walk(&node);
        assert_eq!(out["a"]["b"][0], serde_json::json!("op"));
        assert_eq!(out["a"]["b"][1], serde_json::json!("x"));
        assert_eq!(out["n"], serde_json::json!(5));
        assert_eq!(d.stats(), (1, 1, 0), "non-strings are not counted");
    }

    #[test]
    fn decrypts_pynacl_produced_vectors() {
        // Fixtures produced with PyNaCl: SecretBox(key).encrypt(pt, nonce)
        // emitting base64(0x04 0x01 | nonce | MAC || ct). They pin the tag
        // position, which is the one place a RustCrypto port can go silently
        // wrong (the crate's in-place API is MAC-first, not ct||tag).
        let d = Decryptor::from_base64(&b64(&(0u8..32).collect::<Vec<u8>>())).expect("key");
        let hello = "BAEAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhdmmCdbOOy43xRVCdmgmwIQNppUI6g=";
        let empty = "BAEAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhco/YLNc4bFRxok2K0qUltu";
        let uni = "BAEAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhdKdsNvgOefq+gCfol3BHmxLjycPLS9YabJWA==";
        assert_eq!(d.field(hello).unwrap(), "hello");
        assert_eq!(d.field(empty).unwrap(), "");
        assert_eq!(d.field(uni).unwrap(), "pässwörd");
        assert_eq!(d.stats(), (3, 0, 0));
    }
}
