//! USB access key: 32 random bytes kept on a USB drive, with a text form for the key file
//! (ADR-0035).
//!
//! Text: `CUK1-` + 56 characters of RFC 4648 Base32 without padding. The 35 encoded bytes are the
//! key and the first 3 bytes of SHA-256(key) as a checksum, so a damaged file is told apart from a
//! wrong key. The key is a different type from [`crate::RecoveryKey`] and has its own HKDF label,
//! so a USB key never opens the recovery slot and the other way round.

use std::fmt;

use data_encoding::BASE32_NOPAD;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
use crate::mac::{ct_eq, sha256};
use crate::secret::{Key32, SecretString};

/// Text prefix of the USB key format.
pub const USB_KEY_PREFIX: &str = "CUK1";
const BODY_LEN: usize = 56;
const CHECKSUM_LEN: usize = 3;

/// A 256-bit USB access key in locked memory.
pub struct UsbKey(Key32);

impl UsbKey {
    /// A new random USB key.
    ///
    /// # Errors
    /// [`CryptoError::Rng`] when the OS random generator fails.
    pub fn generate() -> Result<Self, CryptoError> {
        Key32::random().map(Self)
    }

    /// Parses the text form written by [`UsbKey::to_text`]. Surrounding white space is ignored.
    ///
    /// # Errors
    /// [`CryptoError::Encoding`] for a wrong prefix, length or character, and
    /// [`CryptoError::ChecksumMismatch`] for a bad checksum. The KDF does not run for them.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        let body = text
            .trim()
            .strip_prefix(USB_KEY_PREFIX)
            .and_then(|rest| rest.strip_prefix('-'))
            .ok_or(CryptoError::Encoding)?;
        if body.len() != BODY_LEN {
            return Err(CryptoError::Encoding);
        }
        let mut decoded = Zeroizing::new([0u8; 35]);
        let len = BASE32_NOPAD
            .decode_len(body.len())
            .map_err(|_| CryptoError::Encoding)?;
        if len != decoded.len() {
            return Err(CryptoError::Encoding);
        }
        BASE32_NOPAD
            .decode_mut(body.as_bytes(), &mut decoded[..])
            .map_err(|_| CryptoError::Encoding)?;
        let (key, checksum) = decoded.split_at(32);
        if !ct_eq(&sha256(&[key])[..CHECKSUM_LEN], checksum) {
            return Err(CryptoError::ChecksumMismatch);
        }
        // Straight into locked memory: no plain copy of the key is left on the stack.
        Ok(Self(Key32::try_fill(|out| {
            out.copy_from_slice(key);
            Ok(())
        })?))
    }

    /// The text form `CUK1-…`, written into the key file.
    #[must_use]
    pub fn to_text(&self) -> SecretString {
        let mut raw = Zeroizing::new([0u8; 35]);
        raw[..32].copy_from_slice(self.0.expose_secret());
        raw[32..].copy_from_slice(&sha256(&[self.0.expose_secret()])[..CHECKSUM_LEN]);
        let mut body = Zeroizing::new([0u8; BODY_LEN]);
        BASE32_NOPAD.encode_mut(&raw[..], &mut body[..]);
        let mut out = String::with_capacity(USB_KEY_PREFIX.len() + 1 + BODY_LEN);
        out.push_str(USB_KEY_PREFIX);
        out.push('-');
        out.extend(body.iter().map(|b| char::from(*b)));
        SecretString::new(out)
    }

    /// The key bytes (used by the USB key KDF).
    pub(crate) fn key(&self) -> &Key32 {
        &self.0
    }
}

impl fmt::Debug for UsbKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl ZeroizeOnDrop for UsbKey {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_roundtrips_and_has_the_prefix() {
        let key = UsbKey::generate().unwrap();
        let text = key.to_text();
        assert!(text.expose_secret().starts_with("CUK1-"));
        assert_eq!(text.expose_secret().len(), 5 + BODY_LEN);
        let back = UsbKey::parse(&format!("  {}\n", text.expose_secret())).unwrap();
        assert_eq!(back.key().expose_secret(), key.key().expose_secret());
    }

    #[test]
    fn bad_text_is_refused() {
        let key = UsbKey::generate().unwrap();
        let text = key.to_text().expose_secret().to_owned();
        let mut chars: Vec<char> = text.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'A' { 'C' } else { 'A' };
        let changed: String = chars.into_iter().collect();
        assert_eq!(
            UsbKey::parse(&changed).err(),
            Some(CryptoError::ChecksumMismatch)
        );
        for bad in [
            "",
            "CUK1-",
            "CUK1-AAAA",
            &text[5..],
            &text.replacen("CUK1", "CRK1", 1),
            &text.to_lowercase(),
            &format!("{text}A"),
        ] {
            assert!(UsbKey::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn debug_is_redacted() {
        assert_eq!(format!("{:?}", UsbKey::generate().unwrap()), "[REDACTED]");
    }
}
