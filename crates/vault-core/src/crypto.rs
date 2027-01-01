//! The two encryption formats. This module is the first one, of boxes with
//! `crypto_version = 1`; [`v2`] is the one everything new is written in. A box is
//! converted when it is opened, because only then its passkey is known, so the first
//! format has to stay readable for good.
//!
//! **Existing rows depend on every detail here**; `tests/legacy.rs` checks it against
//! ciphertext written by the old app.
//!
//! - key: `SHA-256(passkey as UTF-8)`, no salt, no trimming or normalization
//! - cipher: AES-256-CBC with PKCS#7 padding and a random 16-byte IV per text
//! - stored as `base64(iv)-base64(ciphertext)` (standard alphabet, padded)
//!
//! CBC has no integrity tag, so a wrong passkey is only noticed when the padding
//! or the UTF-8 comes out invalid. A wrong passkey passes the padding check about
//! once in 256 tries; see [`open_pair`] for how callers narrow that down.

pub mod v2;

use std::fmt;

use aes::Aes256;
use base64::{Engine, engine::general_purpose::STANDARD};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const IV_LEN: usize = 16;
const BLOCK_LEN: usize = 16;

/// The key derived from a passkey. Wiped from memory when dropped.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct BoxKey([u8; 32]);

impl BoxKey {
  pub fn derive(passkey: &str) -> Self {
    Self(Sha256::digest(passkey.as_bytes()).into())
  }
}

impl fmt::Debug for BoxKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("BoxKey(…)")
  }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptError {
  /// Not in the expected format.
  Malformed,
  /// Well-formed, but this key doesn't open it.
  WrongKey,
}

/// Encrypt `text`. `iv` must be fresh random bytes on every call.
pub fn encrypt(text: &str, key: &BoxKey, iv: [u8; IV_LEN]) -> String {
  let cipher = cbc::Encryptor::<Aes256>::new(&key.0.into(), &iv.into());
  let encrypted = cipher.encrypt_padded_vec::<Pkcs7>(text.as_bytes());
  format!("{}-{}", STANDARD.encode(iv), STANDARD.encode(encrypted))
}

pub fn decrypt(stored: &str, key: &BoxKey) -> Result<String, DecryptError> {
  let (iv, encrypted) = parse(stored).ok_or(DecryptError::Malformed)?;
  let cipher = cbc::Decryptor::<Aes256>::new(&key.0.into(), &iv.into());
  let bytes = cipher
    .decrypt_padded_vec::<Pkcs7>(&encrypted)
    .map_err(|_| DecryptError::WrongKey)?;
  String::from_utf8(bytes).map_err(|_| DecryptError::WrongKey)
}

/// Encrypt and check that the result opens again to the same text, so that
/// nothing unreadable is ever sent to be stored.
pub fn encrypt_checked(text: &str, key: &BoxKey, iv: [u8; IV_LEN]) -> Option<String> {
  let stored = encrypt(text, key, iv);
  (decrypt(&stored, key).as_deref() == Ok(text)).then_some(stored)
}

/// Decrypt an item's description and text. Both must open, which makes a wrong
/// passkey slipping through (see the module docs) far less likely than checking
/// one of them. The `text_encrypted` column defaults to an empty string, which
/// stands for an empty text.
pub fn open_pair(
  description: &str,
  text: &str,
  key: &BoxKey,
) -> Result<(String, String), DecryptError> {
  let description = decrypt(description, key)?;
  let text = if text.is_empty() {
    String::new()
  } else {
    decrypt(text, key)?
  };
  Ok((description, text))
}

/// Whether `stored` has the right shape (it says nothing about the key). The
/// server refuses to store anything else.
pub fn is_well_formed(stored: &str) -> bool {
  parse(stored).is_some()
}

/// The part of `stored` that changes on every encryption (its IV), used to tell
/// whether a row is still the one the browser loaded.
pub fn revision(stored: &str) -> &str {
  stored.split_once('-').map_or(stored, |(iv, _)| iv)
}

fn parse(stored: &str) -> Option<([u8; IV_LEN], Vec<u8>)> {
  // `-` is not in the standard base64 alphabet, so it can only be the separator.
  let (iv, encrypted) = stored.split_once('-')?;
  let iv = STANDARD.decode(iv).ok()?.try_into().ok()?;
  let encrypted = STANDARD.decode(encrypted).ok()?;
  (!encrypted.is_empty() && encrypted.len() % BLOCK_LEN == 0).then_some((iv, encrypted))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn malformed_input_is_told_apart_from_a_wrong_key() {
    let key = BoxKey::derive("abc");
    let good = encrypt("hello", &key, [7; IV_LEN]);
    assert!(is_well_formed(&good));
    for bad in [
      "",
      "-",
      "abc",
      "abc-def",
      &good.replace('-', ""),
      &good[..30],
    ] {
      assert_eq!(decrypt(bad, &key), Err(DecryptError::Malformed), "{bad:?}");
      assert!(!is_well_formed(bad));
    }
  }

  #[test]
  fn wrong_keys_hardly_ever_open_a_pair() {
    let key = BoxKey::derive("right");
    let description = encrypt("Bank", &key, [1; IV_LEN]);
    let text = encrypt("user: me\npass: 1234", &key, [2; IV_LEN]);
    let opened = (0..20_000)
      .filter(|i| open_pair(&description, &text, &BoxKey::derive(&format!("wrong {i}"))).is_ok())
      .count();
    assert_eq!(opened, 0);
  }

  #[test]
  fn an_empty_text_column_is_an_empty_text() {
    let key = BoxKey::derive("k");
    let description = encrypt("Only a name", &key, [3; IV_LEN]);
    assert_eq!(
      open_pair(&description, "", &key),
      Ok(("Only a name".to_owned(), String::new()))
    );
  }

  #[test]
  fn revisions_differ_per_encryption() {
    let key = BoxKey::derive("k");
    let (a, b) = (encrypt("x", &key, [1; 16]), encrypt("x", &key, [2; 16]));
    assert_ne!(revision(&a), revision(&b));
    assert_eq!(revision(""), "");
  }

  #[test]
  fn keys_do_not_print() {
    assert_eq!(format!("{:?}", BoxKey::derive("secret")), "BoxKey(…)");
  }
}
