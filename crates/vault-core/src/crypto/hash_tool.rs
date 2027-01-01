//! The text format of the Encrypt page of hash.shubhattin.in (the
//! `hash_cryptography_tool` project, `src/utils/encrypt_argon2.rs`), in its
//! XChaCha20-Poly1305 variant. Exports are written in it, so that a box can be read
//! with that page, without this app. **Stored rows never use it**: they are
//! [`super::v2`].
//!
//! ```text
//! xchacha20poly1305:base64(header || nonce || ciphertext || tag)
//! ```
//!
//! - Header, 22 bytes: Argon2id memory in KiB (u32, big endian), passes (u8), lanes
//!   (u8), salt (16 bytes).
//! - Key: 32 bytes of Argon2id (v1.3) over the exact UTF-8 passphrase, which is what
//!   [`v2::derive_kek`] computes for the same settings and salt.
//! - Additional data: `v2:xchacha20poly1305:` followed by the header.
//! - Plaintext: the text's length (u32, big endian), the UTF-8 text, zeros up to a
//!   multiple of 256 bytes.
//!
//! `tests/hash_tool.rs` opens payloads made by that tool. Random bytes always come
//! from the caller.

use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::AeadInOut};
use zeroize::Zeroizing;

use super::DecryptError;
use super::v2::{self, KEY_LEN, KdfParams, NONCE_LEN, PAD_TO, SALT_LEN, TAG_LEN};

/// What every payload of this variant starts with.
pub const PREFIX: &str = "xchacha20poly1305:";
const AAD_PREFIX: &[u8] = b"v2:xchacha20poly1305:";
const HEADER_LEN: usize = 4 + 1 + 1 + SALT_LEN;
const LEN_BYTES: usize = 4;
/// The most passes the tool accepts; it refuses payloads that ask for more.
const MAX_PASSES: u32 = 10;

/// A key for this format: Argon2id of a passphrase, with the settings and salt it was
/// derived with, which go into the header of every payload sealed with it.
pub struct ExportKey {
  key: Zeroizing<[u8; KEY_LEN]>,
  header: [u8; HEADER_LEN],
}

impl ExportKey {
  /// `kek` must be [`v2::derive_kek`] of the passphrase with `params` and `salt`.
  /// `None` for settings the tool would refuse.
  pub fn new(kek: v2::Kek, params: KdfParams, salt: [u8; SALT_LEN]) -> Option<Self> {
    let header = header(params, salt)?;
    Some(Self {
      key: Zeroizing::new(*kek.as_bytes()),
      header,
    })
  }

  fn cipher(&self) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&(*self.key).into())
  }

  fn aad(&self) -> Vec<u8> {
    [AAD_PREFIX, &self.header].concat()
  }
}

/// Only settings that both this app ([`KdfParams::is_acceptable`]) and the tool take.
fn header(params: KdfParams, salt: [u8; SALT_LEN]) -> Option<[u8; HEADER_LEN]> {
  if !params.is_acceptable() || params.t_cost > MAX_PASSES {
    return None;
  }
  let mut out = [0; HEADER_LEN];
  out[..4].copy_from_slice(&params.m_cost.to_be_bytes());
  out[4] = u8::try_from(params.t_cost).ok()?;
  out[5] = u8::try_from(params.p_cost).ok()?;
  out[6..].copy_from_slice(&salt);
  Some(out)
}

/// The settings and salt that a payload was sealed with, to derive its key from them.
/// `None` if it isn't this format, or asks for settings this app doesn't take.
pub fn header_of(payload: &str) -> Option<(KdfParams, [u8; SALT_LEN])> {
  let body = payload.trim().strip_prefix(PREFIX)?;
  let head = STANDARD
    .decode(body.get(..HEADER_LEN.div_ceil(3) * 4)?)
    .ok()?;
  let (head, _) = head.split_first_chunk::<HEADER_LEN>()?;
  let [m0, m1, m2, m3, t, p, salt @ ..] = *head;
  let params = KdfParams {
    m_cost: u32::from_be_bytes([m0, m1, m2, m3]),
    t_cost: t.into(),
    p_cost: p.into(),
  };
  header(params, salt).map(|_| (params, salt))
}

/// Seal `text`, and check that it opens again to the same text. `nonce` must be fresh
/// random bytes on every call.
pub fn seal_checked(text: &str, key: &ExportKey, nonce: [u8; NONCE_LEN]) -> Option<String> {
  let length = u32::try_from(text.len()).ok()?;
  let padded = text
    .len()
    .checked_add(LEN_BYTES)?
    .checked_next_multiple_of(PAD_TO)?;
  let mut sealed = Zeroizing::new(Vec::with_capacity(padded + TAG_LEN));
  sealed.extend_from_slice(&length.to_be_bytes());
  sealed.extend_from_slice(text.as_bytes());
  sealed.resize(padded, 0);
  key
    .cipher()
    .encrypt_in_place(&nonce.into(), &key.aad(), &mut *sealed)
    .ok()?;
  let mut bytes = Vec::with_capacity(HEADER_LEN + NONCE_LEN + sealed.len());
  bytes.extend_from_slice(&key.header);
  bytes.extend_from_slice(&nonce);
  bytes.extend_from_slice(&sealed);
  let mut payload = PREFIX.to_owned();
  STANDARD.encode_string(&bytes, &mut payload);
  let opened = open(&payload, key).ok()?;
  (opened.as_str() == text).then_some(payload)
}

/// The text of a payload sealed with `key`. [`DecryptError::WrongKey`] means the tag
/// doesn't match: another passphrase, other settings, or changed data.
pub fn open(payload: &str, key: &ExportKey) -> Result<Zeroizing<String>, DecryptError> {
  let body = payload
    .trim()
    .strip_prefix(PREFIX)
    .ok_or(DecryptError::Malformed)?;
  let bytes = STANDARD.decode(body).map_err(|_| DecryptError::Malformed)?;
  let (head, rest) = bytes
    .split_first_chunk::<HEADER_LEN>()
    .ok_or(DecryptError::Malformed)?;
  let (nonce, sealed) = rest
    .split_first_chunk::<NONCE_LEN>()
    .ok_or(DecryptError::Malformed)?;
  let padded = sealed
    .len()
    .checked_sub(TAG_LEN)
    .filter(|len| *len > 0 && len.is_multiple_of(PAD_TO))
    .ok_or(DecryptError::Malformed)?;
  if *head != key.header {
    return Err(DecryptError::WrongKey);
  }
  let mut sealed = Zeroizing::new(sealed.to_vec());
  key
    .cipher()
    .decrypt_in_place(&(*nonce).into(), &key.aad(), &mut *sealed)
    .map_err(|_| DecryptError::WrongKey)?;
  debug_assert_eq!(sealed.len(), padded);
  let (length, rest) = sealed
    .split_first_chunk::<LEN_BYTES>()
    .ok_or(DecryptError::Malformed)?;
  let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| DecryptError::Malformed)?;
  let (text, padding) = rest
    .split_at_checked(length)
    .ok_or(DecryptError::Malformed)?;
  if padding.iter().any(|byte| *byte != 0) || padding.len() >= PAD_TO {
    return Err(DecryptError::Malformed);
  }
  let text = std::str::from_utf8(text).map_err(|_| DecryptError::Malformed)?;
  Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(test)]
mod tests {
  use super::*;

  fn key() -> ExportKey {
    ExportKey::new(
      v2::Kek::new([7; KEY_LEN]),
      KdfParams::default(),
      [1; SALT_LEN],
    )
    .unwrap()
  }

  #[test]
  fn round_trips_and_pads_to_whole_blocks() {
    for len in [0, 1, 251, 252, 253, 1000] {
      let text = "é".repeat(len / 2) + &"x".repeat(len % 2);
      let payload = seal_checked(&text, &key(), [2; NONCE_LEN]).unwrap();
      assert!(payload.starts_with(PREFIX));
      assert_eq!(open(&payload, &key()).unwrap().as_str(), text);
      let body = STANDARD.decode(&payload[PREFIX.len()..]).unwrap();
      let padded = body.len() - HEADER_LEN - NONCE_LEN - TAG_LEN;
      assert_eq!(padded, (text.len() + 4).next_multiple_of(PAD_TO));
    }
  }

  #[test]
  fn the_header_names_the_settings_and_salt() {
    let payload = seal_checked("a", &key(), [2; NONCE_LEN]).unwrap();
    assert_eq!(
      header_of(&payload),
      Some((KdfParams::default(), [1; SALT_LEN]))
    );
    assert_eq!(
      header_of(&format!("  {payload}\n")).unwrap().1,
      [1; SALT_LEN]
    );
    assert_eq!(header_of("aes256gcm:AAAA"), None);
  }

  #[test]
  fn settings_the_tool_refuses_are_not_used() {
    let params = |t_cost| KdfParams {
      t_cost,
      ..KdfParams::default()
    };
    let kek = || v2::Kek::new([7; KEY_LEN]);
    assert!(ExportKey::new(kek(), params(10), [0; SALT_LEN]).is_some());
    assert!(ExportKey::new(kek(), params(11), [0; SALT_LEN]).is_none());
    assert!(ExportKey::new(kek(), params(1), [0; SALT_LEN]).is_none());
  }

  #[test]
  fn another_key_or_changed_data_do_not_open() {
    let payload = seal_checked("secret", &key(), [2; NONCE_LEN]).unwrap();
    let other = ExportKey::new(
      v2::Kek::new([8; KEY_LEN]),
      KdfParams::default(),
      [1; SALT_LEN],
    );
    assert_eq!(open(&payload, &other.unwrap()), Err(DecryptError::WrongKey));
    let other_salt = ExportKey::new(
      v2::Kek::new([7; KEY_LEN]),
      KdfParams::default(),
      [9; SALT_LEN],
    );
    assert_eq!(
      open(&payload, &other_salt.unwrap()),
      Err(DecryptError::WrongKey)
    );

    let mut body = STANDARD.decode(&payload[PREFIX.len()..]).unwrap();
    let last = body.len() - 1;
    body[last] ^= 1;
    let changed = format!("{PREFIX}{}", STANDARD.encode(&body));
    assert_eq!(open(&changed, &key()), Err(DecryptError::WrongKey));
    assert_eq!(
      open("xchacha20poly1305:AAAA", &key()),
      Err(DecryptError::Malformed)
    );
    assert_eq!(open("secret", &key()), Err(DecryptError::Malformed));
  }
}
