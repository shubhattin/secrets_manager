//! The format of boxes with `crypto_version = 2`. **Stored rows depend on every
//! detail here**; `tests/v2.rs` checks it against values computed by libsodium.
//!
//! ```text
//! passkey, salt ──Argon2id──▶ key-encryption key ──wraps──▶ box key ──seals──▶ items
//! ```
//!
//! - Every box has a random 256-bit key ([`BoxDek`]). It is stored only wrapped by a
//!   key derived from the passkey ([`derive_kek`]), together with the salt and the
//!   costs: the [`KeyEnvelope`], `categories.key_envelope`.
//! - An item's name and text are sealed together, padded to a multiple of
//!   [`PAD_TO`] bytes so that the length of a password doesn't show:
//!   `base64(nonce || ciphertext || tag)`, `items.payload`. It has no `-`, which every
//!   text of the first format has.
//! - Both use XChaCha20-Poly1305 with a fresh random nonce. The additional data names
//!   the box and the item, so nothing opens in a place it wasn't sealed for. It names
//!   them by random uids stored with the data, never by ids of the database or the auth
//!   server: a restore or a move to other accounts may change those, and the data would
//!   be lost.
//!
//! The tag makes a wrong key and any change to the stored data noticeable, unlike in
//! the first format ([`super`]). Random bytes always come from the caller.

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::AeadInOut};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::DecryptError;

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
/// Random bytes in a `box_uid` or `item_uid`.
pub const UID_LEN: usize = 16;
/// Padded plaintexts are multiples of this.
pub const PAD_TO: usize = 256;

const WRAPPED_LEN: usize = KEY_LEN + TAG_LEN;
const ALGORITHM: &str = "argon2id-xchacha20poly1305";

// ---------------------------------------------------------------------------
// Passkey → key-encryption key
// ---------------------------------------------------------------------------

/// Costs of Argon2id (RFC 9106). Stored with each box, so that the default can rise
/// without touching existing boxes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
  /// Memory, in KiB.
  pub m_cost: u32,
  /// Passes over it.
  pub t_cost: u32,
  /// Lanes.
  pub p_cost: u32,
}

impl Default for KdfParams {
  fn default() -> Self {
    Self {
      m_cost: 32 * 1024,
      t_cost: 3,
      p_cost: 1,
    }
  }
}

impl KdfParams {
  /// Anything cheaper would be a downgrade, anything dearer could hang the browser.
  pub fn is_acceptable(&self) -> bool {
    (19_456..=262_144).contains(&self.m_cost) && (2..=20).contains(&self.t_cost) && self.p_cost == 1
  }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfError {
  /// Costs or salt outside of what this app accepts.
  Refused,
  /// Argon2 itself failed, most likely for lack of memory.
  Failed,
}

impl fmt::Display for KdfError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Refused => "unacceptable key derivation settings",
      Self::Failed => "key derivation failed",
    })
  }
}

impl std::error::Error for KdfError {}

/// A 256-bit key that is wiped from memory when dropped.
macro_rules! secret_key {
  ($(#[$doc:meta])* $name:ident) => {
    $(#[$doc])*
    #[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
    pub struct $name([u8; KEY_LEN]);

    impl $name {
      pub fn new(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
      }

      pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
      }

      fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&self.0.into())
      }
    }

    impl fmt::Debug for $name {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(concat!(stringify!($name), "(…)"))
      }
    }
  };
}

secret_key!(
  /// Derived from a passkey; only ever used to wrap and unwrap a [`BoxDek`].
  Kek
);
secret_key!(
  /// A box's own random key, which its items are sealed with.
  BoxDek
);

/// Argon2id of the passkey, used exactly as typed. Takes a moment and
/// `params.m_cost` KiB, both on purpose.
pub fn derive_kek(passkey: &[u8], salt: &[u8], params: KdfParams) -> Result<Kek, KdfError> {
  if !params.is_acceptable() || salt.len() != SALT_LEN {
    return Err(KdfError::Refused);
  }
  let settings = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
    .map_err(|_| KdfError::Refused)?;
  let mut kek = Kek([0; KEY_LEN]);
  Argon2::new(Algorithm::Argon2id, Version::V0x13, settings)
    .hash_password_into(passkey, salt, &mut kek.0)
    .map_err(|_| KdfError::Failed)?;
  Ok(kek)
}

// ---------------------------------------------------------------------------
// Additional data
// ---------------------------------------------------------------------------

/// Each field is preceded by its length, so that different fields can't add up to the
/// same bytes.
fn frame(fields: &[&[u8]]) -> Vec<u8> {
  let mut out = Vec::new();
  for field in fields {
    let len = u32::try_from(field.len()).expect("additional data is short");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
  }
  out
}

fn envelope_aad(box_uid: &str, params: KdfParams, salt: &[u8; SALT_LEN]) -> Vec<u8> {
  frame(&[
    b"vault:v2:dek",
    box_uid.as_bytes(),
    ALGORITHM.as_bytes(),
    &params.m_cost.to_be_bytes(),
    &params.t_cost.to_be_bytes(),
    &params.p_cost.to_be_bytes(),
    salt,
  ])
}

fn item_aad(box_uid: &str, item_uid: &str) -> Vec<u8> {
  frame(&[b"vault:v2:item", box_uid.as_bytes(), item_uid.as_bytes()])
}

/// What a `box_uid` and an `item_uid` look like: 32 lowercase hex digits. The browser
/// chooses them, because a new row has no id yet when its contents are sealed.
pub fn uid(random: [u8; UID_LEN]) -> String {
  random.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn is_uid(text: &str) -> bool {
  text.len() == UID_LEN * 2
    && text
      .bytes()
      .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// ---------------------------------------------------------------------------
// The box key
// ---------------------------------------------------------------------------

/// A box's key, wrapped by its passkey. One that exists has acceptable costs and the
/// right lengths: [`KeyEnvelope::parse`] returns nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEnvelope {
  box_uid: String,
  params: KdfParams,
  salt: [u8; SALT_LEN],
  nonce: [u8; NONCE_LEN],
  wrapped_dek: [u8; WRAPPED_LEN],
}

/// [`KeyEnvelope`] as JSON.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEnvelope {
  v: u8,
  box_uid: String,
  alg: String,
  m: u32,
  t: u32,
  p: u32,
  salt: String,
  nonce: String,
  wrapped_dek: String,
}

impl KeyEnvelope {
  pub fn parse(stored: &str) -> Option<Self> {
    let stored: StoredEnvelope = serde_json::from_str(stored).ok()?;
    let params = KdfParams {
      m_cost: stored.m,
      t_cost: stored.t,
      p_cost: stored.p,
    };
    if stored.v != 2
      || stored.alg != ALGORITHM
      || !params.is_acceptable()
      || !is_uid(&stored.box_uid)
    {
      return None;
    }
    Some(Self {
      box_uid: stored.box_uid,
      params,
      salt: decode_exact(&stored.salt)?,
      nonce: decode_exact(&stored.nonce)?,
      wrapped_dek: decode_exact(&stored.wrapped_dek)?,
    })
  }

  /// What goes into `categories.key_envelope`.
  pub fn to_stored(&self) -> String {
    serde_json::to_string(&StoredEnvelope {
      v: 2,
      box_uid: self.box_uid.clone(),
      alg: ALGORITHM.to_owned(),
      m: self.params.m_cost,
      t: self.params.t_cost,
      p: self.params.p_cost,
      salt: STANDARD.encode(self.salt),
      nonce: STANDARD.encode(self.nonce),
      wrapped_dek: STANDARD.encode(self.wrapped_dek),
    })
    .expect("strings and numbers serialize")
  }

  /// What the box is called in the additional data. It stays the same when the passkey
  /// changes.
  pub fn box_uid(&self) -> &str {
    &self.box_uid
  }

  pub fn params(&self) -> KdfParams {
    self.params
  }

  pub fn salt(&self) -> &[u8; SALT_LEN] {
    &self.salt
  }

  /// Changes whenever the box gets a new key or passkey. Writes name it, so that a tab
  /// from before the change can't store anything under the old key.
  pub fn envelope_revision(&self) -> String {
    format!(
      "{}.{}",
      STANDARD.encode(self.salt),
      STANDARD.encode(self.nonce)
    )
  }
}

fn decode_exact<const N: usize>(text: &str) -> Option<[u8; N]> {
  STANDARD.decode(text).ok()?.try_into().ok()
}

fn wrap_dek(
  dek: &BoxDek,
  kek: &Kek,
  box_uid: &str,
  params: KdfParams,
  salt: [u8; SALT_LEN],
  nonce: [u8; NONCE_LEN],
) -> Option<KeyEnvelope> {
  if !is_uid(box_uid) {
    return None;
  }
  let mut wrapped = Zeroizing::new(Vec::with_capacity(WRAPPED_LEN));
  wrapped.extend_from_slice(&dek.0);
  let aad = envelope_aad(box_uid, params, &salt);
  kek
    .cipher()
    .encrypt_in_place(&nonce.into(), &aad, &mut *wrapped)
    .ok()?;
  Some(KeyEnvelope {
    box_uid: box_uid.to_owned(),
    params,
    salt,
    nonce,
    wrapped_dek: wrapped.as_slice().try_into().ok()?,
  })
}

/// Wrap `dek`, and check that it can be unwrapped again from what will be stored. `kek`
/// must come from `params` and `salt`; `nonce` must be fresh random bytes.
pub fn wrap_dek_checked(
  dek: &BoxDek,
  kek: &Kek,
  box_uid: &str,
  params: KdfParams,
  salt: [u8; SALT_LEN],
  nonce: [u8; NONCE_LEN],
) -> Option<KeyEnvelope> {
  let envelope = wrap_dek(dek, kek, box_uid, params, salt, nonce)?;
  let read_back = KeyEnvelope::parse(&envelope.to_stored())?;
  (unwrap_dek(&read_back, kek).as_ref() == Ok(dek)).then_some(envelope)
}

pub fn unwrap_dek(envelope: &KeyEnvelope, kek: &Kek) -> Result<BoxDek, DecryptError> {
  let mut dek = Zeroizing::new(envelope.wrapped_dek.to_vec());
  let aad = envelope_aad(&envelope.box_uid, envelope.params, &envelope.salt);
  kek
    .cipher()
    .decrypt_in_place(&envelope.nonce.into(), &aad, &mut *dek)
    .map_err(|_| DecryptError::WrongKey)?;
  let mut out = BoxDek([0; KEY_LEN]);
  if dek.len() != KEY_LEN {
    return Err(DecryptError::Malformed);
  }
  out.0.copy_from_slice(&dek);
  Ok(out)
}

// ---------------------------------------------------------------------------
// Items
// ---------------------------------------------------------------------------

/// An item's contents, as sealed: `d` is its name (the description), `t` its text.
#[derive(Serialize)]
struct Plain<'a> {
  d: &'a str,
  t: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenedPlain {
  d: String,
  t: String,
}

/// Counts what is written, to allocate a buffer for a secret once and in full.
struct Count(usize);

impl std::io::Write for Count {
  fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
    self.0 += bytes.len();
    Ok(bytes.len())
  }

  fn flush(&mut self) -> std::io::Result<()> {
    Ok(())
  }
}

const LEN_BYTES: usize = 4;

/// Length of the padded plaintext around `json` bytes of JSON.
fn padded_len(json: usize) -> Option<usize> {
  json
    .checked_add(LEN_BYTES)?
    .checked_next_multiple_of(PAD_TO)
}

/// `length as u32, big endian || JSON || zeros`, up to a multiple of [`PAD_TO`]; with
/// room for the tag.
fn pad(name: &str, text: &str) -> Option<Zeroizing<Vec<u8>>> {
  let plain = Plain { d: name, t: text };
  let mut json = Count(0);
  serde_json::to_writer(&mut json, &plain).ok()?;
  let total = padded_len(json.0)?;
  let mut out = Zeroizing::new(Vec::with_capacity(total + TAG_LEN));
  out.extend_from_slice(&u32::try_from(json.0).ok()?.to_be_bytes());
  serde_json::to_writer(&mut *out, &plain).ok()?;
  out.resize(total, 0);
  Some(out)
}

fn unpad(padded: &[u8]) -> Option<(String, String)> {
  let (len, rest) = padded.split_first_chunk::<LEN_BYTES>()?;
  let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
  if padded_len(len)? != padded.len() {
    return None;
  }
  let (json, padding) = rest.split_at_checked(len)?;
  if padding.iter().any(|byte| *byte != 0) {
    return None;
  }
  let plain: OpenedPlain = serde_json::from_slice(json).ok()?;
  Some((plain.d, plain.t))
}

fn seal_item(
  name: &str,
  text: &str,
  dek: &BoxDek,
  box_uid: &str,
  item_uid: &str,
  nonce: [u8; NONCE_LEN],
) -> Option<String> {
  if !is_uid(box_uid) || !is_uid(item_uid) {
    return None;
  }
  let mut sealed = pad(name, text)?;
  dek
    .cipher()
    .encrypt_in_place(&nonce.into(), &item_aad(box_uid, item_uid), &mut *sealed)
    .ok()?;
  // Split on a 3-byte boundary, the two halves encode to the same base64 as the whole.
  const { assert!(NONCE_LEN.is_multiple_of(3)) };
  let mut stored = String::with_capacity((NONCE_LEN + sealed.len()).div_ceil(3) * 4);
  STANDARD.encode_string(nonce, &mut stored);
  STANDARD.encode_string(&*sealed, &mut stored);
  Some(stored)
}

/// Seal an item, and check that it opens again to the same name and text, so that
/// nothing unreadable is ever sent to be stored. `nonce` must be fresh random bytes on
/// every call.
pub fn seal_item_checked(
  name: &str,
  text: &str,
  dek: &BoxDek,
  box_uid: &str,
  item_uid: &str,
  nonce: [u8; NONCE_LEN],
) -> Option<String> {
  let stored = seal_item(name, text, dek, box_uid, item_uid, nonce)?;
  let (mut opened_name, mut opened_text) = open_item(&stored, dek, box_uid, item_uid).ok()?;
  let same = opened_name == name && opened_text == text;
  opened_name.zeroize();
  opened_text.zeroize();
  same.then_some(stored)
}

/// An item's name and text. [`DecryptError::WrongKey`] means the tag doesn't match: a
/// different key, box or item, or changed data.
pub fn open_item(
  stored: &str,
  dek: &BoxDek,
  box_uid: &str,
  item_uid: &str,
) -> Result<(String, String), DecryptError> {
  let (nonce, sealed) = parse_payload(stored).ok_or(DecryptError::Malformed)?;
  let mut sealed = Zeroizing::new(sealed);
  dek
    .cipher()
    .decrypt_in_place(&nonce.into(), &item_aad(box_uid, item_uid), &mut *sealed)
    .map_err(|_| DecryptError::WrongKey)?;
  unpad(&sealed).ok_or(DecryptError::Malformed)
}

/// Whether `stored` has the right shape (it says nothing about the key). The server
/// refuses to store anything else.
pub fn is_well_formed_payload(stored: &str) -> bool {
  parse_payload(stored).is_some()
}

/// The part of `stored` that changes on every encryption: its nonce, in base64.
pub fn payload_revision(stored: &str) -> &str {
  stored.get(..NONCE_LEN / 3 * 4).unwrap_or(stored)
}

fn parse_payload(stored: &str) -> Option<([u8; NONCE_LEN], Vec<u8>)> {
  let mut sealed = STANDARD.decode(stored).ok()?;
  let nonce = *sealed.first_chunk()?;
  sealed.drain(..NONCE_LEN);
  let padded = sealed.len().checked_sub(TAG_LEN)?;
  (padded > 0 && padded.is_multiple_of(PAD_TO)).then_some((nonce, sealed))
}

#[cfg(test)]
mod tests {
  use super::*;

  const BOX: &str = "f0e0d0c0b0a090807060504030201000";
  const UID: &str = "000102030405060708090a0b0c0d0e0f";

  fn dek() -> BoxDek {
    BoxDek::new([9; KEY_LEN])
  }

  /// Seal arbitrary bytes, which [`seal_item`] never would.
  fn seal_raw(padded: &[u8]) -> String {
    let mut sealed = padded.to_vec();
    let nonce = [5; NONCE_LEN];
    dek()
      .cipher()
      .encrypt_in_place(&nonce.into(), &item_aad(BOX, UID), &mut sealed)
      .unwrap();
    STANDARD.encode([&nonce[..], &sealed].concat())
  }

  #[test]
  fn additional_data_is_unambiguous() {
    assert_ne!(frame(&[b"ab", b"c"]), frame(&[b"a", b"bc"]));
    assert_ne!(frame(&[b"ab"]), frame(&[b"ab", b""]));
    assert_eq!(frame(&[b"ab", b""]), b"\0\0\0\x02ab\0\0\0\0");
  }

  #[test]
  fn plaintexts_fill_whole_blocks() {
    // `{"d":"","t":""}` is 15 bytes, and the length takes 4.
    for (text, blocks) in [(0, 1), (237, 1), (238, 2), (493, 2), (494, 3)] {
      let padded = pad("", &"x".repeat(text)).unwrap();
      assert_eq!(padded.len(), blocks * PAD_TO, "{text}");
      assert_eq!(unpad(&padded).unwrap().1.len(), text);
    }
  }

  #[test]
  fn sealing_never_moves_the_plaintext() {
    let mut padded = pad("name", &"\n\"\u{1}é".repeat(1000)).unwrap();
    let before = padded.as_ptr();
    dek()
      .cipher()
      .encrypt_in_place(&[0; NONCE_LEN].into(), &[], &mut *padded)
      .unwrap();
    assert_eq!(padded.as_ptr(), before);
  }

  #[test]
  fn bad_framing_is_refused_even_with_a_valid_tag() {
    let good = pad("a", "b").unwrap().to_vec();
    assert_eq!(
      open_item(&seal_raw(&good), &dek(), BOX, UID),
      Ok(("a".to_owned(), "b".to_owned()))
    );
    let edited = |at: usize, value: u8| {
      let mut bad = good.clone();
      bad[at] = value;
      bad
    };
    let mut longer = good.clone();
    longer.resize(2 * PAD_TO, 0);
    for bad in [
      edited(PAD_TO - 1, 1), // padding isn't zero
      edited(good.len() / 2, 1),
      edited(3, 16),   // length cuts into the JSON
      edited(3, 18),   // length reaches into the padding
      edited(3, 255),  // length beyond the block
      edited(0, 255),  // length beyond any block
      edited(4, b'['), // not the JSON expected
      longer,          // more padding than needed
      vec![0; PAD_TO], // no JSON at all
    ] {
      assert_eq!(
        open_item(&seal_raw(&bad), &dek(), BOX, UID),
        Err(DecryptError::Malformed)
      );
    }
  }

  #[test]
  fn keys_do_not_print() {
    assert_eq!(format!("{:?}", dek()), "BoxDek(…)");
    assert_eq!(format!("{:?}", Kek::new([1; KEY_LEN])), "Kek(…)");
  }
}
