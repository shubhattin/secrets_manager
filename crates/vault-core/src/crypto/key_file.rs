//! Key files: a box's own key ([`v2::BoxDek`]) written down, to open the box when its
//! passkey is forgotten. It opens the items directly, without the passkey, until the
//! box gets a new key (a new passkey, or its last item deleted).
//!
//! The file is text for people to read (written by the browser), with one line of
//! JSON between two markers:
//!
//! ```text
//! -----BEGIN SECRETS BOX KEY-----
//! {"kind":"secrets-box-key","v":1,"box_uid":"…","envelope_rev":"…","key":"…"}
//! -----END SECRETS BOX KEY-----
//! ```
//!
//! `box_uid` says which box it opens and `envelope_rev`
//! ([`v2::KeyEnvelope::envelope_revision`]) with which key, so that a file from before
//! a passkey change is recognized as such. Neither is secret; `key` is, in base64.

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::v2::{self, BoxDek, KEY_LEN};

pub const BEGIN: &str = "-----BEGIN SECRETS BOX KEY-----";
pub const END: &str = "-----END SECRETS BOX KEY-----";
const KIND: &str = "secrets-box-key";
const VERSION: u8 = 1;

/// Larger files aren't read at all.
pub const MAX_FILE_BYTES: f64 = 64.0 * 1024.0;

/// What a key file holds.
pub struct KeyFile {
  pub box_uid: String,
  pub envelope_rev: String,
  pub dek: BoxDek,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFileError {
  /// No key block in it at all: another file.
  NotAKeyFile,
  /// Made by a newer version of this app.
  Newer,
  /// The block is there, but damaged or edited.
  Damaged,
}

impl KeyFileError {
  pub fn message(self) -> &'static str {
    match self {
      Self::NotAKeyFile => {
        "That isn't a key file. Pick the .txt file you downloaded from this box."
      }
      Self::Newer => {
        "That key file was made by a newer version of this app. Reload the page and try again."
      }
      Self::Damaged => "That key file is damaged or was edited, so it can't be used.",
    }
  }
}

/// What says which kind of file it is, read first. Other fields are skipped without
/// being copied, the key among them.
#[derive(Deserialize)]
struct Kind {
  kind: String,
  v: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
  kind: String,
  v: u8,
  box_uid: String,
  envelope_rev: String,
  key: String,
}

/// The block that [`parse`] reads, markers included.
pub fn block(box_uid: &str, envelope_rev: &str, dek: &BoxDek) -> Zeroizing<String> {
  let mut stored = Stored {
    kind: KIND.to_owned(),
    v: VERSION,
    box_uid: box_uid.to_owned(),
    envelope_rev: envelope_rev.to_owned(),
    key: STANDARD.encode(dek.as_bytes()),
  };
  let json = Zeroizing::new(serde_json::to_string(&stored).expect("strings serialize"));
  stored.key.zeroize();
  Zeroizing::new(format!("{BEGIN}\n{}\n{END}", *json))
}

/// Read a key file, or only its block. Lines around it are ignored, and so are
/// surrounding spaces and Windows line ends.
pub fn parse(text: &str) -> Result<KeyFile, KeyFileError> {
  let json = match text.split_once(BEGIN) {
    Some((_, rest)) => rest
      .split_once(END)
      .map(|(json, _)| json.trim())
      .ok_or(KeyFileError::Damaged)?,
    None if text.contains(KIND) => text.trim(),
    None => return Err(KeyFileError::NotAKeyFile),
  };
  match serde_json::from_str::<Kind>(json) {
    Ok(kind) if kind.kind == KIND && kind.v > u64::from(VERSION) => {
      return Err(KeyFileError::Newer);
    }
    Ok(kind) if kind.kind == KIND => {}
    _ => return Err(KeyFileError::Damaged),
  }
  let mut stored: Stored = serde_json::from_str(json).map_err(|_| KeyFileError::Damaged)?;
  let key = Zeroizing::new(
    STANDARD
      .decode(&stored.key)
      .map_err(|_| KeyFileError::Damaged)?,
  );
  stored.key.zeroize();
  let key: [u8; KEY_LEN] = key
    .as_slice()
    .try_into()
    .map_err(|_| KeyFileError::Damaged)?;
  if stored.v != VERSION || !v2::is_uid(&stored.box_uid) {
    return Err(KeyFileError::Damaged);
  }
  Ok(KeyFile {
    box_uid: stored.box_uid,
    envelope_rev: stored.envelope_rev,
    dek: BoxDek::new(key),
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  const BOX: &str = "00112233445566778899aabbccddeeff";

  fn dek() -> BoxDek {
    BoxDek::new([4; KEY_LEN])
  }

  #[test]
  fn reads_what_it_writes_among_other_lines() {
    let block = block(BOX, "salt.nonce", &dek());
    let file = format!(
      "Box: Bank\r\n\r\nKeep it safe.\r\n\r\n{}\r\nmore\r\n",
      block.replace('\n', "\r\n")
    );
    let read = parse(&file).unwrap();
    assert_eq!(read.box_uid, BOX);
    assert_eq!(read.envelope_rev, "salt.nonce");
    assert_eq!(read.dek, dek());
    let json = block.lines().nth(1).unwrap();
    assert_eq!(parse(json).unwrap().dek, dek());
  }

  #[test]
  fn the_format_stays_the_same() {
    assert_eq!(
      *block(BOX, "r", &dek()),
      format!(
        "{BEGIN}\n{{\"kind\":\"secrets-box-key\",\"v\":1,\"box_uid\":\"{BOX}\",\"envelope_rev\":\"r\",\"key\":\"BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=\"}}\n{END}"
      )
    );
  }

  #[test]
  fn other_files_and_damage_are_told_apart() {
    assert_eq!(parse("hello").err(), Some(KeyFileError::NotAKeyFile));
    assert_eq!(parse("").err(), Some(KeyFileError::NotAKeyFile));
    let good = block(BOX, "r", &dek());
    let edit = |from: &str, to: &str| parse(&good.replace(from, to)).err();
    assert_eq!(edit("\"v\":1", "\"v\":2"), Some(KeyFileError::Newer));
    assert_eq!(edit("\"v\":1", "\"v\":0"), Some(KeyFileError::Damaged));
    assert_eq!(edit("BAQE", "BAQ"), Some(KeyFileError::Damaged));
    assert_eq!(edit(BOX, "not-a-uid"), Some(KeyFileError::Damaged));
    assert_eq!(edit(END, ""), Some(KeyFileError::Damaged));
    assert_eq!(edit("\"r\"", "\"r\",\"x\":1"), Some(KeyFileError::Damaged));
    let short = STANDARD.encode([4; 31]);
    assert_eq!(
      edit("BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=", &short),
      Some(KeyFileError::Damaged)
    );
  }
}
