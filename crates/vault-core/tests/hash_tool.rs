//! The export format, `crypto::hash_tool`. `fixtures/hash_tool_vectors.json` holds
//! payloads made by the hash tool's own code (`made_by_tool`), and payloads made here
//! that the tool's code opened (`made_by_us`). If one of these tests fails, exports no
//! longer open at hash.shubhattin.in/encrypt.

use serde::Deserialize;
use vault_core::crypto::DecryptError;
use vault_core::crypto::hash_tool::{self, ExportKey};
use vault_core::crypto::v2::{KdfParams, NONCE_LEN, SALT_LEN, derive_kek};

#[derive(Deserialize)]
struct Vector {
  passphrase: String,
  text: String,
  made_by_tool: String,
  made_by_us: String,
  salt_byte: u8,
  nonce_byte: u8,
}

fn vectors() -> Vec<Vector> {
  let vectors: Vec<Vector> =
    serde_json::from_str(include_str!("fixtures/hash_tool_vectors.json")).unwrap();
  assert_eq!(vectors.len(), 3);
  vectors
}

/// The key for `payload`, from the settings and salt in its header.
fn key_for(payload: &str, passphrase: &str) -> ExportKey {
  let (params, salt) = hash_tool::header_of(payload).unwrap();
  let kek = derive_kek(passphrase.as_bytes(), &salt, params).unwrap();
  ExportKey::new(kek, params, salt).unwrap()
}

#[test]
fn opens_what_the_tool_makes() {
  for v in vectors() {
    let key = key_for(&v.made_by_tool, &v.passphrase);
    assert_eq!(
      hash_tool::open(&v.made_by_tool, &key).unwrap().as_str(),
      v.text
    );
  }
}

#[test]
fn makes_what_the_tool_opens() {
  for v in vectors() {
    let salt = [v.salt_byte; SALT_LEN];
    let params = KdfParams::default();
    let kek = derive_kek(v.passphrase.as_bytes(), &salt, params).unwrap();
    let key = ExportKey::new(kek, params, salt).unwrap();
    let sealed = hash_tool::seal_checked(&v.text, &key, [v.nonce_byte; NONCE_LEN]);
    assert_eq!(sealed.as_deref(), Some(v.made_by_us.as_str()));
  }
}

#[test]
fn passphrases_are_used_exactly_as_typed() {
  let v = &vectors()[1];
  assert!(v.passphrase.starts_with(' ') && v.passphrase.ends_with(' '));
  for wrong in [v.passphrase.trim(), &format!("{} ", v.passphrase)] {
    let key = key_for(&v.made_by_tool, wrong);
    assert_eq!(
      hash_tool::open(&v.made_by_tool, &key).err(),
      Some(DecryptError::WrongKey)
    );
  }
}
