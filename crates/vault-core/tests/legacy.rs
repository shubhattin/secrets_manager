//! `fixtures/legacy_vectors.json` was written by the SvelteKit app's own
//! `src/tools/encrypt_decrypt.ts` (commit dcc06a0): passkeys and texts with
//! Devanagari, emoji, empty strings, and lengths around the block size.
//!
//! If one of these fails, existing secrets can no longer be read.

use serde::Deserialize;
use vault_core::crypto::{BoxKey, DecryptError, IV_LEN, decrypt, encrypt, encrypt_checked};

#[derive(Deserialize)]
struct Vector {
  passkey: String,
  text: String,
  encrypted: String,
}

fn vectors() -> Vec<Vector> {
  let vectors: Vec<Vector> =
    serde_json::from_str(include_str!("fixtures/legacy_vectors.json")).unwrap();
  assert_eq!(vectors.len(), 77);
  vectors
}

#[test]
fn reads_everything_the_old_app_wrote() {
  for v in vectors() {
    let opened = decrypt(&v.encrypted, &BoxKey::derive(&v.passkey));
    assert_eq!(opened.as_deref(), Ok(v.text.as_str()));
  }
}

#[test]
fn writes_byte_for_byte_what_the_old_app_would() {
  use base64::{Engine, engine::general_purpose::STANDARD};
  for v in vectors() {
    let iv = v.encrypted.split('-').next().unwrap();
    let iv: [u8; IV_LEN] = STANDARD.decode(iv).unwrap().try_into().unwrap();
    let key = BoxKey::derive(&v.passkey);
    assert_eq!(encrypt(&v.text, &key, iv), v.encrypted);
    assert_eq!(encrypt_checked(&v.text, &key, iv), Some(v.encrypted));
  }
}

#[test]
fn passkeys_are_used_exactly_as_typed() {
  for v in vectors().iter().filter(|v| v.passkey.starts_with(' ')) {
    let trimmed = BoxKey::derive(v.passkey.trim());
    let opened = decrypt(&v.encrypted, &trimmed);
    assert!(opened.is_err() || opened.as_deref() != Ok(v.text.as_str()));
    assert_ne!(opened, Err(DecryptError::Malformed));
  }
}
