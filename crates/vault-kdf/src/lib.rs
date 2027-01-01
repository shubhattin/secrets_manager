//! Argon2id for a Web Worker (`kdf_worker.js`, written by the root `build.rs`).
//!
//! It is a WebAssembly file of its own, because WebAssembly memory never shrinks: the
//! memory Argon2 fills goes away with the worker, which `vault-web` ends after every
//! derivation. It also keeps the page responsive meanwhile.

use vault_core::crypto::v2::{self, KdfParams};
use wasm_bindgen::prelude::*;

/// The key-encryption key of `passkey`; see [`v2::derive_kek`].
#[wasm_bindgen]
pub fn derive_kek(
  passkey: &[u8],
  salt: &[u8],
  m_cost: u32,
  t_cost: u32,
  p_cost: u32,
) -> Result<Vec<u8>, JsValue> {
  let params = KdfParams {
    m_cost,
    t_cost,
    p_cost,
  };
  match v2::derive_kek(passkey, salt, params) {
    Ok(kek) => Ok(kek.as_bytes().to_vec()),
    Err(e) => Err(JsValue::from_str(&e.to_string())),
  }
}
