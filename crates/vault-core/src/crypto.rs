//! Vault encryption. [`v2`] is the sole format of stored rows (legacy v1
//! AES-256-CBC / SHA-256 was retired after all boxes migrated).
//!
//! Next to it, and never stored: [`key_file`] writes a box's key down for when its
//! passkey is forgotten, and [`hash_tool`] is the format of exports, readable at
//! hash.shubhattin.in/encrypt.

pub mod hash_tool;
pub mod key_file;
pub mod v2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptError {
  /// Not in the expected format.
  Malformed,
  /// Well-formed, but this key doesn't open it (or the stored bytes were changed).
  WrongKey,
}
