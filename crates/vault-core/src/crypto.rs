//! Vault encryption. [`v2`] is the sole format (legacy v1 AES-256-CBC / SHA-256
//! was retired after all boxes migrated).

pub mod v2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptError {
  /// Not in the expected format.
  Malformed,
  /// Well-formed, but this key doesn't open it (or the stored bytes were changed).
  WrongKey,
}
