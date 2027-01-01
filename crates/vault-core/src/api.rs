//! Bodies of `/api/boxes/*`. Everything secret in them is already encrypted.
//!
//! Endpoints answer 200 with a [`Reply`]; other statuses mean the request never got
//! that far (401: signed out).

use serde::{Deserialize, Serialize};

use crate::crypto::v2;

/// A row of `items`, as stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
  pub id: i32,
  #[serde(flatten)]
  pub sealed: Sealed,
  /// UTC milliseconds since the Unix epoch. `None` for items created before
  /// timestamps were tracked.
  #[serde(default)]
  pub created_at: Option<i64>,
  /// UTC milliseconds since the Unix epoch. `None` for items untouched since
  /// before timestamps were tracked.
  #[serde(default)]
  pub updated_at: Option<i64>,
}

/// The encrypted columns of an item ([`crate::crypto::v2`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
  pub item_uid: String,
  pub payload: String,
}

impl Sealed {
  /// Changes whenever the item is saved. Writes name the revision they are based
  /// on, so that a stale tab can't overwrite newer data.
  pub fn revision(&self) -> String {
    v2::payload_revision(&self.payload).to_owned()
  }

  pub fn is_well_formed(&self) -> bool {
    v2::is_uid(&self.item_uid) && v2::is_well_formed_payload(&self.payload)
  }
}

/// `POST /api/boxes/{box}/items`: add an item.
///
/// Exactly one of the two envelope fields is set: the first item brings the box's
/// [`v2::KeyEnvelope`] with it, later ones name the one they were sealed under.
#[derive(Debug, Serialize, Deserialize)]
pub struct AddItem {
  pub sealed: Sealed,
  #[serde(default)]
  pub initial_envelope: Option<String>,
  /// [`v2::KeyEnvelope::envelope_revision`].
  #[serde(default)]
  pub expected_envelope_rev: Option<String>,
}

/// `POST /api/boxes/{box}/items/{item}`: replace an item's contents.
#[derive(Debug, Serialize, Deserialize)]
pub struct EditItem {
  /// [`Sealed::revision`] of the item being replaced.
  pub base: String,
  pub sealed: Sealed,
  /// [`v2::KeyEnvelope::envelope_revision`].
  pub expected_envelope_rev: String,
}

/// `POST /api/boxes/{box}/items/{item}/delete`.
#[derive(Debug, Serialize, Deserialize)]
pub struct DeleteItem {
  pub base: String,
  /// [`v2::KeyEnvelope::envelope_revision`].
  pub expected_envelope_rev: String,
}

/// `POST /api/boxes/{box}/rekey`: give a box a new passkey and a new key, and with them
/// every item new contents, in one transaction.
#[derive(Debug, Serialize, Deserialize)]
pub struct Rekey {
  pub key_envelope: String,
  /// [`v2::KeyEnvelope::envelope_revision`] of the envelope being replaced.
  pub expected_envelope_rev: String,
  pub items: Vec<ReplaceItem>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ReplaceItem {
  pub id: i32,
  pub base: String,
  pub sealed: Sealed,
}

/// `GET /api/boxes/{box}/export`: a box exactly as stored, for an export that the
/// browser makes. Its envelope and items are read at the same moment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedBox {
  pub id: i32,
  /// In plain text, as everywhere.
  pub name: String,
  /// `None` in an empty box.
  pub key_envelope: Option<String>,
  /// UTC milliseconds since the Unix epoch, `None` if not recorded.
  pub created_at: Option<i64>,
  pub updated_at: Option<i64>,
  /// Oldest first.
  pub items: Vec<Item>,
}

/// Answer to a box-level write (delete, rekey): the box's new `updated_at` timestamp
/// in UTC milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxStamp {
  pub updated_at: i64,
}

pub type Reply<T> = Result<T, Refusal>;

/// Why a write was refused. Nothing was changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
  /// The item or box key changed or disappeared since the browser loaded it.
  Changed,
  /// No such box (or it belongs to someone else).
  NoSuchBox,
  /// Not in the format of [`crate::crypto::v2`].
  Malformed,
  /// The database failed.
  Unavailable,
}

impl Refusal {
  pub fn message(self) -> &'static str {
    match self {
      Self::Changed => {
        "This was changed somewhere else since you opened it. Copy anything you typed, then reload the page."
      }
      Self::NoSuchBox => "This box no longer exists.",
      Self::Malformed => "The encrypted data looked wrong, so nothing was saved.",
      Self::Unavailable => "The database didn't answer, so nothing was saved. Try again.",
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn items_keep_the_column_names_on_the_wire() {
    let item = Item {
      id: 5,
      sealed: Sealed {
        item_uid: "ab".repeat(16),
        payload: format!("{}rest", "A".repeat(32)),
      },
      created_at: Some(1_700_000_000_000),
      updated_at: Some(1_700_000_060_000),
    };
    let json = serde_json::to_string(&item).unwrap();
    assert!(json.starts_with(r#"{"id":5,"item_uid":"abab"#), "{json}");
    assert_eq!(serde_json::from_str::<Item>(&json).unwrap(), item);
    assert_eq!(item.sealed.revision(), "A".repeat(32));
  }

  #[test]
  fn timestamps_default_to_none_when_omitted() {
    let raw = format!(
      r#"{{"id":7,"item_uid":"{}","payload":"{}"}}"#,
      "cd".repeat(16),
      "B".repeat(32)
    );
    let item: Item = serde_json::from_str(&raw).unwrap();
    assert_eq!(item.created_at, None);
    assert_eq!(item.updated_at, None);
  }
}
