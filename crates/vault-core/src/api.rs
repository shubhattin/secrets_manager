//! Bodies of `/api/boxes/*`. Everything secret in them is already encrypted.
//!
//! Endpoints answer 200 with a [`Reply`]; other statuses mean the request never got
//! that far (401: signed out).

use serde::{Deserialize, Serialize};

use crate::crypto::{is_well_formed, revision, v2};

/// A row of `items`, as stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
  pub id: i32,
  #[serde(flatten)]
  pub sealed: Sealed,
}

/// The encrypted columns of an item, in the format of its box.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Sealed {
  V1(SealedV1),
  V2(SealedV2),
}

/// See [`crate::crypto`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedV1 {
  pub description_encrypted: String,
  pub text_encrypted: String,
}

/// See [`crate::crypto::v2`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedV2 {
  pub item_uid: String,
  pub payload: String,
}

impl Sealed {
  /// Changes whenever the item is saved. Writes name the revision they are based
  /// on, so that a stale tab can't overwrite newer data.
  pub fn revision(&self) -> String {
    match self {
      Self::V1(old) => format!(
        "{}.{}",
        revision(&old.description_encrypted),
        revision(&old.text_encrypted)
      ),
      Self::V2(new) => v2::payload_revision(&new.payload).to_owned(),
    }
  }

  pub fn is_well_formed(&self) -> bool {
    match self {
      Self::V1(old) => {
        is_well_formed(&old.description_encrypted) && is_well_formed(&old.text_encrypted)
      }
      Self::V2(new) => new.is_well_formed(),
    }
  }
}

impl SealedV2 {
  pub fn is_well_formed(&self) -> bool {
    v2::is_uid(&self.item_uid) && v2::is_well_formed_payload(&self.payload)
  }
}

/// `POST /api/boxes/{box}/items`: add an item.
///
/// In a v2 box exactly one of the two envelope fields is set: the first item brings
/// the box's [`v2::KeyEnvelope`] with it, later ones name the one they were sealed under.
#[derive(Debug, Serialize, Deserialize)]
pub struct AddItem {
  /// Only for v1 boxes: id and [`Sealed::revision`] of the items the browser knows in
  /// this box. If the box has items and none of these is current, its passkey was
  /// probably changed in another tab, and the new item would be under the old one.
  #[serde(default)]
  pub known: Vec<(i32, String)>,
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
  /// For v2 boxes, as in [`AddItem`].
  #[serde(default)]
  pub expected_envelope_rev: Option<String>,
}

/// `POST /api/boxes/{box}/items/{item}/delete`.
#[derive(Debug, Serialize, Deserialize)]
pub struct DeleteItem {
  pub base: String,
  /// For v2 boxes, as in [`AddItem`].
  #[serde(default)]
  pub expected_envelope_rev: Option<String>,
}

/// `POST /api/boxes/{box}/migrate`: turn a v1 box into a v2 box, every item at once.
#[derive(Debug, Serialize, Deserialize)]
pub struct Migrate {
  pub key_envelope: String,
  pub items: Vec<ReplaceItem>,
}

/// `POST /api/boxes/{box}/rekey`: give a box a new passkey and a new key, and with them
/// every item new contents, in one transaction. A v1 box becomes a v2 box.
#[derive(Debug, Serialize, Deserialize)]
pub struct Rekey {
  pub key_envelope: String,
  /// Of the envelope being replaced. `None` for a v1 box.
  #[serde(default)]
  pub expected_envelope_rev: Option<String>,
  pub items: Vec<ReplaceItem>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ReplaceItem {
  pub id: i32,
  pub base: String,
  pub sealed: SealedV2,
}

pub type Reply<T> = Result<T, Refusal>;

/// Why a write was refused. Nothing was changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
  /// The item changed or disappeared since the browser loaded it.
  Changed,
  /// No such box (or it belongs to someone else).
  NoSuchBox,
  /// Not in the format the box is in. Boxes never go back to the old one.
  Malformed,
  /// Another tab has already turned this box into a v2 box.
  AlreadyMigrated,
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
      Self::AlreadyMigrated => {
        "This box got stronger encryption in another tab. Copy anything you typed, then reload the page."
      }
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
      id: 4,
      sealed: Sealed::V1(SealedV1 {
        description_encrypted: "aa-bb".to_owned(),
        text_encrypted: String::new(),
      }),
    };
    let json = serde_json::to_string(&item).unwrap();
    assert_eq!(
      json,
      r#"{"id":4,"description_encrypted":"aa-bb","text_encrypted":""}"#
    );
    assert_eq!(serde_json::from_str::<Item>(&json).unwrap(), item);
    assert_eq!(item.sealed.revision(), "aa.");

    let item = Item {
      id: 5,
      sealed: Sealed::V2(SealedV2 {
        item_uid: "ab".repeat(16),
        payload: format!("{}rest", "A".repeat(32)),
      }),
    };
    let json = serde_json::to_string(&item).unwrap();
    assert!(json.starts_with(r#"{"id":5,"item_uid":"abab"#), "{json}");
    assert_eq!(serde_json::from_str::<Item>(&json).unwrap(), item);
    assert_eq!(item.sealed.revision(), "A".repeat(32));
  }

  /// Tabs opened before v2 existed keep working on v1 boxes.
  #[test]
  fn requests_of_old_tabs_are_understood() {
    let add =
      r#"{"known":[[1,"a.b"]],"sealed":{"description_encrypted":"a-b","text_encrypted":""}}"#;
    let add: AddItem = serde_json::from_str(add).unwrap();
    assert!(matches!(add.sealed, Sealed::V1(_)) && add.initial_envelope.is_none());
    assert!(serde_json::from_str::<DeleteItem>(r#"{"base":"a.b"}"#).is_ok());
    // But they can't rekey, which would leave the box in the old format.
    assert!(serde_json::from_str::<Rekey>(r#"{"items":[]}"#).is_err());
  }
}
