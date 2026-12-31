//! Bodies of `/api/boxes/*`. Everything secret in them is already encrypted.
//!
//! Endpoints answer 200 with a [`Reply`]; other statuses mean the request never got
//! that far (401: signed out).

use serde::{Deserialize, Serialize};

use crate::crypto::{is_well_formed, revision};

/// A row of `items`, as stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
  pub id: i32,
  #[serde(flatten)]
  pub sealed: Sealed,
}

/// The two encrypted columns of an item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
  pub description_encrypted: String,
  pub text_encrypted: String,
}

impl Sealed {
  /// Changes whenever the item is saved. Writes name the revision they are based
  /// on, so that a stale tab can't overwrite newer data.
  pub fn revision(&self) -> String {
    format!(
      "{}.{}",
      revision(&self.description_encrypted),
      revision(&self.text_encrypted)
    )
  }

  pub fn is_well_formed(&self) -> bool {
    is_well_formed(&self.description_encrypted) && is_well_formed(&self.text_encrypted)
  }
}

/// `POST /api/boxes/{box}/items`: add an item.
#[derive(Debug, Serialize, Deserialize)]
pub struct AddItem {
  /// Id and [`Sealed::revision`] of the items the browser knows in this box. If
  /// the box has items and none of these is current, its passkey was probably
  /// changed in another tab, and the new item would be under the old one.
  pub known: Vec<(i32, String)>,
  pub sealed: Sealed,
}

/// `POST /api/boxes/{box}/items/{item}`: replace an item's contents.
#[derive(Debug, Serialize, Deserialize)]
pub struct EditItem {
  /// [`Sealed::revision`] of the item being replaced.
  pub base: String,
  pub sealed: Sealed,
}

/// `POST /api/boxes/{box}/items/{item}/delete`.
#[derive(Debug, Serialize, Deserialize)]
pub struct DeleteItem {
  pub base: String,
}

/// `POST /api/boxes/{box}/rekey`: replace every item of a box in one transaction.
#[derive(Debug, Serialize, Deserialize)]
pub struct Rekey {
  pub items: Vec<RekeyItem>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RekeyItem {
  pub id: i32,
  pub base: String,
  pub sealed: Sealed,
}

pub type Reply<T> = Result<T, Refusal>;

/// Why a write was refused. Nothing was changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
  /// The item changed or disappeared since the browser loaded it.
  Changed,
  /// No such box (or it belongs to someone else).
  NoSuchBox,
  /// Not in the format of [`crate::crypto`].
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
      id: 4,
      sealed: Sealed {
        description_encrypted: "aa-bb".to_owned(),
        text_encrypted: String::new(),
      },
    };
    let json = serde_json::to_string(&item).unwrap();
    assert_eq!(
      json,
      r#"{"id":4,"description_encrypted":"aa-bb","text_encrypted":""}"#
    );
    assert_eq!(serde_json::from_str::<Item>(&json).unwrap(), item);
    assert_eq!(item.sealed.revision(), "aa.");
  }
}
