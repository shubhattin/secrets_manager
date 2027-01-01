//! What a write to a box may do, decided from the box as it is while its row is locked.
//! No database here: [`super`] carries the decisions out.
//!
//! - Every write names what it is based on (the item revision and the box's envelope
//!   revision), and is refused if either has moved on.
//! - A box has a `key_envelope` exactly as long as it has items: the first item brings
//!   it, deleting the last one clears it.
//! - Sending the same ciphertext or envelope again is a retry whose first answer got lost.

use std::collections::HashSet;

use vault_core::api::{AddItem, Item, Refusal, ReplaceItem, Reply, Sealed};
use vault_core::crypto::v2::KeyEnvelope;

/// A box with its row locked.
pub struct Current {
  pub key_envelope: Option<String>,
  pub items: Vec<Item>,
}

impl Current {
  fn envelope(&self) -> Option<KeyEnvelope> {
    KeyEnvelope::parse(self.key_envelope.as_deref()?)
  }

  /// Only takes writes from tabs that know the box's current key.
  fn check_envelope(&self, expected: &str) -> Reply<()> {
    match self.envelope() {
      Some(envelope) if envelope.envelope_revision() == expected => Ok(()),
      _ => Err(Refusal::Changed),
    }
  }

  fn item(&self, id: i32) -> Option<&Item> {
    self.items.iter().find(|item| item.id == id)
  }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Add {
  /// It is already there (retry whose first answer got lost).
  Present(Item),
  Insert {
    sealed: Sealed,
    /// The box's first item brings its envelope.
    envelope: Option<String>,
  },
}

pub fn add(current: &Current, request: AddItem) -> Reply<Add> {
  let sealed = request.sealed;
  if !sealed.is_well_formed() {
    return Err(Refusal::Malformed);
  }
  let initial = match &request.initial_envelope {
    Some(envelope) => Some(KeyEnvelope::parse(envelope).ok_or(Refusal::Malformed)?),
    None => None,
  };
  if let Some(item) = current.items.iter().find(|item| item.sealed == sealed) {
    return Ok(Add::Present(item.clone()));
  }
  if current
    .items
    .iter()
    .any(|item| item.sealed.item_uid == sealed.item_uid)
  {
    return Err(Refusal::Changed);
  }
  let envelope = match (current.key_envelope.is_some(), initial) {
    // Envelopes are only ever set on empty boxes: under items there must be theirs.
    (false, Some(initial)) if current.items.is_empty() => Some(initial.to_stored()),
    // The first item arrived, or was deleted again: still the same key.
    (true, Some(initial)) if current.envelope().as_ref() == Some(&initial) => None,
    (true, None) => {
      let expected = request
        .expected_envelope_rev
        .as_deref()
        .ok_or(Refusal::Changed)?;
      current.check_envelope(expected)?;
      None
    }
    _ => return Err(Refusal::Changed),
  };
  Ok(Add::Insert { sealed, envelope })
}

/// New contents for an item, or its removal (`to: None`).
pub struct Change {
  pub id: i32,
  /// [`Sealed::revision`] the change is based on.
  pub base: String,
  pub expected_envelope_rev: String,
  pub to: Option<Sealed>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
  /// It is already so (retry).
  Nothing(Item),
  Write(Sealed),
  Delete {
    /// An empty box has no key: its next first item brings a new one.
    clear_envelope: bool,
  },
}

pub fn change(current: &Current, change: Change) -> Reply<Action> {
  if let Some(to) = &change.to
    && !to.is_well_formed()
  {
    return Err(Refusal::Malformed);
  }
  let item = current.item(change.id).ok_or(Refusal::Changed)?;
  if change.to.as_ref() == Some(&item.sealed) {
    return Ok(Action::Nothing(item.clone()));
  }
  current.check_envelope(&change.expected_envelope_rev)?;
  if item.sealed.revision() != change.base {
    return Err(Refusal::Changed);
  }
  let Some(to) = change.to else {
    return Ok(Action::Delete {
      clear_envelope: current.items.len() == 1,
    });
  };
  if item.sealed.item_uid != to.item_uid {
    return Err(Refusal::Malformed);
  }
  Ok(Action::Write(to))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Replace {
  /// It is already so (retry).
  Nothing,
  /// Write all items and this envelope.
  All { envelope: String },
}

/// Replace a box's key and the contents of exactly the items it has: one left out could
/// never be opened again.
pub fn replace_all(
  current: &Current,
  expected_envelope_rev: &str,
  key_envelope: &str,
  items: &[ReplaceItem],
) -> Reply<Replace> {
  let envelope = KeyEnvelope::parse(key_envelope).ok_or(Refusal::Malformed)?;
  let mut ids = HashSet::new();
  let mut uids = HashSet::new();
  let well_formed = items.iter().all(|item| {
    item.sealed.is_well_formed() && ids.insert(item.id) && uids.insert(&item.sealed.item_uid)
  });
  if !well_formed {
    return Err(Refusal::Malformed);
  }
  if current.envelope().as_ref() == Some(&envelope) {
    return Ok(Replace::Nothing);
  }
  current.check_envelope(expected_envelope_rev)?;
  // The box keeps its `box_uid` in the additional data, whatever its passkey.
  if let Some(old) = current.envelope()
    && old.box_uid() != envelope.box_uid()
  {
    return Err(Refusal::Malformed);
  }
  // An empty box has no key: an envelope here would belong to nothing, and no later
  // first item could bring its own.
  if current.items.is_empty() || items.len() != current.items.len() {
    return Err(Refusal::Changed);
  }
  for new in items {
    let old = current.item(new.id).ok_or(Refusal::Changed)?;
    if old.sealed.revision() != new.base {
      return Err(Refusal::Changed);
    }
    if old.sealed.item_uid != new.sealed.item_uid {
      return Err(Refusal::Malformed);
    }
  }
  Ok(Replace::All {
    envelope: envelope.to_stored(),
  })
}
