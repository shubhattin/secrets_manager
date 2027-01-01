//! What a write to a box may do, decided from the box as it is while its row is locked.
//! No database here: [`super`] carries the decisions out.
//!
//! - Every write names what it is based on, and is refused if that has moved on.
//! - A box never goes back to the first format, and never mixes the two.
//! - Sending the same ciphertext again is a retry whose first answer got lost.

use std::collections::{HashMap, HashSet};

use vault_core::api::{AddItem, Item, Refusal, ReplaceItem, Reply, Sealed};
use vault_core::crypto::v2::KeyEnvelope;

pub const V1: i16 = 1;
pub const V2: i16 = 2;

/// A box with its row locked.
pub struct Current {
  pub version: i16,
  pub key_envelope: Option<String>,
  pub items: Vec<Item>,
}

impl Current {
  fn envelope(&self) -> Option<KeyEnvelope> {
    KeyEnvelope::parse(self.key_envelope.as_deref()?)
  }

  /// A v2 box only takes writes from tabs that know its current key.
  fn check_envelope(&self, expected: Option<&str>) -> Reply<()> {
    if self.version == V1 {
      return Ok(());
    }
    match (self.envelope(), expected) {
      (Some(envelope), Some(expected)) if envelope.envelope_revision() == expected => Ok(()),
      _ => Err(Refusal::Changed),
    }
  }

  fn item(&self, id: i32) -> Option<&Item> {
    self.items.iter().find(|item| item.id == id)
  }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Add {
  /// It is already there.
  Present(Item),
  Insert {
    sealed: Sealed,
    /// The box's first item brings its envelope, which makes it a v2 box.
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
  let new = match &sealed {
    Sealed::V1(_) if current.version != V1 => return Err(Refusal::Malformed),
    Sealed::V1(_) => None,
    // A v1 box can only become a v2 box while it is empty, or by `replace_all`.
    Sealed::V2(_) if current.version == V1 && initial.is_none() => return Err(Refusal::Malformed),
    Sealed::V2(new) => Some(new),
  };
  if let Some(item) = current.items.iter().find(|item| item.sealed == sealed) {
    return Ok(Add::Present(item.clone()));
  }
  let Some(new) = new else {
    let known: HashMap<i32, String> = request.known.into_iter().collect();
    let up_to_date = |item: &Item| known.get(&item.id) == Some(&item.sealed.revision());
    if !current.items.is_empty() && !current.items.iter().any(up_to_date) {
      return Err(Refusal::Changed);
    }
    return Ok(Add::Insert {
      sealed,
      envelope: None,
    });
  };
  let taken = |item: &Item| matches!(&item.sealed, Sealed::V2(old) if old.item_uid == new.item_uid);
  if current.items.iter().any(taken) {
    return Err(Refusal::Changed);
  }
  let envelope = match (current.key_envelope.is_some(), initial) {
    // Envelopes are only ever set on empty boxes: under items there must be theirs.
    (false, Some(initial)) if current.items.is_empty() => Some(initial.to_stored()),
    // The first item arrived, or was deleted again: still the same key.
    (true, Some(initial)) if current.envelope().as_ref() == Some(&initial) => None,
    (true, None) => {
      current.check_envelope(request.expected_envelope_rev.as_deref())?;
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
  pub expected_envelope_rev: Option<String>,
  pub to: Option<Sealed>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
  /// It is already so.
  Nothing,
  Write(Sealed),
  Delete {
    /// An empty box has no key: its next first item brings a new one.
    clear_envelope: bool,
  },
}

pub fn change(current: &Current, change: Change) -> Reply<Action> {
  if let Some(to) = &change.to {
    let version = match to {
      Sealed::V1(_) => V1,
      Sealed::V2(_) => V2,
    };
    if version != current.version || !to.is_well_formed() {
      return Err(Refusal::Malformed);
    }
  }
  let item = current.item(change.id).ok_or(Refusal::Changed)?;
  if change.to.as_ref() == Some(&item.sealed) {
    return Ok(Action::Nothing);
  }
  current.check_envelope(change.expected_envelope_rev.as_deref())?;
  if item.sealed.revision() != change.base {
    return Err(Refusal::Changed);
  }
  let Some(to) = change.to else {
    return Ok(Action::Delete {
      clear_envelope: current.version == V2 && current.items.len() == 1,
    });
  };
  if !same_uid(&item.sealed, &to) {
    return Err(Refusal::Malformed);
  }
  Ok(Action::Write(to))
}

/// An item keeps its `item_uid` for good.
fn same_uid(old: &Sealed, new: &Sealed) -> bool {
  match (old, new) {
    (Sealed::V2(old), Sealed::V2(new)) => old.item_uid == new.item_uid,
    _ => true,
  }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Why {
  /// The same passkey in the new format.
  Migrate,
  /// A new passkey; the field of [`vault_core::api::Rekey`].
  Rekey {
    expected_envelope_rev: Option<String>,
  },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Replace {
  /// It is already so.
  Nothing,
  /// Write all items and this envelope, as version 2.
  All { envelope: String },
}

/// Replace a box's key and the contents of exactly the items it has: one left out could
/// never be opened again.
pub fn replace_all(
  current: &Current,
  why: &Why,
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
  if current.version == V2 && current.envelope().as_ref() == Some(&envelope) {
    return Ok(Replace::Nothing);
  }
  match why {
    Why::Migrate if current.version != V1 => return Err(Refusal::AlreadyMigrated),
    Why::Migrate => {}
    // The tab saw a v2 box, but there is none.
    Why::Rekey {
      expected_envelope_rev: Some(_),
    } if current.version == V1 => return Err(Refusal::Changed),
    Why::Rekey {
      expected_envelope_rev,
    } => current.check_envelope(expected_envelope_rev.as_deref())?,
  }
  // The box keeps its name in the additional data, whatever its passkey.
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
    if !same_uid(&old.sealed, &Sealed::V2(new.sealed.clone())) {
      return Err(Refusal::Malformed);
    }
  }
  Ok(Replace::All {
    envelope: envelope.to_stored(),
  })
}
