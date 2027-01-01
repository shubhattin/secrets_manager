//! What the export dialog holds, and the rules for what may change it. Nothing here
//! touches the page or waits for anything, so its tests run without a browser.

use std::collections::VecDeque;

use vault_core::api::ExportedBox;
use vault_core::crypto::v2::{BoxDek, KeyEnvelope};

use crate::vault::Passkey;

/// One box of the export.
pub struct Row {
  pub id: i32,
  /// As listed on the page, for a box that couldn't be read.
  pub name: String,
  /// As stored, once read.
  pub stored: Option<ExportedBox>,
  pub state: RowState,
  /// Passkeys already tried on it, so that none is tried twice.
  tried: Vec<Passkey>,
  /// The last passkey typed for it didn't open it.
  pub refused: bool,
}

pub enum RowState {
  /// Being read from the server.
  Loading,
  /// Couldn't be read; a message for the user.
  Failed(String),
  /// Nothing in it to open.
  Empty,
  /// Has items, and no passkey has opened it yet.
  Locked,
  Open {
    dek: BoxDek,
    passkey: Passkey,
  },
  /// Left out of `boxes/` by the user: only in `raw/vault.json`, or nowhere at all if
  /// it couldn't be read ([`Look::Missing`]).
  Skipped,
}

/// How a row looks: `#export li[data-state]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
  Loading,
  Failed,
  Empty,
  Trying,
  Locked,
  Ready,
  Skipped,
  /// Skipped after it couldn't be read: not in the export at all.
  Missing,
}

impl Look {
  pub fn attr(self) -> &'static str {
    match self {
      Self::Loading => "loading",
      Self::Failed => "failed",
      Self::Empty => "empty",
      Self::Trying => "trying",
      Self::Locked => "locked",
      Self::Ready => "ready",
      Self::Skipped => "skipped",
      Self::Missing => "missing",
    }
  }
}

/// A passkey to try on a box.
pub struct Attempt {
  pub id: i32,
  pub passkey: Passkey,
  pub envelope: KeyEnvelope,
  /// Typed for this box, rather than brought from elsewhere.
  pub typed: bool,
}

#[derive(Default)]
pub struct Export {
  /// Changes whenever the dialog is reset: whatever waits for the one before must stop.
  pub epoch: u32,
  pub rows: Vec<Row>,
  /// Passkeys that opened a box here, newest first, tried on every box still locked.
  passkeys: Vec<Passkey>,
  queue: VecDeque<(i32, Passkey, bool)>,
  /// Whether attempts are being worked through.
  pub working: bool,
  /// Whether the zip is being made. Nothing changes meanwhile.
  pub saving: bool,
  /// When the boxes began to be read (UTC ms): the moment the export shows.
  pub started_at: i64,
}

/// What a box read from the server is to begin with.
fn state_of(stored: &ExportedBox) -> RowState {
  match (&stored.key_envelope, stored.items.is_empty()) {
    (_, true) => RowState::Empty,
    (Some(_), false) => RowState::Locked,
    // Items, but nothing to open them with: skipping keeps their raw copy.
    (None, false) => RowState::Failed(
      "Its key is missing, so no passkey can open it. Skip it to keep its raw copy.".to_owned(),
    ),
  }
}

impl Export {
  /// Forget everything, keys and passkeys included. `boxes` are the ids and names on
  /// the page.
  pub fn reset(&mut self, boxes: &[(i32, String)]) {
    *self = Self {
      epoch: self.epoch.wrapping_add(1),
      rows: boxes
        .iter()
        .map(|(id, name)| Row {
          id: *id,
          name: name.clone(),
          stored: None,
          state: RowState::Loading,
          tried: Vec::new(),
          refused: false,
        })
        .collect(),
      ..Self::default()
    };
  }

  /// Whether it holds anything secret: keys, or passkeys, tried or waiting, right or
  /// wrong (a wrong one may be another box's).
  pub fn holds_secrets(&self) -> bool {
    !self.passkeys.is_empty()
      || !self.queue.is_empty()
      || self
        .rows
        .iter()
        .any(|row| matches!(row.state, RowState::Open { .. }) || !row.tried.is_empty())
  }

  pub fn row(&self, id: i32) -> Option<&Row> {
    self.rows.iter().find(|row| row.id == id)
  }

  fn row_mut(&mut self, id: i32) -> Option<&mut Row> {
    self.rows.iter_mut().find(|row| row.id == id)
  }

  /// The box as read from the server, or why it couldn't be. `known` are the
  /// passkeys to try on it, from the keyring.
  pub fn loaded(&mut self, id: i32, read: Result<ExportedBox, String>, known: &[Passkey]) {
    let Some(row) = self.row_mut(id) else { return };
    if matches!(row.state, RowState::Skipped) && row.stored.is_none() {
      // Skipped while it was on its way: it still goes into the raw copy.
      row.stored = read.ok();
      return;
    }
    if !matches!(row.state, RowState::Loading | RowState::Failed(_)) {
      return;
    }
    row.state = match read {
      Err(message) => RowState::Failed(message),
      Ok(stored) => {
        let state = state_of(&stored);
        row.stored = Some(stored);
        state
      }
    };
    if matches!(row.state, RowState::Locked) {
      let mut all: Vec<Passkey> = self.passkeys.clone();
      all.extend(known.iter().cloned());
      for passkey in all {
        self.queue.push_back((id, passkey, false));
      }
    }
  }

  /// Read it again.
  pub fn retry(&mut self, id: i32) {
    if self.saving {
      return;
    }
    if let Some(row) = self.row_mut(id)
      && matches!(row.state, RowState::Failed(_))
    {
      row.state = RowState::Loading;
    }
  }

  /// A passkey typed for one box; tried before anything else.
  pub fn typed(&mut self, id: i32, passkey: Passkey) {
    if self.saving {
      return;
    }
    if let Some(row) = self.row_mut(id) {
      row.refused = false;
      // Typed again after a refusal: try it again.
      row.tried.retain(|tried| *tried != passkey);
      self.queue.push_front((id, passkey, true));
    }
  }

  /// The next passkey to try, on a box that is still locked and hasn't had it yet.
  pub fn next_attempt(&mut self) -> Option<Attempt> {
    while let Some((id, passkey, typed)) = self.queue.pop_front() {
      let Some(row) = self.row_mut(id) else {
        continue;
      };
      let envelope = row
        .stored
        .as_ref()
        .and_then(|stored| KeyEnvelope::parse(stored.key_envelope.as_deref()?));
      if !matches!(row.state, RowState::Locked) || row.tried.contains(&passkey) {
        continue;
      }
      row.tried.push(passkey.clone());
      let Some(envelope) = envelope else {
        row.state = RowState::Failed("Its key is damaged, so no passkey can open it.".to_owned());
        continue;
      };
      return Some(Attempt {
        id,
        passkey,
        envelope,
        typed,
      });
    }
    None
  }

  /// `attempt` opened its box. Its passkey is tried on every box still locked.
  pub fn opened(&mut self, attempt: Attempt, dek: BoxDek) {
    let Attempt { id, passkey, .. } = attempt;
    let Some(row) = self.row_mut(id) else { return };
    if !matches!(row.state, RowState::Locked) {
      return;
    }
    row.state = RowState::Open {
      dek,
      passkey: passkey.clone(),
    };
    row.refused = false;
    if !self.passkeys.contains(&passkey) {
      self.passkeys.insert(0, passkey.clone());
      for row in &self.rows {
        if matches!(row.state, RowState::Locked) && !row.tried.contains(&passkey) {
          self.queue.push_back((row.id, passkey.clone(), false));
        }
      }
    }
  }

  /// `attempt` didn't open its box.
  pub fn refused(&mut self, attempt: &Attempt) {
    if attempt.typed
      && let Some(row) = self.row_mut(attempt.id)
    {
      row.refused = true;
    }
  }

  /// Whether anything is still to be tried on `id`.
  fn pending(&self, id: i32) -> bool {
    self.queue.iter().any(|(queued, passkey, _)| {
      *queued == id && self.row(id).is_some_and(|row| !row.tried.contains(passkey))
    })
  }

  /// Leave a box out of `boxes/`, or take it back in.
  pub fn skip(&mut self, id: i32, skip: bool) {
    if self.saving {
      return;
    }
    let Some(row) = self.row_mut(id) else { return };
    match (&row.state, skip) {
      (RowState::Skipped, false) => {
        row.state = row.stored.as_ref().map_or(RowState::Loading, state_of);
        row.tried.clear();
        if matches!(row.state, RowState::Locked) {
          let known = self.passkeys.clone();
          for passkey in known {
            self.queue.push_back((id, passkey, false));
          }
        }
      }
      (
        RowState::Loading | RowState::Locked | RowState::Failed(_) | RowState::Open { .. },
        true,
      ) => {
        row.state = RowState::Skipped;
        row.refused = false;
      }
      _ => {}
    }
  }

  pub fn look(&self, id: i32, working_on: Option<i32>) -> Option<Look> {
    let row = self.row(id)?;
    Some(match &row.state {
      RowState::Loading => Look::Loading,
      RowState::Failed(_) => Look::Failed,
      RowState::Empty => Look::Empty,
      RowState::Locked if working_on == Some(id) || self.pending(id) => Look::Trying,
      RowState::Locked => Look::Locked,
      RowState::Open { .. } => Look::Ready,
      RowState::Skipped if row.stored.is_none() => Look::Missing,
      RowState::Skipped => Look::Skipped,
    })
  }

  /// Every box is settled: open, empty, or left out. Nothing is still to be tried,
  /// and at least one box was read.
  pub fn can_save(&self) -> bool {
    self.rows.iter().any(|row| row.stored.is_some())
      && !self.saving
      && self.rows.iter().all(|row| {
        matches!(
          row.state,
          RowState::Open { .. } | RowState::Empty | RowState::Skipped
        )
      })
  }
}

#[cfg(test)]
mod tests {
  use std::rc::Rc;

  use vault_core::api::{Item, Sealed};
  use vault_core::crypto::v2::{self, KdfParams, Kek};
  use zeroize::Zeroizing;

  use super::*;

  fn passkey(text: &str) -> Passkey {
    Rc::new(Zeroizing::new(text.to_owned()))
  }

  fn stored(id: i32, items: usize) -> ExportedBox {
    let envelope = v2::wrap_dek_checked(
      &BoxDek::new([1; 32]),
      &Kek::new([2; 32]),
      &v2::uid([id as u8; 16]),
      KdfParams::default(),
      [3; 16],
      [4; 24],
    )
    .unwrap();
    ExportedBox {
      id,
      name: format!("box {id}"),
      key_envelope: (items > 0).then(|| envelope.to_stored()),
      created_at: None,
      updated_at: None,
      items: (0..items)
        .map(|i| Item {
          id: i as i32,
          sealed: Sealed {
            item_uid: v2::uid([9; 16]),
            payload: String::new(),
          },
          created_at: None,
          updated_at: None,
        })
        .collect(),
    }
  }

  fn dek() -> BoxDek {
    BoxDek::new([1; 32])
  }

  fn boxes(ids: &[i32]) -> Vec<(i32, String)> {
    ids.iter().map(|id| (*id, format!("box {id}"))).collect()
  }

  #[test]
  fn a_refused_passkey_still_counts_as_a_secret() {
    let mut export = Export::default();
    export.reset(&boxes(&[1]));
    export.loaded(1, Ok(stored(1, 1)), &[]);
    export.typed(1, passkey("another box's"));
    let attempt = export.next_attempt().unwrap();
    export.refused(&attempt);
    assert!(export.holds_secrets());
  }

  #[test]
  fn items_without_a_key_are_not_empty_and_a_loading_box_can_be_skipped() {
    let mut export = Export::default();
    export.reset(&boxes(&[1, 2]));
    let mut keyless = stored(1, 2);
    keyless.key_envelope = None;
    export.loaded(1, Ok(keyless), &[]);
    assert_eq!(export.look(1, None), Some(Look::Failed));
    export.skip(1, true);
    assert_eq!(export.look(1, None), Some(Look::Skipped));

    export.skip(2, true);
    assert_eq!(export.look(2, None), Some(Look::Missing));
    export.loaded(2, Ok(stored(2, 1)), &[]);
    assert_eq!(
      export.look(2, None),
      Some(Look::Skipped),
      "arrived after all"
    );
    assert!(export.can_save());
  }

  #[test]
  fn nothing_changes_while_saving() {
    let mut export = Export::default();
    export.reset(&boxes(&[1, 2]));
    export.loaded(1, Ok(stored(1, 1)), &[]);
    export.loaded(2, Ok(stored(2, 1)), &[]);
    export.skip(1, true);
    export.skip(2, true);
    export.saving = true;
    export.skip(1, false);
    export.typed(2, passkey("x"));
    assert_eq!(export.look(1, None), Some(Look::Skipped));
    assert!(export.next_attempt().is_none());
  }

  #[test]
  fn a_box_that_could_not_be_read_is_missing_and_one_box_must_be_read() {
    let mut export = Export::default();
    export.reset(&boxes(&[1, 2]));
    export.loaded(1, Err("offline".to_owned()), &[]);
    export.loaded(2, Err("offline".to_owned()), &[]);
    export.skip(1, true);
    export.skip(2, true);
    assert_eq!(export.look(1, None), Some(Look::Missing));
    assert!(!export.can_save(), "nothing was read");
    export.skip(2, false);
    export.loaded(2, Ok(stored(2, 0)), &[]);
    assert!(export.can_save());
  }

  #[test]
  fn known_passkeys_are_tried_once_on_each_locked_box() {
    let mut export = Export::default();
    export.reset(&boxes(&[1, 2, 3]));
    let known = [passkey("a"), passkey("b")];
    export.loaded(1, Ok(stored(1, 2)), &known);
    export.loaded(2, Ok(stored(2, 0)), &known);
    export.loaded(3, Err("offline".to_owned()), &known);
    assert_eq!(export.look(1, None), Some(Look::Trying));
    assert_eq!(export.look(2, None), Some(Look::Empty));
    assert_eq!(export.look(3, None), Some(Look::Failed));

    let first = export.next_attempt().unwrap();
    assert_eq!((first.id, first.passkey.as_str()), (1, "a"));
    export.refused(&first);
    assert!(!export.row(1).unwrap().refused, "not typed, so no message");
    let second = export.next_attempt().unwrap();
    assert_eq!(second.passkey.as_str(), "b");
    export.refused(&second);
    assert!(export.next_attempt().is_none());
    assert_eq!(export.look(1, None), Some(Look::Locked));
    assert!(!export.can_save());
  }

  #[test]
  fn a_passkey_that_opens_one_box_is_tried_on_the_others() {
    let mut export = Export::default();
    export.reset(&boxes(&[1, 2]));
    export.loaded(1, Ok(stored(1, 1)), &[]);
    export.loaded(2, Ok(stored(2, 1)), &[]);
    export.typed(1, passkey("shared"));
    let attempt = export.next_attempt().unwrap();
    assert!(attempt.typed);
    export.opened(attempt, dek());
    assert_eq!(export.look(1, None), Some(Look::Ready));
    let next = export.next_attempt().unwrap();
    assert_eq!(
      (next.id, next.passkey.as_str(), next.typed),
      (2, "shared", false)
    );
    export.opened(next, dek());
    assert!(export.can_save());
    assert!(export.holds_secrets());
  }

  #[test]
  fn a_wrong_typed_passkey_is_reported_and_can_be_typed_again() {
    let mut export = Export::default();
    export.reset(&boxes(&[1]));
    export.loaded(1, Ok(stored(1, 1)), &[]);
    export.typed(1, passkey("typo"));
    let attempt = export.next_attempt().unwrap();
    export.refused(&attempt);
    assert!(export.row(1).unwrap().refused);
    export.typed(1, passkey("typo"));
    assert!(!export.row(1).unwrap().refused);
    assert!(export.next_attempt().is_some());
  }

  #[test]
  fn skipping_settles_a_box_and_taking_it_back_locks_it_again() {
    let mut export = Export::default();
    export.reset(&boxes(&[1, 2]));
    export.loaded(1, Ok(stored(1, 1)), &[]);
    export.loaded(2, Err("offline".to_owned()), &[]);
    export.skip(1, true);
    export.skip(2, true);
    assert!(export.can_save());
    assert_eq!(export.look(1, None), Some(Look::Skipped));
    export.skip(1, false);
    assert_eq!(export.look(1, None), Some(Look::Locked));
    export.skip(2, false);
    assert_eq!(export.look(2, None), Some(Look::Loading));
    assert!(!export.can_save());
  }

  #[test]
  fn resetting_forgets_keys_and_passkeys() {
    let mut export = Export::default();
    export.reset(&boxes(&[1]));
    export.loaded(1, Ok(stored(1, 1)), &[passkey("a")]);
    let attempt = export.next_attempt().unwrap();
    export.opened(attempt, dek());
    let epoch = export.epoch;
    export.reset(&boxes(&[1]));
    assert!(!export.holds_secrets());
    assert_ne!(export.epoch, epoch);
    assert_eq!(export.look(1, None), Some(Look::Loading));
  }
}
