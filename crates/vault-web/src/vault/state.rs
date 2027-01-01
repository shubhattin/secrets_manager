//! What the open box holds in memory, and the rules for what may change it. Nothing here
//! touches the page or waits for anything, so its tests run without a browser.

use std::cmp::Ordering;
use std::rc::Rc;

use vault_core::api::{Item, ReplaceItem, Sealed};
use vault_core::crypto::key_file::KeyFile;
use vault_core::crypto::v2::{self, BoxDek, KeyEnvelope};
use zeroize::Zeroizing;

use crate::dom::random;

/// How many passkeys are tried on each box. Every try takes a moment (Argon2id).
const KEYRING_MAX: usize = 3;

/// Wiped from memory when dropped.
pub type Secret = Zeroizing<String>;

/// Exactly as typed.
pub type Passkey = Rc<Secret>;

/// What opens items in a box. It stays together with the envelope it was unwrapped
/// from: a write must name the key that sealed it, not whichever one the box has by now.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
  pub dek: BoxDek,
  pub envelope: Rc<KeyEnvelope>,
}

impl Key {
  pub fn new(dek: BoxDek, envelope: KeyEnvelope) -> Self {
    Self {
      dek,
      envelope: Rc::new(envelope),
    }
  }

  pub fn envelope(&self) -> &KeyEnvelope {
    &self.envelope
  }

  /// For writes to a box that has items.
  pub fn envelope_revision(&self) -> String {
    self.envelope.envelope_revision()
  }

  /// An item's name and text.
  pub fn open(&self, sealed: &Sealed) -> Option<(Secret, Secret)> {
    let (name, text) = v2::open_item(
      &sealed.payload,
      &self.dek,
      self.envelope.box_uid(),
      &sealed.item_uid,
    )
    .ok()?;
    Some((Zeroizing::new(name), Zeroizing::new(text)))
  }

  /// Encrypt an item; `old` is what it was before, if it isn't new.
  pub fn seal(&self, old: Option<&Sealed>, name: &str, text: &str) -> Option<Sealed> {
    seal_item(&self.dek, self.envelope.box_uid(), old, name, text)
  }
}

pub fn seal_item(
  dek: &BoxDek,
  box_uid: &str,
  old: Option<&Sealed>,
  name: &str,
  text: &str,
) -> Option<Sealed> {
  let item_uid = match old {
    Some(old) => old.item_uid.clone(),
    None => v2::uid(random()),
  };
  let payload = v2::seal_item_checked(name, text, dek, box_uid, &item_uid, random())?;
  Some(Sealed { item_uid, payload })
}

#[derive(Default)]
pub struct State {
  /// The box on the page; 0 on other pages.
  pub box_id: i32,
  /// The box's key, which its passkey unwraps. `None` until the first item's passkey is chosen.
  pub envelope: Option<KeyEnvelope>,
  /// Box timestamps (UTC ms), `None` for legacy rows without dates.
  pub box_created: Option<i64>,
  pub box_updated: Option<i64>,
  /// Items not yet opened (either locked, or damaged if the box is open).
  pub sealed: Vec<Item>,
  pub open: Vec<Entry>,
  /// What new items get: the key this box was opened with.
  pub key: Option<Key>,
  /// The passkey `key` comes from. `None` with a key from a key file: then the box is
  /// read-only until it gets a new passkey ([`State::read_only`]).
  pub passkey: Option<Passkey>,
  /// The last few passkeys that have worked since the last lock, newest first, to be
  /// tried on each box.
  pub keyring: Vec<Passkey>,
  /// Unsaved typing from before the box locked itself.
  pub drafts: Vec<Draft>,
  /// What the last failed save sent. Sending exactly that again lets the server
  /// recognize a save that did arrive.
  pub unanswered: Option<Unanswered>,
  /// Opened with a key file from before the box's latest passkey. Items it can't read
  /// may be newer than it rather than damaged, so none may be deleted.
  pub key_file_stale: bool,
  pub last_input: f64,
  /// Changes when the box is locked or another one is shown. Whatever waited for a key
  /// meanwhile must not open anything any more.
  pub epoch: u32,
}

/// An unsaved edit, encrypted like the item it belongs to.
pub struct Draft {
  /// `None` for a new item.
  pub item: Option<i32>,
  pub sealed: Sealed,
}

/// A [`Draft`], readable again.
pub struct Restored {
  pub item: Option<i32>,
  pub name: Secret,
  pub text: Secret,
}

pub struct Unanswered {
  pub box_id: i32,
  pub item: Option<i32>,
  pub key: Key,
  pub sealed: Sealed,
}

pub struct Entry {
  pub item: Item,
  pub name: Secret,
  pub text: Secret,
  pub key: Key,
}

/// What came of trying a passkey.
#[derive(Debug, PartialEq, Eq)]
pub enum Opened {
  Yes,
  WrongPasskey,
  /// The box got another key while this one was being derived.
  NewKey,
  /// Locked, or on another page, since this began.
  Gone,
  /// The passkey couldn't be tried. A message for the user.
  Failed(String),
}

/// What came of trying a key file.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyFileOpened {
  Yes,
  /// It is for another box.
  OtherBox,
  /// It is from before the box's passkey was changed.
  Stale,
  /// It is for this box and its key, yet opens nothing: edited, or every item damaged.
  WrongKey,
  /// The box's own envelope is damaged, so nothing says which box this is.
  NoEnvelope,
  /// Locked, opened otherwise, or on another page since this began.
  Gone,
}

/// Sort order for boxes or items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortBy {
  Default,
  Name,
  Updated,
  Created,
}

impl SortBy {
  pub fn parse(raw: &str) -> Self {
    match raw {
      "name" => Self::Name,
      "updated" => Self::Updated,
      "created" => Self::Created,
      _ => Self::Default,
    }
  }
}

/// Descending order for optional timestamps, placing `None` (`NULL`) last.
pub fn cmp_desc_nulls_last(a: Option<i64>, b: Option<i64>) -> Ordering {
  match (a, b) {
    (Some(a), Some(b)) => b.cmp(&a),
    (Some(_), None) => Ordering::Less,
    (None, Some(_)) => Ordering::Greater,
    (None, None) => Ordering::Equal,
  }
}

impl State {
  /// Open the sealed items that `key` fits; returns how many.
  pub fn open_with(&mut self, key: &Key) -> usize {
    let before = self.sealed.len();
    for item in std::mem::take(&mut self.sealed) {
      match key.open(&item.sealed) {
        Some((name, text)) => self.open.push(Entry {
          item,
          name,
          text,
          key: key.clone(),
        }),
        None => self.sealed.push(item),
      }
    }
    self.open.sort_by_key(|entry| entry.item.id);
    before - self.sealed.len()
  }

  /// `passkey` worked, and led to `key`.
  pub fn remember(&mut self, key: Key, passkey: &Passkey) {
    if self.key.is_none() {
      self.key = Some(key);
      self.passkey = Some(passkey.clone());
    }
    self.keyring.retain(|known| known != passkey);
    self.keyring.insert(0, passkey.clone());
    self.keyring.truncate(KEYRING_MAX);
  }

  /// Whether the box is no longer as it was at `epoch`, with the envelope `used`.
  pub fn moved_on(&self, used: &KeyEnvelope, epoch: u32) -> Option<Opened> {
    match &self.envelope {
      Some(now) if used != now && used.box_uid() == now.box_uid() => Some(Opened::NewKey),
      now if Some(used) != now.as_ref() || self.epoch != epoch => Some(Opened::Gone),
      _ => None,
    }
  }

  /// Open the box with `key`, which `passkey` led to, unless the box has moved on since
  /// `epoch`. The key has been confirmed by the tag of its envelope, so the passkey is
  /// right even if every item in the box is damaged.
  pub fn accept(&mut self, key: Key, passkey: &Passkey, epoch: u32) -> Opened {
    if let Some(moved_on) = self.moved_on(key.envelope(), epoch) {
      return moved_on;
    }
    if self.read_only() {
      // Opened with a key file meanwhile: start over with the key that the envelope
      // vouches for, so that nothing opened with the file's key can be written.
      let items = self.open.drain(..).map(|entry| entry.item);
      self.sealed.extend(items);
      self.sealed.sort_by_key(|item| item.id);
      self.key = None;
      self.key_file_stale = false;
    }
    self.open_with(&key);
    self.remember(key, passkey);
    Opened::Yes
  }

  /// Open the box with the key in a key file, unless the box has moved on since
  /// `epoch`. Nothing confirms that key but the items it opens, so it has to open at
  /// least one. The box is read-only afterwards, until it has a new passkey.
  pub fn accept_key_file(&mut self, file: KeyFile, epoch: u32) -> KeyFileOpened {
    if self.epoch != epoch || self.key.is_some() {
      return KeyFileOpened::Gone;
    }
    let Some(envelope) = self.envelope.clone() else {
      // Only items name the box then: it is this one if they open.
      let opens = self.sealed.iter().any(|item| {
        let sealed = &item.sealed;
        v2::open_item(&sealed.payload, &file.dek, &file.box_uid, &sealed.item_uid).is_ok()
      });
      return match (self.sealed.is_empty(), opens) {
        (true, _) => KeyFileOpened::Gone,
        (false, true) => KeyFileOpened::NoEnvelope,
        (false, false) => KeyFileOpened::WrongKey,
      };
    };
    if file.box_uid != envelope.box_uid() {
      return KeyFileOpened::OtherBox;
    }
    let stale = file.envelope_rev != envelope.envelope_revision();
    let key = Key::new(file.dek, envelope);
    if self.open_with(&key) == 0 {
      return if stale {
        KeyFileOpened::Stale
      } else {
        KeyFileOpened::WrongKey
      };
    }
    self.key = Some(key);
    self.key_file_stale = stale;
    KeyFileOpened::Yes
  }

  /// Opened with a key file, and no new passkey yet: nothing may be written with a key
  /// that only a file vouches for.
  pub fn read_only(&self) -> bool {
    self.key.is_some() && self.passkey.is_none()
  }

  pub fn lock(&mut self) {
    self.epoch = self.epoch.wrapping_add(1);
    self.keyring.clear();
    self.key = None;
    self.passkey = None;
    self.unanswered = None;
    self.key_file_stale = false;
    let items = self.open.iter().map(|entry| entry.item.clone());
    self.sealed.extend(items);
    self.sealed.sort_by_key(|item| item.id);
    self.open.clear();
    if self.is_empty() && self.drafts.is_empty() {
      // Nothing was ever saved with it, or nothing is left: choose again.
      self.envelope = None;
    }
  }

  pub fn is_empty(&self) -> bool {
    self.open.is_empty() && self.sealed.is_empty()
  }

  pub fn entry(&self, id: i32) -> Option<&Entry> {
    self.open.iter().find(|entry| entry.item.id == id)
  }

  pub fn forget_item(&mut self, id: i32) {
    self.open.retain(|entry| entry.item.id != id);
    self.sealed.retain(|item| item.id != id);
    self.drafts.retain(|draft| draft.item != Some(id));
  }

  /// Order open item ids according to `sort`.
  pub fn sorted_open_ids(&self, sort: SortBy) -> Vec<i32> {
    let mut entries: Vec<&Entry> = self.open.iter().collect();
    match sort {
      SortBy::Default => entries.sort_by_key(|e| e.item.id),
      SortBy::Name => entries.sort_by(|a, b| {
        a.name
          .to_lowercase()
          .cmp(&b.name.to_lowercase())
          .then_with(|| a.item.id.cmp(&b.item.id))
      }),
      SortBy::Updated => entries.sort_by(|a, b| {
        cmp_desc_nulls_last(a.item.updated_at, b.item.updated_at)
          .then_with(|| a.item.id.cmp(&b.item.id))
      }),
      SortBy::Created => entries.sort_by(|a, b| {
        cmp_desc_nulls_last(a.item.created_at, b.item.created_at)
          .then_with(|| a.item.id.cmp(&b.item.id))
      }),
    }
    entries.into_iter().map(|e| e.item.id).collect()
  }

  /// The server has replaced the box's key `old` with `key`, and every item. If the box
  /// has been locked meanwhile, it stays locked.
  pub fn adopt(
    &mut self,
    box_id: i32,
    old: &KeyEnvelope,
    key: Key,
    passkey: &Passkey,
    new: &[ReplaceItem],
    updated_at: i64,
  ) {
    if (self.box_id, self.envelope.as_ref()) != (box_id, Some(old)) {
      return;
    }
    let sealed_now = |id: i32| {
      let new = new.iter().find(|new| new.id == id)?;
      Some(new.sealed.clone())
    };
    for entry in &mut self.open {
      if let Some(sealed) = sealed_now(entry.item.id) {
        entry.item.sealed = sealed;
        entry.key = key.clone();
      }
    }
    for item in &mut self.sealed {
      if let Some(sealed) = sealed_now(item.id) {
        item.sealed = sealed;
      }
    }
    self.envelope = Some(key.envelope().clone());
    self.box_updated = Some(updated_at);
    self.unanswered = None;
    self.key_file_stale = false;
    if self.key.take().is_some() {
      // Items still sealed now open, if the new key is theirs.
      self.open_with(&key);
      self.remember(key, passkey);
    } else {
      // Someone may be opening it right now, with the key that is no more.
      self.epoch = self.epoch.wrapping_add(1);
    }
  }

  /// Before [`State::adopt`]: unsaved typing kept while locked is sealed with `old`, the
  /// key about to go, so it is sealed again with `new`, or nothing could ever open it.
  /// `nonce` gives fresh random bytes.
  pub fn reseal_drafts(
    &mut self,
    box_id: i32,
    old: &Key,
    new: &Key,
    nonce: &mut dyn FnMut() -> [u8; v2::NONCE_LEN],
  ) {
    if (self.box_id, self.envelope.as_ref()) != (box_id, Some(old.envelope())) {
      return;
    }
    for draft in &mut self.drafts {
      let Some((name, text)) = old.open(&draft.sealed) else {
        continue;
      };
      let item_uid = &draft.sealed.item_uid;
      let (dek, box_uid) = (&new.dek, new.envelope.box_uid());
      let payload = v2::seal_item_checked(&name, &text, dek, box_uid, item_uid, nonce());
      if let Some(payload) = payload {
        draft.sealed.payload = payload;
      }
    }
  }

  /// Keep a saved item, unless the page has moved on to another box.
  pub fn store(&mut self, box_id: i32, entry: Entry) {
    if self.box_id != box_id {
      return;
    }
    if self.envelope.as_ref() != Some(entry.key.envelope()) {
      if self.key.is_some() || !self.is_empty() {
        // The box has another key since, so this isn't its latest state either.
        return;
      }
      // It was locked while its first item was being saved, which looked like an empty
      // box. But the item arrived, and its envelope with it.
      self.envelope = Some(entry.key.envelope().clone());
      self.epoch = self.epoch.wrapping_add(1);
    }
    if let Some(updated_at) = entry.item.updated_at {
      self.box_updated = Some(updated_at);
    }
    let id = entry.item.id;
    self.open.retain(|e| e.item.id != id);
    self.sealed.retain(|item| item.id != id);
    if self.key.is_some() {
      self.open.push(entry);
      self.open.sort_by_key(|e| e.item.id);
    } else {
      // Locked while it was being saved.
      self.sealed.push(entry.item);
      self.sealed.sort_by_key(|item| item.id);
    }
  }

  /// Take out the drafts that can be read now, and drop those that never will be: their
  /// key or their item is gone. Returns whether there were any of those.
  pub fn take_drafts(&mut self) -> (Vec<Restored>, bool) {
    let Some(key) = &self.key else {
      return (Vec::new(), false);
    };
    let (mut restored, mut lost) = (Vec::new(), false);
    for draft in std::mem::take(&mut self.drafts) {
      let has_place = draft.item.is_none_or(|id| self.entry(id).is_some());
      match key.open(&draft.sealed).filter(|_| has_place) {
        Some((name, text)) => restored.push(Restored {
          item: draft.item,
          name,
          text,
        }),
        None => lost = true,
      }
    }
    (restored, lost)
  }
}

#[cfg(test)]
mod tests {
  use vault_core::crypto::v2::{KdfParams, Kek};

  use super::*;

  const BOX: &str = "000102030405060708090a0b0c0d0e0f";

  fn passkey(text: &str) -> Passkey {
    Rc::new(Zeroizing::new(text.to_owned()))
  }

  fn new_key(n: u8) -> Key {
    new_key_of(BOX, n)
  }

  fn new_key_of(box_uid: &str, n: u8) -> Key {
    let (dek, kek) = (BoxDek::new([n; 32]), Kek::new([n; 32]));
    let params = KdfParams::default();
    let envelope = v2::wrap_dek_checked(&dek, &kek, box_uid, params, [n; 16], [n; 24]);
    Key::new(dek, envelope.unwrap())
  }

  fn seal(key: &Key, id: i32, name: &str, text: &str) -> Sealed {
    let n = u8::try_from(id).unwrap();
    let item_uid = v2::uid([n; 16]);
    let payload = v2::seal_item_checked(
      name,
      text,
      &key.dek,
      key.envelope.box_uid(),
      &item_uid,
      [n; 24],
    );
    Sealed {
      item_uid,
      payload: payload.unwrap(),
    }
  }

  fn item(key: &Key, id: i32) -> Item {
    Item {
      id,
      sealed: seal(key, id, "name", "text"),
      created_at: None,
      updated_at: None,
    }
  }

  fn entry(key: &Key, id: i32) -> Entry {
    Entry {
      item: item(key, id),
      name: Zeroizing::new("name".to_owned()),
      text: Zeroizing::new("text".to_owned()),
      key: key.clone(),
    }
  }

  fn replaced(key: &Key, ids: &[i32]) -> Vec<ReplaceItem> {
    ids
      .iter()
      .map(|id| ReplaceItem {
        id: *id,
        base: String::new(),
        sealed: seal(key, *id, "name", "text"),
      })
      .collect()
  }

  fn locked(envelope: &KeyEnvelope, items: &[(i32, &Key)]) -> State {
    State {
      box_id: 1,
      envelope: Some(envelope.clone()),
      sealed: items.iter().map(|(id, key)| item(key, *id)).collect(),
      ..State::default()
    }
  }

  #[test]
  fn a_key_from_before_a_rekey_is_not_accepted() {
    let (old, new) = (new_key(1), new_key(2));
    let mut state = locked(old.envelope(), &[(1, &old)]);
    let epoch = state.epoch;
    state.adopt(
      1,
      old.envelope(),
      new.clone(),
      &passkey("new"),
      &replaced(&new, &[1]),
      1_700_000_000_000,
    );
    assert_ne!(state.epoch, epoch);
    assert_eq!(state.box_updated, Some(1_700_000_000_000));
    assert_eq!(
      state.accept(old.clone(), &passkey("old"), epoch),
      Opened::NewKey
    );
    assert_eq!(
      state.accept(old, &passkey("old"), state.epoch),
      Opened::NewKey
    );
    assert!(state.key.is_none() && state.open.is_empty() && state.keyring.is_empty());

    assert_eq!(
      state.accept(new.clone(), &passkey("new"), state.epoch),
      Opened::Yes
    );
    assert_eq!(state.open.len(), 1);
    let key = state.key.as_ref().unwrap();
    assert_eq!(key.envelope(), state.envelope.as_ref().unwrap());
    assert_eq!(key.envelope_revision(), new.envelope_revision());
  }

  #[test]
  fn a_key_is_not_accepted_after_locking_or_leaving() {
    let key = new_key(1);
    let mut state = locked(key.envelope(), &[(1, &key)]);
    let epoch = state.epoch;
    state.lock();
    assert_eq!(
      state.accept(key.clone(), &passkey("p"), epoch),
      Opened::Gone
    );

    let other = new_key_of(&v2::uid([9; 16]), 1);
    let mut elsewhere = locked(other.envelope(), &[(1, &other)]);
    assert_eq!(
      elsewhere.accept(key, &passkey("p"), elsewhere.epoch),
      Opened::Gone
    );
  }

  #[test]
  fn a_box_with_nothing_but_damage_still_opens() {
    let key = new_key(1);
    let mut state = locked(key.envelope(), &[(1, &new_key(7))]);
    assert_eq!(state.accept(key, &passkey("p"), 0), Opened::Yes);
    assert_eq!((state.open.len(), state.sealed.len()), (0, 1));
  }

  #[test]
  fn a_rekey_of_an_open_box_keeps_it_open() {
    let (old, new) = (new_key(1), new_key(2));
    let mut state = locked(old.envelope(), &[(1, &old), (2, &old)]);
    state.accept(old.clone(), &passkey("old"), 0);
    let items = replaced(&new, &[1, 2]);
    state.adopt(
      1,
      old.envelope(),
      new.clone(),
      &passkey("new"),
      &items,
      1_700_000_000_000,
    );
    assert!(state.key == Some(new.clone()) && state.epoch == 0);
    assert!(
      state
        .open
        .iter()
        .all(|e| e.key == new && new.open(&e.item.sealed).is_some())
    );
  }

  #[test]
  fn a_first_item_saved_while_locking_leaves_a_box_that_opens() {
    let key = new_key(1);
    let mut state = State {
      box_id: 1,
      envelope: Some(key.envelope().clone()),
      ..State::default()
    };
    state.remember(key.clone(), &passkey("p"));
    state.lock();
    assert!(state.envelope.is_none());
    state.store(1, entry(&key, 5));
    assert_eq!(state.envelope.as_ref(), Some(key.envelope()));
    let epoch = state.epoch;
    assert_eq!(state.accept(key, &passkey("p"), epoch), Opened::Yes);
    assert_eq!(state.open.len(), 1);
  }

  fn key_file(key: &Key) -> KeyFile {
    KeyFile {
      box_uid: key.envelope().box_uid().to_owned(),
      envelope_rev: key.envelope_revision(),
      dek: key.dek.clone(),
    }
  }

  #[test]
  fn a_key_file_opens_its_box_read_only_until_a_new_passkey() {
    let (key, new) = (new_key(1), new_key(2));
    let mut state = locked(key.envelope(), &[(1, &key), (2, &key)]);
    assert_eq!(state.accept_key_file(key_file(&key), 0), KeyFileOpened::Yes);
    assert_eq!(state.open.len(), 2);
    assert!(state.read_only() && state.keyring.is_empty());

    state.adopt(
      1,
      key.envelope(),
      new.clone(),
      &passkey("new"),
      &replaced(&new, &[1, 2]),
      5,
    );
    assert!(!state.read_only());
    assert!(state.key == Some(new));
    assert_eq!(state.keyring.len(), 1);
  }

  #[test]
  fn drafts_kept_under_a_key_file_survive_a_new_passkey() {
    let (key, new) = (new_key(1), new_key(2));
    let mut state = locked(key.envelope(), &[(1, &key)]);
    state.drafts = vec![Draft {
      item: Some(1),
      sealed: seal(&key, 40, "name", "typed while locked"),
    }];
    assert_eq!(state.accept_key_file(key_file(&key), 0), KeyFileOpened::Yes);
    assert!(state.read_only() && state.drafts.len() == 1);
    state.reseal_drafts(1, &key, &new, &mut || [3; 24]);
    state.adopt(
      1,
      key.envelope(),
      new.clone(),
      &passkey("new"),
      &replaced(&new, &[1]),
      5,
    );
    let (restored, lost) = state.take_drafts();
    assert!(!lost);
    assert_eq!(*restored[0].text, "typed while locked");
  }

  #[test]
  fn a_key_file_for_a_box_with_a_damaged_envelope_says_so() {
    let key = new_key(1);
    let mut state = locked(key.envelope(), &[(1, &key)]);
    state.envelope = None;
    assert_eq!(
      state.accept_key_file(key_file(&key), 0),
      KeyFileOpened::NoEnvelope
    );
    let mut other = key_file(&new_key(5));
    other.box_uid = key.envelope().box_uid().to_owned();
    assert_eq!(state.accept_key_file(other, 0), KeyFileOpened::WrongKey);
  }

  #[test]
  fn an_old_key_file_that_still_opens_something_can_delete_nothing() {
    // One item restored from before a passkey change, two sealed with today's key.
    let (old, now) = (new_key(1), new_key(2));
    let mut state = locked(now.envelope(), &[(1, &old), (2, &now), (3, &now)]);
    assert_eq!(state.accept_key_file(key_file(&old), 0), KeyFileOpened::Yes);
    assert_eq!((state.open.len(), state.sealed.len()), (1, 2));
    assert!(state.key_file_stale);
    state.lock();
    assert!(!state.key_file_stale);
  }

  #[test]
  fn a_rekey_opens_items_that_only_its_new_key_opens() {
    let (key, new, other) = (new_key(1), new_key(2), new_key(7));
    let mut state = locked(key.envelope(), &[(1, &key), (2, &other)]);
    state.accept(key.clone(), &passkey("p"), 0);
    assert_eq!(state.sealed.len(), 1);
    state.adopt(
      1,
      key.envelope(),
      new.clone(),
      &passkey("n"),
      &replaced(&new, &[1, 2]),
      5,
    );
    assert_eq!((state.open.len(), state.sealed.len()), (2, 0));
  }

  #[test]
  fn a_passkey_after_a_key_file_starts_over_with_the_envelopes_key() {
    let (old, now) = (new_key(1), new_key(2));
    let mut state = locked(now.envelope(), &[(1, &old), (2, &now)]);
    assert_eq!(state.accept_key_file(key_file(&old), 0), KeyFileOpened::Yes);
    assert_eq!(state.accept(now.clone(), &passkey("p"), 0), Opened::Yes);
    assert!(!state.read_only() && !state.key_file_stale);
    // Only what the envelope's key opens is open, and only with that key.
    let open: Vec<i32> = state.open.iter().map(|e| e.item.id).collect();
    assert_eq!(open, [2]);
    assert!(state.open.iter().all(|e| e.key == now));
    assert_eq!(state.sealed.len(), 1);
  }

  #[test]
  fn a_key_file_for_another_box_or_key_opens_nothing() {
    let key = new_key(1);
    let mut state = locked(key.envelope(), &[(1, &key)]);
    let other_box = new_key_of(&v2::uid([9; 16]), 1);
    assert_eq!(
      state.accept_key_file(key_file(&other_box), 0),
      KeyFileOpened::OtherBox
    );
    // From before a passkey change: same box, older key.
    let mut before = key_file(&new_key(7));
    before.envelope_rev = "older".to_owned();
    assert_eq!(state.accept_key_file(before, 0), KeyFileOpened::Stale);
    // Right box and revision, but a key that opens nothing.
    let mut edited = key_file(&key);
    edited.dek = BoxDek::new([8; 32]);
    assert_eq!(state.accept_key_file(edited, 0), KeyFileOpened::WrongKey);
    assert!(state.key.is_none() && state.open.is_empty() && state.sealed.len() == 1);

    state.lock();
    assert_eq!(
      state.accept_key_file(key_file(&key), 0),
      KeyFileOpened::Gone
    );
  }

  #[test]
  fn sorting_puts_null_timestamps_last() {
    let key = new_key(1);
    let mut state = State::default();
    let mk = |id: i32, name: &str, created: Option<i64>, updated: Option<i64>| Entry {
      item: Item {
        id,
        sealed: seal(&key, id, name, "t"),
        created_at: created,
        updated_at: updated,
      },
      name: Zeroizing::new(name.to_owned()),
      text: Zeroizing::new("t".to_owned()),
      key: key.clone(),
    };
    state.open = vec![
      mk(1, "Zebra", None, None),
      mk(2, "apple", Some(100), Some(300)),
      mk(3, "Mango", Some(200), Some(200)),
    ];
    assert_eq!(state.sorted_open_ids(SortBy::Default), vec![1, 2, 3]);
    assert_eq!(state.sorted_open_ids(SortBy::Name), vec![2, 3, 1]);
    assert_eq!(state.sorted_open_ids(SortBy::Updated), vec![2, 3, 1]);
    assert_eq!(state.sorted_open_ids(SortBy::Created), vec![3, 2, 1]);
  }

  #[test]
  fn drafts_restore_with_current_key_and_drop_lost_ones() {
    let (key, other) = (new_key(1), new_key(9));
    let mut state = locked(key.envelope(), &[(1, &key)]);
    state.drafts = vec![
      Draft {
        item: Some(1),
        sealed: seal(&key, 50, "n", "typed"),
      },
      Draft {
        item: None,
        sealed: seal(&other, 51, "n", "lost"),
      },
    ];
    state.accept(key, &passkey("p"), 0);
    let (restored, lost) = state.take_drafts();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].item, Some(1));
    assert_eq!(*restored[0].text, "typed");
    assert!(lost && state.drafts.is_empty());
  }
}
