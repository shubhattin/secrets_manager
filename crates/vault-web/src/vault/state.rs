//! What the open box holds in memory, and the rules for what may change it. Nothing here
//! touches the page or waits for anything, so its tests run without a browser.

use std::rc::Rc;

use vault_core::api::{Item, ReplaceItem, Sealed, SealedV1, SealedV2};
use vault_core::crypto::v2::{self, BoxDek, KeyEnvelope};
use vault_core::crypto::{BoxKey, encrypt_checked, open_pair};
use zeroize::Zeroizing;

use crate::dom::random;

/// How many passkeys are tried on each box. Every try takes a moment in v2 boxes.
const KEYRING_MAX: usize = 3;

/// Wiped from memory when dropped.
pub type Secret = Zeroizing<String>;

/// Exactly as typed.
pub type Passkey = Rc<Secret>;

/// What opens items, in either format.
#[derive(Clone, PartialEq, Eq)]
pub enum Key {
  /// Of a passkey. Items in a v1 box can have different ones.
  V1(BoxKey),
  /// Of the box. It stays together with the envelope it was unwrapped from: a write must
  /// name the key that sealed it, not whichever one the box has by now.
  V2 {
    dek: BoxDek,
    envelope: Rc<KeyEnvelope>,
  },
}

impl Key {
  pub fn v2(dek: BoxDek, envelope: KeyEnvelope) -> Self {
    Self::V2 {
      dek,
      envelope: Rc::new(envelope),
    }
  }

  pub fn envelope(&self) -> Option<&KeyEnvelope> {
    match self {
      Self::V1(_) => None,
      Self::V2 { envelope, .. } => Some(envelope),
    }
  }

  /// For writes to a v2 box that has items.
  pub fn envelope_revision(&self) -> Option<String> {
    self.envelope().map(KeyEnvelope::envelope_revision)
  }

  /// An item's name and text.
  pub fn open(&self, sealed: &Sealed) -> Option<(Secret, Secret)> {
    let (name, text) = match (self, sealed) {
      (Self::V1(key), Sealed::V1(old)) => {
        open_pair(&old.description_encrypted, &old.text_encrypted, key).ok()?
      }
      (Self::V2 { dek, envelope }, Sealed::V2(new)) => {
        v2::open_item(&new.payload, dek, envelope.box_uid(), &new.item_uid).ok()?
      }
      _ => return None,
    };
    Some((Zeroizing::new(name), Zeroizing::new(text)))
  }

  /// Encrypt an item; `old` is what it was before, if it isn't new.
  pub fn seal(&self, old: Option<&Sealed>, name: &str, text: &str) -> Option<Sealed> {
    match self {
      Self::V1(key) => {
        let encrypt = |text| encrypt_checked(text, key, random());
        Some(Sealed::V1(SealedV1 {
          description_encrypted: encrypt(name)?,
          text_encrypted: encrypt(text)?,
        }))
      }
      Self::V2 { dek, envelope } => {
        seal_v2(dek, envelope.box_uid(), old, name, text).map(Sealed::V2)
      }
    }
  }
}

pub fn seal_v2(
  dek: &BoxDek,
  box_uid: &str,
  old: Option<&Sealed>,
  name: &str,
  text: &str,
) -> Option<SealedV2> {
  let item_uid = match old {
    Some(Sealed::V2(old)) => old.item_uid.clone(),
    _ => v2::uid(random()),
  };
  let payload = v2::seal_item_checked(name, text, dek, box_uid, &item_uid, random())?;
  Some(SealedV2 { item_uid, payload })
}

#[derive(Default)]
pub struct State {
  /// The box on the page; 0 on other pages.
  pub box_id: i32,
  /// Of the format the box is in: 1 or 2.
  pub version: i16,
  /// v2: the box's key, which its passkey unwraps. `None` until one is chosen.
  pub envelope: Option<KeyEnvelope>,
  /// Items no key so far has opened.
  pub sealed: Vec<Item>,
  pub open: Vec<Entry>,
  /// What new items get: the key this box was opened with.
  pub key: Option<Key>,
  /// The passkey `key` comes from.
  pub passkey: Option<Passkey>,
  /// Whether `key` was typed for this very box, rather than kept from another one.
  pub typed: bool,
  /// The last few passkeys that have worked since the last lock, newest first, to be
  /// tried on each box.
  pub keyring: Vec<Passkey>,
  /// Unsaved typing from before the box locked itself.
  pub drafts: Vec<Draft>,
  /// What the last failed save sent. Sending exactly that again lets the server
  /// recognize a save that did arrive.
  pub unanswered: Option<Unanswered>,
  pub last_input: f64,
  /// Changes when the box is locked or another one is shown. Whatever waited for a key
  /// meanwhile must not open anything any more.
  pub epoch: u32,
  /// The box is being upgraded without having been asked about.
  pub upgrading: bool,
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

/// How an open v1 box can become a v2 box.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upgrade {
  /// Right away: one passkey, typed for this box, opened all of it.
  Now,
  /// Once the user says that the items look right. The first format can't tell a wrong
  /// passkey for certain, and afterwards the old ciphertext is gone.
  Ask,
  /// Saved passkeys opened it, different ones for different items, so there is no telling
  /// which one the box should have.
  ChoosePasskey,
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
  pub fn moved_on(&self, used: Option<&KeyEnvelope>, epoch: u32) -> Option<Opened> {
    match (used, &self.envelope) {
      (Some(used), Some(now)) if used != now && used.box_uid() == now.box_uid() => {
        Some(Opened::NewKey)
      }
      (used, now) if used != now.as_ref() || self.epoch != epoch => Some(Opened::Gone),
      _ => None,
    }
  }

  /// Open the box with `key`, which `passkey` led to, unless the box has moved on since
  /// `epoch`. A v2 key has been confirmed by the tag of its envelope, but only while the
  /// box still has that envelope: then the passkey is right even if no item opens.
  pub fn accept(&mut self, key: Key, passkey: &Passkey, epoch: u32) -> Opened {
    if let Some(moved_on) = self.moved_on(key.envelope(), epoch) {
      return moved_on;
    }
    // In a v1 box without items yet, a draft is all there is to check against.
    let opens_draft = self.is_empty() && self.drafts.iter().any(|d| key.open(&d.sealed).is_some());
    let confirmed = key.envelope().is_some();
    if self.open_with(&key) == 0 && !opens_draft && !confirmed {
      return Opened::WrongPasskey;
    }
    self.remember(key, passkey);
    Opened::Yes
  }

  /// Try the saved passkeys on a v1 box. Different ones may open different items; new
  /// items get the one that opens the most.
  pub fn open_v1_with_keyring(&mut self) {
    let mut most = 0;
    for passkey in self.keyring.clone() {
      let key = Key::V1(BoxKey::derive(&passkey));
      let opened = self.open_with(&key);
      if opened > most {
        most = opened;
        self.key = None;
      }
      if opened > 0 {
        self.remember(key, &passkey);
      }
    }
  }

  pub fn lock(&mut self) {
    self.epoch = self.epoch.wrapping_add(1);
    self.keyring.clear();
    self.key = None;
    self.passkey = None;
    self.typed = false;
    self.upgrading = false;
    self.unanswered = None;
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

  /// Whether, and how, this can become a v2 box. Every item has to be open for it.
  pub fn upgrade(&self) -> Option<Upgrade> {
    let key = self.key.as_ref()?;
    if self.version != 1 || !self.sealed.is_empty() || self.open.is_empty() {
      return None;
    }
    let one_key = self.open.iter().all(|entry| entry.key == *key);
    Some(match (one_key, self.typed) {
      (true, true) => Upgrade::Now,
      (false, false) => Upgrade::ChoosePasskey,
      _ => Upgrade::Ask,
    })
  }

  /// The server has replaced the box's key `old` with `key`, and every item. If the box
  /// has been locked meanwhile, it stays locked.
  pub fn adopt(
    &mut self,
    box_id: i32,
    old: Option<&KeyEnvelope>,
    key: Key,
    passkey: &Passkey,
    new: &[ReplaceItem],
  ) {
    let was = if old.is_some() { 2 } else { 1 };
    // Otherwise the page was loaded again since, and knows better.
    if (self.box_id, self.version, self.envelope.as_ref()) != (box_id, was, old) {
      return;
    }
    let sealed_now = |id: i32| {
      let new = new.iter().find(|new| new.id == id)?;
      Some(Sealed::V2(new.sealed.clone()))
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
    self.version = 2;
    self.envelope = key.envelope().cloned();
    self.unanswered = None;
    if self.key.take().is_some() {
      self.remember(key, passkey);
    } else {
      // Someone may be opening it right now, with the key that is no more.
      self.epoch = self.epoch.wrapping_add(1);
    }
  }

  /// Keep a saved item, unless the page has moved on to another box.
  pub fn store(&mut self, box_id: i32, entry: Entry) {
    let version = if entry.key.envelope().is_some() { 2 } else { 1 };
    if self.box_id != box_id {
      return;
    }
    if (self.version, self.envelope.as_ref()) != (version, entry.key.envelope()) {
      if version == 1 || self.key.is_some() || !self.is_empty() {
        // The box has another key since, so this isn't its latest state either.
        return;
      }
      // It was locked while its first item was being saved, which looked like an empty
      // box. But the item arrived, and its envelope with it.
      self.version = 2;
      self.envelope = entry.key.envelope().cloned();
      self.epoch = self.epoch.wrapping_add(1);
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
    if self.key.is_none() {
      return (Vec::new(), false);
    }
    // A new item's draft has the key the box had then, which may be one of several. And
    // one from before an upgrade has the old key of the same passkey.
    let passkeys = self.passkey.iter().chain(&self.keyring);
    let old_keys: Vec<Key> = passkeys.map(|p| Key::V1(BoxKey::derive(p))).collect();
    let keys = || {
      let open = self.open.iter().map(|entry| &entry.key);
      self.key.iter().chain(open).chain(&old_keys)
    };
    // In a v1 box another passkey may still come.
    let wait = self.version == 1 && !self.sealed.is_empty();
    let (mut restored, mut kept, mut lost) = (Vec::new(), Vec::new(), false);
    for draft in &self.drafts {
      let has_place = draft.item.is_none_or(|id| self.entry(id).is_some());
      let opened = keys().find_map(|key| key.open(&draft.sealed));
      match opened.filter(|_| has_place) {
        Some((name, text)) => restored.push(Restored {
          item: draft.item,
          name,
          text,
        }),
        None if wait => kept.push(Draft {
          item: draft.item,
          sealed: draft.sealed.clone(),
        }),
        None => lost = true,
      }
    }
    self.drafts = kept;
    (restored, lost)
  }
}

#[cfg(test)]
mod tests {
  use vault_core::crypto::encrypt;
  use vault_core::crypto::v2::{KdfParams, Kek};

  use super::*;

  const BOX: &str = "000102030405060708090a0b0c0d0e0f";

  fn passkey(text: &str) -> Passkey {
    Rc::new(Zeroizing::new(text.to_owned()))
  }

  fn old_key(passkey: &str) -> Key {
    Key::V1(BoxKey::derive(passkey))
  }

  /// Instead of Argon2id, which has its own tests: each `n` stands for a passkey.
  fn new_key(n: u8) -> Key {
    new_key_of(BOX, n)
  }

  fn new_key_of(box_uid: &str, n: u8) -> Key {
    let (dek, kek) = (BoxDek::new([n; 32]), Kek::new([n; 32]));
    let params = KdfParams::default();
    let envelope = v2::wrap_dek_checked(&dek, &kek, box_uid, params, [n; 16], [n; 24]);
    Key::v2(dek, envelope.unwrap())
  }

  fn seal(key: &Key, id: i32, text: &str) -> Sealed {
    let n = u8::try_from(id).unwrap();
    match key {
      Key::V1(key) => Sealed::V1(SealedV1 {
        description_encrypted: encrypt("name", key, [n; 16]),
        text_encrypted: encrypt(text, key, [n + 100; 16]),
      }),
      Key::V2 { dek, envelope } => {
        let item_uid = v2::uid([n; 16]);
        let box_uid = envelope.box_uid();
        let payload = v2::seal_item_checked("name", text, dek, box_uid, &item_uid, [n; 24]);
        Sealed::V2(SealedV2 {
          item_uid,
          payload: payload.unwrap(),
        })
      }
    }
  }

  fn item(key: &Key, id: i32) -> Item {
    Item {
      id,
      sealed: seal(key, id, "text"),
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
    let item = |id: &i32| match seal(key, *id, "text") {
      Sealed::V2(sealed) => ReplaceItem {
        id: *id,
        base: String::new(),
        sealed,
      },
      Sealed::V1(_) => panic!("not v2"),
    };
    ids.iter().map(item).collect()
  }

  /// A locked box. Each item has the key beside it.
  fn locked(envelope: Option<&KeyEnvelope>, items: &[(i32, &Key)]) -> State {
    State {
      box_id: 1,
      version: if envelope.is_some() { 2 } else { 1 },
      envelope: envelope.cloned(),
      sealed: items.iter().map(|(id, key)| item(key, *id)).collect(),
      ..State::default()
    }
  }

  fn locked_v1(items: &[(i32, &str)]) -> State {
    let keys: Vec<(i32, Key)> = items.iter().map(|(id, p)| (*id, old_key(p))).collect();
    let items: Vec<(i32, &Key)> = keys.iter().map(|(id, key)| (*id, key)).collect();
    locked(None, &items)
  }

  /// A passkey change, a lock, and an unlock that started before the change was answered:
  /// the old key must not end up next to the new envelope.
  #[test]
  fn a_key_from_before_a_rekey_is_not_accepted() {
    let (old, new) = (new_key(1), new_key(2));
    let mut state = locked(old.envelope(), &[(1, &old)]);
    let epoch = state.epoch;
    // Argon2 runs on the old envelope. Meanwhile the change arrives.
    state.adopt(
      1,
      old.envelope(),
      new.clone(),
      &passkey("new"),
      &replaced(&new, &[1]),
    );
    assert_ne!(state.epoch, epoch);
    let opened = state.accept(old.clone(), &passkey("old"), epoch);
    assert_eq!(opened, Opened::NewKey);
    // Not even if the epoch were the same.
    let opened = state.accept(old, &passkey("old"), state.epoch);
    assert_eq!(opened, Opened::NewKey);
    assert!(state.key.is_none() && state.open.is_empty() && state.keyring.is_empty());

    let opened = state.accept(new.clone(), &passkey("new"), state.epoch);
    assert_eq!(opened, Opened::Yes);
    assert_eq!(state.open.len(), 1);
    // Writes name the envelope of the key that seals them.
    let key = state.key.as_ref().unwrap();
    assert_eq!(key.envelope(), state.envelope.as_ref());
    assert_eq!(key.envelope_revision(), new.envelope_revision());
  }

  #[test]
  fn a_key_is_not_accepted_after_locking_or_leaving() {
    let key = new_key(1);
    let mut state = locked(key.envelope(), &[(1, &key)]);
    let epoch = state.epoch;
    state.lock();
    let opened = state.accept(key.clone(), &passkey("p"), epoch);
    assert_eq!(opened, Opened::Gone);

    let other = new_key_of(&v2::uid([9; 16]), 1);
    let mut elsewhere = locked(other.envelope(), &[(1, &other)]);
    let opened = elsewhere.accept(key, &passkey("p"), elsewhere.epoch);
    assert_eq!(opened, Opened::Gone);
  }

  /// The envelope's tag has confirmed the passkey, so the item is what's wrong.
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
    state.adopt(1, old.envelope(), new.clone(), &passkey("new"), &items);
    assert!(state.key == Some(new.clone()) && state.epoch == 0);
    assert!(
      state
        .open
        .iter()
        .all(|e| e.key == new && new.open(&e.item.sealed).is_some())
    );
    // The same answer again, or one for another box, changes nothing.
    for (box_id, late) in [(1, old.envelope()), (2, new.envelope())] {
      state.adopt(box_id, late, new_key(3), &passkey("x"), &[]);
      assert!(state.key == Some(new.clone()));
    }
  }

  #[test]
  fn only_a_typed_passkey_that_opens_everything_upgrades_unasked() {
    let typed = |state: &mut State, p: &str| {
      let opened = state.accept(old_key(p), &passkey(p), state.epoch);
      state.typed |= opened == Opened::Yes && state.keyring.len() == 1;
      opened
    };
    let mut state = locked_v1(&[(1, "a"), (2, "a")]);
    assert_eq!(state.upgrade(), None);
    assert_eq!(typed(&mut state, "wrong"), Opened::WrongPasskey);
    assert_eq!(typed(&mut state, "a"), Opened::Yes);
    assert_eq!(state.upgrade(), Some(Upgrade::Now));

    let mut state = locked_v1(&[(1, "a"), (2, "b")]);
    typed(&mut state, "a");
    assert_eq!(state.upgrade(), None);
    typed(&mut state, "b");
    assert_eq!(state.upgrade(), Some(Upgrade::Ask));
    assert!(state.key == Some(old_key("a")));

    // From here on, with passkeys kept from other boxes.
    let keyring = |items: &[(i32, &str)], passkeys: &[&str]| {
      let mut state = locked_v1(items);
      state.keyring = passkeys.iter().map(|p| passkey(p)).collect();
      state.open_v1_with_keyring();
      state
    };
    let state = keyring(&[(1, "a"), (2, "a")], &["b", "a"]);
    assert_eq!(state.upgrade(), Some(Upgrade::Ask));
    let state = keyring(&[(1, "a"), (2, "b"), (3, "b")], &["a", "b"]);
    assert_eq!(state.upgrade(), Some(Upgrade::ChoosePasskey));
    assert!(state.key == Some(old_key("b")));
    let state = keyring(&[(1, "a"), (2, "c")], &["a", "b"]);
    assert_eq!(state.upgrade(), None);

    let key = new_key(1);
    let mut state = locked(key.envelope(), &[(1, &key)]);
    state.accept(key, &passkey("p"), 0);
    assert_eq!(state.upgrade(), None);
  }

  #[test]
  fn a_first_item_saved_while_locking_leaves_a_box_that_opens() {
    let key = new_key(1);
    let mut state = State {
      box_id: 1,
      version: 2,
      envelope: key.envelope().cloned(),
      ..State::default()
    };
    state.remember(key.clone(), &passkey("p"));
    state.lock();
    assert!(state.envelope.is_none());
    state.store(1, entry(&key, 5));
    assert_eq!(state.envelope.as_ref(), key.envelope());
    let epoch = state.epoch;
    assert_eq!(state.accept(key, &passkey("p"), epoch), Opened::Yes);
    assert_eq!(state.open.len(), 1);
  }

  #[test]
  fn a_late_save_does_not_bring_an_old_key_back() {
    let (old, new) = (new_key(1), new_key(2));
    let mut state = locked(new.envelope(), &[(1, &new)]);
    state.store(1, entry(&old, 1));
    state.store(1, entry(&old_key("p"), 1));
    assert_eq!(state.envelope.as_ref(), new.envelope());
    assert_eq!(state.sealed, [item(&new, 1)]);
  }

  fn draft(item: Option<i32>, key: &Key) -> Draft {
    Draft {
      item,
      sealed: seal(key, 50, "typed"),
    }
  }

  #[test]
  fn drafts_come_back_with_any_key_that_fits() {
    // Opened with "a", and the new item typed then. This time "b" comes first.
    let mut state = locked_v1(&[(1, "a"), (2, "b")]);
    state.drafts = vec![draft(None, &old_key("a")), draft(Some(1), &old_key("a"))];
    state.accept(old_key("b"), &passkey("b"), 0);
    let (restored, lost) = state.take_drafts();
    assert!(restored.is_empty() && !lost && state.drafts.len() == 2);
    state.accept(old_key("a"), &passkey("a"), 0);
    let (restored, lost) = state.take_drafts();
    assert_eq!(restored.len(), 2);
    assert_eq!(*restored[0].text, "typed");
    assert!(!lost && state.drafts.is_empty());
  }

  #[test]
  fn drafts_survive_an_upgrade_but_not_a_lost_key() {
    let (old, new) = (old_key("a"), new_key(1));
    let mut state = locked_v1(&[(1, "a")]);
    state.drafts = vec![
      draft(Some(1), &old),
      draft(None, &old),
      draft(None, &new_key(9)),
      draft(Some(4), &old),
    ];
    state.adopt(1, None, new.clone(), &passkey("a"), &replaced(&new, &[1]));
    assert_eq!(state.version, 2);
    state.accept(new, &passkey("a"), state.epoch);
    let (restored, lost) = state.take_drafts();
    let items: Vec<_> = restored.iter().map(|draft| draft.item).collect();
    assert_eq!(items, [Some(1), None]);
    assert!(lost && state.drafts.is_empty());
  }
}
