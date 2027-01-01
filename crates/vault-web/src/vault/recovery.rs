//! Key files ([`vault_core::crypto::key_file`]): saving one for the open box, opening a
//! locked box with one, and the quiet notice (`#key-file-notice`) that suggests saving
//! one.
//!
//! A box opened with a key file has no passkey in memory, and stays read-only until it
//! gets a new one ("Change passkey"): the file is a way back in, and every write then
//! goes with a key that this browser made itself.
//!
//! Which envelopes have had a key file saved, or the notice dismissed, is kept in
//! `localStorage` by envelope revision: random bytes that the database holds anyway,
//! nothing secret. A new passkey brings a new revision, so the notice comes back.

use std::cell::Cell;

use vault_core::crypto::key_file::{self, KeyFileError, MAX_FILE_BYTES};
use vault_core::text::file_name_part;
use web_sys::{Element, HtmlInputElement};
use zeroize::Zeroizing;

use super::state::KeyFileOpened;
use super::{close_dialog, dialog, render, with};
use crate::dom::{self, by_id, document, find, spawn, toast};
use crate::time;

const SEEN: &str = "secrets:key-file-seen";
const SEEN_MAX: usize = 200;

thread_local! {
  /// The box whose passkey was just changed while it had a key file, which now opens
  /// nothing: its notice says so.
  static STALE: Cell<i32> = const { Cell::new(0) };
}

fn seen(revision: &str) -> bool {
  dom::stored_list(SEEN).iter().any(|seen| seen == revision)
}

fn mark_seen(revision: &str) {
  let mut list = dom::stored_list(SEEN);
  list.retain(|seen| seen != revision);
  list.insert(0, revision.to_owned());
  list.truncate(SEEN_MAX);
  dom::store_list(SEEN, &list);
}

/// The key file's revision, if the box on the page is open.
fn open_revision() -> Option<String> {
  with(|state| Some(state.key.as_ref()?.envelope_revision()))
}

/// "Download key file…" in the box menu: explain first.
pub fn ask() {
  if let Some(menu) = by_id("box-menu") {
    let _ = menu.hide_popover();
  }
  if open_revision().is_none() {
    toast("Open the box first.");
  } else if let Some(dialog) = dialog("key-file") {
    let _ = dialog.show_modal();
  }
}

/// What a key file says, around its key block.
pub fn file_text(
  name: &str,
  box_id: i32,
  made: &str,
  origin: &str,
  block: &str,
) -> Zeroizing<String> {
  Zeroizing::new(format!(
    "\
SECRETS: KEY FILE FOR THE BOX \u{201c}{name}\u{201d}

This file opens the box \u{201c}{name}\u{201d} (#{box_id}) at {origin}
without its passkey. It was made {made}.


HOW TO USE IT

  Go to the box, choose \u{201c}Use a key file\u{201d} below the passkey, and pick this
  file. The box opens read-only: set a new passkey from its menu to change it.

  Without the website, raw/decrypt.py from an export opens raw/vault.json with it:
  python3 raw/decrypt.py raw/vault.json --key-file \"this file.txt\"


KEEP IT SAFE

  - Whoever has this file, and can sign in as you or has a copy of the database
    or of an export, can read this box. Treat it like the passkey itself.
  - Keep it offline: on a USB stick, printed, or in a password manager. Not next
    to an export of your vault.
  - It stops working when the box's passkey is changed or its last item is
    deleted. Download a new one then.


{block}
"
  ))
}

/// "Download key file" in the dialog or the notice.
pub fn save() {
  let made = with(|state| {
    let key = state.key.as_ref()?;
    let revision = key.envelope_revision();
    let block = key_file::block(key.envelope().box_uid(), &revision, &key.dek);
    Some((state.box_id, revision, block))
  });
  let Some((box_id, revision, block)) = made else {
    close_dialog("key-file");
    toast("The box was locked. Open it again to download its key file.");
    return;
  };
  let name = by_id("box")
    .and_then(|page| page.get_attribute("data-box-name"))
    .unwrap_or_default();
  let origin = dom::window().location().origin().unwrap_or_default();
  let made = time::local_full(js_sys::Date::now() as i64);
  let text = file_text(&name, box_id, &made, &origin, &block);
  let file = format!(
    "secrets-key-{}-{}.txt",
    file_name_part(&name, &format!("box-{box_id}")),
    time::local_date()
  );
  close_dialog("key-file");
  if dom::save_file(&file, text.as_bytes(), "text/plain;charset=utf-8") {
    mark_seen(&revision);
    STALE.set(0);
    render_notice();
    toast("Key file saved. Keep it offline, away from exports.");
  } else {
    toast("The browser didn't save the file. Try again.");
  }
}

/// "Not now" on the notice.
pub fn dismiss() {
  if let Some(revision) = open_revision() {
    mark_seen(&revision);
  }
  STALE.set(0);
  if let Some(notice) = by_id("key-file-notice") {
    let _ = notice.set_attribute("data-leaving", "");
    spawn(async move {
      dom::sleep(180).await;
      let _ = notice.remove_attribute("data-leaving");
      render_notice();
    });
  }
}

/// After a new passkey: if the box had a key file, say that it no longer works.
pub fn passkey_changed(box_id: i32, old_revision: &str) {
  if seen(old_revision) {
    STALE.set(box_id);
  }
}

/// Show the notice that fits the open box, if any: `new` (no key file saved yet),
/// `stale` (the one saved no longer works) or `recovered` (opened with one).
pub fn render_notice() {
  let Some(notice) = by_id("key-file-notice") else {
    return;
  };
  let variant = with(|state| {
    let key = state.key.as_ref()?;
    if state.open.is_empty() && state.sealed.is_empty() {
      // Nothing saved with this key yet.
      return None;
    }
    if state.read_only() {
      return Some("recovered");
    }
    if STALE.get() == state.box_id {
      return Some("stale");
    }
    (!seen(&key.envelope_revision())).then_some("new")
  });
  match variant {
    Some(variant) => {
      let _ = notice.set_attribute("data-variant", variant);
      notice.set_hidden(false);
    }
    None => notice.set_hidden(true),
  }
}

fn unlock_form() -> Option<Element> {
  find(&document(), "#box form[data-submit=unlock]").map(Into::into)
}

/// A file was picked: try it on the locked box.
pub fn picked(input: &HtmlInputElement) {
  let file = input.files().and_then(|files| files.get(0));
  // Picking the same file again must count as a change.
  input.set_value("");
  let (Some(file), Some(form)) = (file, unlock_form()) else {
    return;
  };
  if file.size() > MAX_FILE_BYTES {
    super::refuse(&form, "", KeyFileError::NotAKeyFile.message());
    return;
  }
  let epoch = with(|state| state.epoch);
  dom::show_error(&form, "");
  dom::set_busy(&form, true);
  spawn(async move {
    let text = dom::read_text(&file).await;
    dom::set_busy(&form, false);
    let Some(text) = text else {
      dom::show_error(&form, "Couldn't read that file. Pick it again.");
      return;
    };
    let file = match key_file::parse(&text) {
      Ok(file) => file,
      Err(error) => return super::refuse(&form, "", error.message()),
    };
    match with(|state| state.accept_key_file(file, epoch)) {
      KeyFileOpened::Yes => {
        super::take_passkey("passkey");
        render();
      }
      KeyFileOpened::OtherBox => {
        super::refuse(&form, "", "That key file belongs to another box.");
      }
      KeyFileOpened::Stale => super::refuse(
        &form,
        "",
        "That key file is from before this box's passkey was changed, so it no longer opens it.",
      ),
      KeyFileOpened::WrongKey => {
        super::refuse(&form, "", "That key file doesn't open this box.");
      }
      KeyFileOpened::Gone => {}
    }
  });
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_key_file_reads_back_from_what_is_saved() {
    let dek = vault_core::crypto::v2::BoxDek::new([4; 32]);
    let uid = "00112233445566778899aabbccddeeff";
    let block = key_file::block(uid, "rev", &dek);
    let text = file_text("Bank", 12, "1 Jan 2027", "https://secrets.example", &block);
    assert!(text.contains("\u{201c}Bank\u{201d} (#12) at https://secrets.example"));
    let read = key_file::parse(&text).unwrap();
    assert_eq!((read.box_uid.as_str(), read.dek), (uid, dek));
  }
}
