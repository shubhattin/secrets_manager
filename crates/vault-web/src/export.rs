//! The export dialog on `/vault` (`#export`; its markup is in `src/views/vault.rs`). It
//! reads every box as stored, opens each with a passkey (from the keyring, or typed in
//! the dialog), and saves a zip that [`bundle`] lays out.
//!
//! Only ciphertext leaves this tab. Each box's text is sealed with the box's own
//! passkey, under a fresh salt of its own (so the zip doesn't show which boxes share a
//! passkey), in the format of hash.shubhattin.in/encrypt, before it goes into the zip;
//! the decrypted text lives in memory only while that happens. Box names, counts and
//! dates stay readable, as they are on the server.
//! Keys and passkeys typed here are forgotten when the dialog closes, when the vault
//! locks, and once the zip is saved.

mod bundle;
mod state;
mod zip;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use vault_core::api::ExportedBox;
use vault_core::crypto::hash_tool::{self, ExportKey};
use vault_core::crypto::v2::{self, KdfParams, KeyEnvelope};
use wasm_bindgen::JsCast;
use web_sys::{Event, HtmlDialogElement, HtmlElement, HtmlFormElement};
use zeroize::Zeroizing;

use crate::dom::{self, by_id, closest, document, find, find_all, random, spawn, toast};
use crate::vault::{self, Passkey};
use crate::{kdf, net, time};
use bundle::{Entry, Exported, Made, Outcome};
use state::{Attempt, Export, Look, RowState};
pub use zip::DosTime;

thread_local! {
  static EXPORT: RefCell<Export> = RefCell::default();
  static DERIVING: kdf::Slot = kdf::Slot::default();
  /// The box whose passkey is being tried right now; 0 for none.
  static TRYING: Cell<i32> = const { Cell::new(0) };
}

const SEALING_FAILED: &str = "Encrypting failed, so nothing was saved. Try again.";

fn with<T>(action: impl FnOnce(&mut Export) -> T) -> T {
  EXPORT.with_borrow_mut(action)
}

fn dialog() -> Option<HtmlDialogElement> {
  by_id("export")?.dyn_into().ok()
}

/// The boxes in the dialog: ids and names.
fn rows() -> Vec<(i32, String)> {
  let rows = find_all(&document(), "#export [data-export-box]");
  rows
    .iter()
    .filter_map(|row| {
      let id = row.get_attribute("data-export-box")?.parse().ok()?;
      Some((id, row.get_attribute("data-name").unwrap_or_default()))
    })
    .collect()
}

fn row_ids() -> Vec<i32> {
  rows().into_iter().map(|(id, _)| id).collect()
}

fn row_element(id: i32) -> Option<HtmlElement> {
  find(&document(), &format!("#export [data-export-box=\"{id}\"]"))
}

fn id_of(control: &HtmlElement) -> Option<i32> {
  closest(control, "[data-export-box]")?
    .get_attribute("data-export-box")?
    .parse()
    .ok()
}

fn stale(epoch: u32) -> bool {
  with(|export| export.epoch != epoch)
}

/// Whether anything secret is held: locking must not wait for it.
pub fn holds_secrets() -> bool {
  with(|export| export.holds_secrets())
}

/// A page was just put in place: forget the dialog of the one before.
pub fn mount() {
  reset();
  if let Some(dialog) = dialog() {
    dom::listen(&dialog, "close", |_: Event| reset());
  }
}

/// Forget every key and passkey, stop what is running, and close the dialog.
pub fn reset() {
  DERIVING.with(kdf::Slot::stop);
  TRYING.set(0);
  let boxes = rows();
  with(|export| export.reset(&boxes));
  if let Some(dialog) = dialog() {
    for field in find_all(&dialog, "[data-passkey]") {
      dom::set_value(&field, "");
    }
    show_failure("");
    if dialog.open() {
      dialog.close();
    }
  }
  render();
}

/// "Export" on `/vault`.
pub fn open() {
  let Some(dialog) = dialog() else { return };
  reset();
  let _ = dialog.show_modal();
  let epoch = with(|export| {
    export.started_at = js_sys::Date::now() as i64;
    export.epoch
  });
  // All at once, so that one slow box holds up no other. Each can be skipped while
  // it loads.
  for id in row_ids() {
    spawn(async move {
      load(id, epoch).await;
      work(epoch).await;
    });
  }
}

async fn load(id: i32, epoch: u32) {
  render_row(id);
  let read = net::get::<ExportedBox>(&format!("/api/boxes/{id}/export")).await;
  if stale(epoch) {
    return;
  }
  let known = vault::keyring();
  with(|export| export.loaded(id, read, &known));
  render();
}

/// Try the passkeys waiting in line, one at a time: each takes a moment and 32 MiB.
async fn work(epoch: u32) {
  // From a dialog since closed: this one isn't its business.
  if stale(epoch) || with(|export| std::mem::replace(&mut export.working, true)) {
    return;
  }
  loop {
    let next = with(|export| {
      if export.epoch == epoch {
        export.next_attempt()
      } else {
        None
      }
    });
    let Some(attempt) = next else { break };
    TRYING.set(attempt.id);
    render();
    let slot = DERIVING.with(Clone::clone);
    let (salt, params) = (attempt.envelope.salt(), attempt.envelope.params());
    let kek = kdf::derive(&slot, &attempt.passkey, salt, params).await;
    if stale(epoch) {
      return;
    }
    TRYING.set(0);
    let id = attempt.id;
    match kek.map(|kek| v2::unwrap_dek(&attempt.envelope, &kek)) {
      Ok(Ok(dek)) => with(|export| export.opened(attempt, dek)),
      Ok(Err(_)) => refused(attempt, None),
      Err(message) => refused(attempt, Some(message)),
    }
    render_row(id);
  }
  with(|export| {
    if export.epoch == epoch {
      export.working = false;
    }
  });
  render();
}

fn refused(attempt: Attempt, failure: Option<String>) {
  let (id, typed) = (attempt.id, attempt.typed);
  with(|export| export.refused(&attempt));
  if !typed {
    return;
  }
  let form = row_element(id).and_then(|row| find(&row, "form"));
  if let Some(form) = form {
    let message = failure
      .as_deref()
      .unwrap_or("That passkey doesn't open this box.");
    dom::show_error(&form, message);
    let _ = form.class_list().remove_1("refused");
    let _ = form.client_width();
    let _ = form.class_list().add_1("refused");
    // Not while another box's passkey is being typed.
    let elsewhere = document()
      .active_element()
      .is_some_and(|active| active.has_attribute("data-passkey") && !form.contains(Some(&active)));
    if let Some(field) = find(&form, "[data-passkey]").filter(|_| !elsewhere) {
      let _ = field.focus();
    }
  }
}

/// A passkey typed for one box.
pub fn submit_passkey(form: HtmlFormElement) {
  let (Some(id), Some(field)) = (id_of(&form), find(&form, "[data-passkey]")) else {
    return;
  };
  let passkey = Zeroizing::new(dom::value(&field));
  if passkey.is_empty() {
    let _ = field.focus();
    return;
  }
  dom::set_value(&field, "");
  dom::show_error(&form, "");
  if let Some(row) = row_element(id) {
    // Shows the button busy while this passkey is tried.
    let _ = row.set_attribute("data-typed", "");
  }
  with(|export| export.typed(id, Rc::new(passkey)));
  let epoch = with(|export| export.epoch);
  render_row(id);
  spawn(work(epoch));
}

/// "Skip" (leave out of `boxes/`) and "Include".
pub fn skip(control: &HtmlElement, skip: bool) {
  let Some(id) = id_of(control) else { return };
  with(|export| export.skip(id, skip));
  render();
  let epoch = with(|export| export.epoch);
  let loading = with(|export| export.look(id, None) == Some(Look::Loading));
  spawn(async move {
    if loading {
      load(id, epoch).await;
    }
    work(epoch).await;
  });
  if !skip && let Some(field) = row_element(id).and_then(|row| find(&row, "[data-passkey]")) {
    let _ = field.focus();
  }
}

/// "Try again" on a box that couldn't be read.
pub fn retry(control: &HtmlElement) {
  let Some(id) = id_of(control) else { return };
  with(|export| export.retry(id));
  let epoch = with(|export| export.epoch);
  spawn(async move {
    load(id, epoch).await;
    work(epoch).await;
  });
}

fn render() {
  for id in row_ids() {
    render_row(id);
  }
  render_footer();
}

fn render_row(id: i32) {
  let Some(row) = row_element(id) else { return };
  let trying = Some(TRYING.get()).filter(|id| *id != 0);
  let shown = with(|export| {
    let look = export.look(id, trying)?;
    let entry = export.row(id)?;
    let note = match &entry.state {
      RowState::Failed(message) => message.clone(),
      RowState::Skipped if entry.stored.is_none() => {
        "It wasn't read, so the zip won't have it at all.".to_owned()
      }
      _ => String::new(),
    };
    Some((look, note, entry.refused))
  });
  let Some((look, note, refused)) = shown else {
    return;
  };
  let _ = row.set_attribute("data-state", look.attr());
  // Once a box has asked for its passkey, its field stays while other passkeys are
  // tried on it in the background: it mustn't vanish while someone types.
  match look {
    Look::Locked => {
      let _ = row.set_attribute("data-asked", "");
      let _ = row.remove_attribute("data-typed");
    }
    Look::Trying => {}
    _ => {
      let _ = row.remove_attribute("data-asked");
      let _ = row.remove_attribute("data-typed");
    }
  }
  if let Some(button) = find(&row, "form button[type=submit]") {
    let typed = row.has_attribute("data-typed");
    dom::set_button_busy(&button, look == Look::Trying && typed);
  }
  let status = match look {
    Look::Loading => "Reading…",
    Look::Failed => "Couldn't be read",
    Look::Empty => "Empty",
    Look::Trying => "Opening…",
    Look::Locked => "Needs its passkey",
    Look::Ready => "Ready",
    Look::Skipped => "Raw copy only",
    Look::Missing => "Not in the export",
  };
  dom::set_text(&row, "[data-status]", status);
  dom::set_text(&row, "[data-note]", &note);
  if let Some(note_line) = find(&row, "[data-note]") {
    note_line.set_hidden(note.is_empty());
  }
  if !refused && let Some(form) = find(&row, "form") {
    dom::show_error(&form, "");
  }
}

fn render_footer() {
  let Some(dialog) = dialog() else { return };
  let (can_save, saving, working, tally) = with(|export| {
    let loading = export
      .rows
      .iter()
      .any(|row| matches!(row.state, RowState::Loading));
    let working = export.working || loading;
    let tally = export.rows.iter().fold([0; 5], |mut tally, row| {
      let at = match row.state {
        RowState::Open { .. } => 0,
        RowState::Locked | RowState::Failed(_) | RowState::Loading => 1,
        RowState::Skipped if row.stored.is_none() => 4,
        RowState::Skipped => 2,
        RowState::Empty => 3,
      };
      tally[at] += 1;
      tally
    });
    (export.can_save() && !working, export.saving, working, tally)
  });
  if let Some(button) = find(&dialog, "[data-act=export-download]") {
    let _ = button.toggle_attribute_with_force("disabled", !can_save);
    let _ = button.set_attribute("aria-busy", if saving { "true" } else { "false" });
  }
  // The zip is made from the boxes as they were when it began: nothing to change meanwhile.
  if let Some(list) = find(&dialog, ".export-list") {
    let _ = list.toggle_attribute_with_force("inert", saving);
  }
  let _ = dialog.set_attribute("data-ready", if can_save { "true" } else { "false" });
  if saving {
    return;
  }
  let [ready, locked, skipped, empty, missing] = tally;
  let summary = if working && locked > 0 && ready + skipped + empty + missing == 0 {
    "Opening your boxes…".to_owned()
  } else if locked == 0 && ready + skipped + empty == 0 && missing > 0 {
    "None of your boxes could be read, so there's nothing to export. Try again.".to_owned()
  } else if locked > 0 {
    let (boxes, need) = if locked == 1 {
      ("box", "needs")
    } else {
      ("boxes", "need")
    };
    format!("{locked} {boxes} still {need} a passkey, or can be skipped.")
  } else {
    let parts = [
      (ready, "readable"),
      (skipped, "raw only"),
      (empty, "empty"),
      (missing, "not in the export"),
    ];
    let parts: Vec<String> = parts
      .iter()
      .filter(|(n, _)| *n > 0)
      .map(|(n, what)| format!("{n} {what}"))
      .collect();
    format!("Ready: {}.", parts.join(" · "))
  };
  dom::set_text(&dialog, "[data-export-summary]", &summary);
}

/// The dialog's own error line, below the boxes; empty hides it.
fn show_failure(message: &str) {
  if let Some(line) = find(&document(), "#export [data-export-error]") {
    line.set_text_content(Some(message));
    line.set_hidden(message.is_empty());
  }
}

fn progress(text: &str) {
  if let Some(dialog) = dialog() {
    dom::set_text(&dialog, "[data-export-summary]", text);
  }
}

/// "Download zip".
pub fn download() {
  if !with(|export| export.can_save() && !export.working) {
    return;
  }
  let epoch = with(|export| {
    export.saving = true;
    export.epoch
  });
  show_failure("");
  render_footer();
  spawn(async move {
    let made = build(epoch).await;
    if stale(epoch) {
      return;
    }
    let saved = made.and_then(|(name, bytes, missing)| {
      dom::save_file(&name, &bytes, "application/zip")
        .then_some((name, missing))
        .ok_or_else(|| "The browser didn't save the file. Try again.".to_owned())
    });
    match saved {
      Ok((name, missing)) => {
        reset();
        toast(&match missing {
          0 => format!("Saved {name}. Keep it somewhere safe."),
          1 => format!("Saved {name}, without 1 box that couldn't be read."),
          n => format!("Saved {name}, without {n} boxes that couldn't be read."),
        });
      }
      Err(message) => {
        with(|export| export.saving = false);
        show_failure(&message);
        render_footer();
      }
    }
  });
}

/// What each box becomes: sealed with a key made from its passkey, raw only, or empty.
/// Also returns how many boxes are missing altogether.
async fn build(epoch: u32) -> Result<(String, Vec<u8>, usize), String> {
  type Plan = (ExportedBox, Option<(v2::BoxDek, Passkey)>, bool);
  let (plan, missing): (Vec<Plan>, Vec<(i32, String)>) = with(|export| {
    let mut plan = Vec::new();
    let mut missing = Vec::new();
    for row in &export.rows {
      let Some(stored) = row.stored.clone() else {
        missing.push((row.id, row.name.clone()));
        continue;
      };
      let open = match &row.state {
        RowState::Open { dek, passkey } => Some((dek.clone(), passkey.clone())),
        _ => None,
      };
      plan.push((stored, open, matches!(row.state, RowState::Skipped)));
    }
    (plan, missing)
  });

  let started = with(|export| export.started_at);
  let (date, label) = (time::local_date(started), time::local_full(started));
  let origin = dom::window().location().origin().unwrap_or_default();
  let made = Made {
    at_ms: started,
    date: &date,
    label: &label,
    origin: &origin,
    dos_time: time::dos_time(started),
  };
  let slot = DERIVING.with(Clone::clone);
  let total = plan.iter().filter(|(_, open, _)| open.is_some()).count();
  let mut exported = Vec::with_capacity(plan.len());
  let mut done = 0;
  for (stored, open, skipped) in plan {
    let outcome = match open {
      Some((dek, passkey)) => {
        done += 1;
        progress(&format!("Sealing {done} of {total}…"));
        // A salt of its own for every box: one shared by two boxes would show that
        // they share a passkey.
        let (params, salt) = (KdfParams::default(), random());
        let kek = kdf::derive(&slot, &passkey, &salt, params).await?;
        if stale(epoch) {
          return Err(String::new());
        }
        let key = ExportKey::new(kek, params, salt).ok_or(SEALING_FAILED)?;
        seal_box(&stored, &dek, &key, &made)?
      }
      None if skipped => Outcome::Skipped,
      None => Outcome::Empty,
    };
    exported.push(Exported { stored, outcome });
  }
  let bytes =
    bundle::archive(&exported, &missing, &made).ok_or("That's too much for one zip file.")?;
  Ok((
    format!("{}.zip", bundle::folder(&made)),
    bytes,
    missing.len(),
  ))
}

/// Open every item of a box and seal them together as one text.
fn seal_box(
  stored: &ExportedBox,
  dek: &v2::BoxDek,
  key: &ExportKey,
  made: &Made,
) -> Result<Outcome, String> {
  let envelope = stored.key_envelope.as_deref().and_then(KeyEnvelope::parse);
  let envelope = envelope.ok_or(SEALING_FAILED)?;
  let mut opened = Vec::with_capacity(stored.items.len());
  let mut unreadable = 0;
  for item in &stored.items {
    let sealed = &item.sealed;
    match v2::open_item(&sealed.payload, dek, envelope.box_uid(), &sealed.item_uid) {
      Ok((name, text)) => opened.push((Zeroizing::new(name), Zeroizing::new(text), item)),
      Err(_) => unreadable += 1,
    }
  }
  let entries: Vec<Entry> = opened
    .iter()
    .map(|(name, text, item)| Entry {
      name,
      text,
      created_at: item.created_at,
      updated_at: item.updated_at,
    })
    .collect();
  let text = bundle::box_text(&stored.name, &entries, unreadable, made, &time::local_full);
  let payload = hash_tool::seal_checked(&text, key, random()).ok_or(SEALING_FAILED)?;
  Ok(Outcome::Sealed {
    payload,
    items: entries.len(),
    unreadable,
  })
}
