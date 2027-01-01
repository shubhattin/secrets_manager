//! The box page (`src/views/vault.rs`): opening, reading, editing, locking.
//!
//! Passkeys, keys and decrypted items live in [`STATE`] and nowhere else. They are gone
//! when the box is locked, after [`IDLE_MS`] without input, and when the page goes away.
//! What may change it is decided in [`state`].
//!
//! Boxes in the first encryption format are converted here ([`upgrade`]) once everything
//! in them is open, because only then all of it can be encrypted again.

mod state;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use vault_core::api::{AddItem, DeleteItem, EditItem, Item, Migrate, Refusal, Rekey, ReplaceItem};
use vault_core::crypto::BoxKey;
use vault_core::crypto::v2::{self, BoxDek, KdfParams, KeyEnvelope};
use vault_core::text::{self, Strength, passkey_strength, split_label};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{Element, HtmlDialogElement, HtmlElement, HtmlFormElement, HtmlTextAreaElement};
use zeroize::{Zeroize, Zeroizing};

use crate::dom::{self, by_id, closest, document, find, find_all, random, spawn, toast};
use crate::net::{self, Failure};
use crate::{kdf, nav};
use state::{Draft, Entry, Key, Opened, Passkey, Secret, State, Unanswered, Upgrade, seal_v2};

/// Lock after this long without mouse or keyboard input.
const IDLE_MS: f64 = 5.0 * 60.0 * 1000.0;

/// How much longer a save that hangs, or the like, may hold that up.
const IDLE_GRACE_MS: f64 = 60.0 * 1000.0;

const GENERATED_LEN: usize = 20;

/// Shortest passkey that can be chosen, in characters. Opening takes any.
const PASSKEY_MIN: usize = 8;

const ENCRYPTING_FAILED: &str = "Encrypting failed, so nothing was saved.";

thread_local! {
  static STATE: RefCell<State> = RefCell::default();
  static WRITING: Cell<bool> = const { Cell::new(false) };
  /// The key being derived for the box on the page.
  static DERIVING: kdf::Slot = kdf::Slot::default();
}

fn with<T>(action: impl FnOnce(&mut State) -> T) -> T {
  STATE.with_borrow_mut(action)
}

async fn derive(
  passkey: &Passkey,
  salt: &[u8; v2::SALT_LEN],
  params: KdfParams,
) -> Result<v2::Kek, String> {
  let slot = DERIVING.with(Clone::clone);
  kdf::derive(&slot, passkey, salt, params).await
}

/// Nobody waits for it any more.
fn stop_deriving() {
  DERIVING.with(kdf::Slot::stop);
}

/// Held while something is sent to the server.
struct Turn;

impl Drop for Turn {
  fn drop(&mut self) {
    WRITING.set(false);
  }
}

/// Writes take turns: one that replaces every item, and one that changes a single item,
/// would each be based on what the other is about to change.
async fn turn() -> Turn {
  while WRITING.get() {
    dom::sleep(30).await;
  }
  WRITING.set(true);
  Turn
}

// ---------------------------------------------------------------------------
// Opening and locking
// ---------------------------------------------------------------------------

/// Read the box on the page, if there is one, and try the passkeys used so far.
pub fn mount() {
  touch();
  stop_deriving();
  let page = by_id("box");
  let attr = |name: &str| page.as_ref()?.get_attribute(name);
  let items = attr("data-items").and_then(|json| serde_json::from_str(&json).ok());
  let number = |name: &str| attr(name).and_then(|n| n.parse().ok());
  let wait = with(|state| {
    state.epoch = state.epoch.wrapping_add(1);
    state.box_id = number("data-box-id").unwrap_or(0);
    state.version = if number("data-crypto-version") == Some(1) {
      1
    } else {
      2
    };
    state.envelope = attr("data-key-envelope").and_then(|e| KeyEnvelope::parse(&e));
    state.key = None;
    state.passkey = None;
    state.typed = false;
    state.upgrading = false;
    state.unanswered = None;
    state.drafts.clear();
    state.open.clear();
    state.sealed = items.unwrap_or_default();
    if state.version == 1 {
      state.open_v1_with_keyring();
    }
    state.envelope.is_some() && !state.keyring.is_empty()
  });
  if page.is_none() {
    return;
  }
  render();
  if wait {
    spawn(open_v2_with_keyring());
  } else if with(|state| state.key.is_none()) {
    focus_passkey();
  }
}

async fn open_v2_with_keyring() {
  let Some(form) = find(&document(), "#box form[data-submit=unlock]") else {
    return;
  };
  let (epoch, keyring) = with(|state| (state.epoch, state.keyring.clone()));
  dom::set_busy(&form, true);
  for passkey in keyring {
    match open_with_passkey(&passkey, epoch).await {
      Opened::Yes => {
        take_passkey("passkey");
        dom::set_busy(&form, false);
        render();
        return;
      }
      Opened::Gone | Opened::NewKey => break,
      Opened::WrongPasskey | Opened::Failed(_) => {}
    }
  }
  dom::set_busy(&form, false);
  if with(|state| state.epoch == epoch) {
    focus_passkey();
  }
}

fn focus_passkey() {
  // Phones would pop up the keyboard over the page.
  if window_is_wide() {
    dom::focus("passkey");
    dom::focus("passkey-new");
  }
}

fn window_is_wide() -> bool {
  let width = dom::window().inner_width().ok().and_then(|w| w.as_f64());
  width.is_some_and(|w| w >= 1024.0)
}

/// Read a passkey field and empty it. Passkeys are used exactly as typed.
fn take_passkey(id: &str) -> Secret {
  let Some(field) = by_id(id) else {
    return Secret::default();
  };
  let passkey = Zeroizing::new(dom::value(&field));
  dom::set_value(&field, "");
  passkey
}

fn refuse(form: &Element, field: &str, message: &str) {
  dom::show_error(form, message);
  let _ = form.class_list().remove_1("refused");
  // Reading a layout value makes the browser restart the animation.
  let _ = form.client_width();
  let _ = form.class_list().add_1("refused");
  dom::focus(field);
}

pub fn unlock(form: HtmlFormElement) {
  let refusal = "That passkey doesn't open this box.";
  open_from(form, "passkey", refusal, || {
    let unasked = with(|state| {
      state.typed = true;
      state.upgrading = state.upgrade() == Some(Upgrade::Now);
      state.upgrading
    });
    render();
    restore_drafts();
    if unasked {
      upgrade(None);
    }
  });
}

pub fn unlock_strays(form: HtmlFormElement) {
  let refusal = "That passkey doesn't open them.";
  open_from(form, "passkey-strays", refusal, || {
    // Not `render`: another item may be in the middle of being edited.
    add_missing_rows();
    render_counts();
    restore_drafts();
  });
}

fn open_from(form: HtmlFormElement, field: &'static str, refusal: &'static str, show: fn()) {
  let passkey = Rc::new(take_passkey(field));
  let epoch = with(|state| state.epoch);
  dom::show_error(&form, "");
  dom::set_busy(&form, true);
  spawn(async move {
    let opened = open_with_passkey(&passkey, epoch).await;
    dom::set_busy(&form, false);
    match opened {
      Opened::Yes => show(),
      Opened::WrongPasskey => refuse(&form, field, refusal),
      Opened::Failed(message) => {
        // Not the passkey's fault, so it needn't be typed again.
        if let Some(field) = by_id(field) {
          dom::set_value(&field, &passkey);
        }
        dom::show_error(&form, &message);
      }
      Opened::NewKey => refuse(
        &form,
        field,
        "This box got a new passkey just now. Enter that one.",
      ),
      Opened::Gone => {}
    }
  });
}

/// Try a passkey on the box as it was at `epoch`.
async fn open_with_passkey(passkey: &Passkey, epoch: u32) -> Opened {
  let (version, envelope) = with(|state| (state.version, state.envelope.clone()));
  let key = if version == 1 {
    Key::V1(BoxKey::derive(passkey))
  } else {
    let Some(envelope) = envelope else {
      return Opened::Failed(
        "This box's key is missing or damaged, so no passkey can open it. Reload the page to try again."
          .to_owned(),
      );
    };
    let kek = derive(passkey, envelope.salt(), envelope.params()).await;
    if let Some(moved_on) = with(|state| state.moved_on(Some(&envelope), epoch)) {
      return moved_on;
    }
    let kek = match kek {
      Ok(kek) => kek,
      Err(message) => return Opened::Failed(message),
    };
    match v2::unwrap_dek(&envelope, &kek) {
      Ok(dek) => Key::v2(dek, envelope),
      Err(_) => return Opened::WrongPasskey,
    }
  };
  with(|state| state.accept(key, passkey, epoch))
}

/// Encrypt what is being typed. False if some of it can't be kept right now; then none is,
/// unless `anyway`.
fn keep_drafts(anyway: bool) -> bool {
  let before = with(|state| state.drafts.len());
  let mut all = true;
  for form in find_all(&document(), "[data-editor][data-dirty]") {
    // Being saved, or the key it would be encrypted with may be on its way out.
    let in_use = form.has_attribute("inert") || (WRITING.get() && !anyway);
    if in_use || keep_draft(&form).is_none() {
      all = false;
    }
  }
  if !all && !anyway {
    with(|state| state.drafts.truncate(before));
  }
  all
}

fn keep_draft(form: &Element) -> Option<()> {
  let item = row_of(form).map(|(_, id)| id);
  let (name, text) = (field_of(form, "name"), field_of(form, "text"));
  with(|state| {
    let (key, old) = match item {
      Some(id) => {
        let entry = state.entry(id)?;
        (&entry.key, Some(&entry.item.sealed))
      }
      None => (state.key.as_ref()?, None),
    };
    let sealed = key.seal(old, &name, &text)?;
    state.drafts.push(Draft { item, sealed });
    Some(())
  })
}

/// Reopen the editors of the drafts that can be read now.
fn restore_drafts() {
  let (restored, lost) = with(State::take_drafts);
  for draft in restored {
    if let Some(editor) = editor(&draft.name, &draft.text) {
      let _ = editor.set_attribute("data-dirty", "");
      place_editor(&editor, draft.item);
    }
  }
  if lost {
    toast("Some unsaved typing couldn't be brought back: the key it was kept with is gone.");
  }
}

/// Read a passkey typed twice.
fn take_new_passkey(form: &Element, first: &str, again: &str) -> Option<Passkey> {
  let value = |id: &str| Zeroizing::new(by_id(id).map(|f| dom::value(&f)).unwrap_or_default());
  let (passkey, repeated) = (value(first), value(again));
  let problem = if passkey.chars().count() < PASSKEY_MIN {
    Some((
      first,
      format!("Use at least {PASSKEY_MIN} characters. Four or more random words are best."),
    ))
  } else if passkey != repeated {
    Some((again, "The two passkeys aren't the same.".to_owned()))
  } else {
    None
  };
  if let Some((field, message)) = problem {
    refuse(form, field, &message);
    return None;
  }
  dom::show_error(form, "");
  take_passkey(first);
  take_passkey(again);
  Some(Rc::new(passkey))
}

/// A new random key for a box, wrapped by `passkey`.
async fn new_key(box_uid: &str, passkey: &Passkey) -> Result<(BoxDek, KeyEnvelope), Failure> {
  let (params, salt) = (KdfParams::default(), random());
  let kek = derive(passkey, &salt, params).await;
  let kek = kek.map_err(Failure::NotSaved)?;
  let mut bytes = random();
  let dek = BoxDek::new(bytes);
  bytes.zeroize();
  let envelope = v2::wrap_dek_checked(&dek, &kek, box_uid, params, salt, random())
    .ok_or_else(|| Failure::NotSaved(ENCRYPTING_FAILED.to_owned()))?;
  Ok((dek, envelope))
}

/// In an empty box. Nothing is sent until the first item is saved.
pub fn choose_passkey(form: HtmlFormElement) {
  let Some(passkey) = take_new_passkey(&form, "passkey-new", "passkey-repeat") else {
    return;
  };
  let epoch = with(|state| state.epoch);
  dom::set_busy(&form, true);
  spawn(async move {
    let key = new_key(&v2::uid(random()), &passkey).await;
    dom::set_busy(&form, false);
    if with(|state| state.epoch != epoch) {
      return;
    }
    match key {
      Ok((dek, envelope)) => {
        with(|state| {
          // An empty v1 box becomes a v2 box with its first item.
          state.version = 2;
          state.envelope = Some(envelope.clone());
          state.remember(Key::v2(dek, envelope), &passkey);
        });
        render();
        add_item();
      }
      Err(failure) => dom::show_error(&form, failure.message()),
    }
  });
}

pub fn lock_by_hand() {
  if has_unsaved() && !dom::confirm("You haven't saved your changes. Lock without saving?") {
    return;
  }
  discard_edits();
  lock();
  focus_passkey();
}

fn lock() {
  with(State::lock);
  stop_deriving();
  dom::clear_toast();
  if by_id("box").is_some() {
    dom::set_text(&document(), "#delete-item [data-item-name]", "");
    for dialog in find_all(&document(), "#box dialog[open]") {
      if let Some(dialog) = dialog.dyn_ref::<HtmlDialogElement>() {
        dialog.close();
      }
    }
    for field in find_all(&document(), "#box [data-passkey]") {
      dom::set_value(&field, "");
    }
    render();
  }
}

/// The page is going away, maybe into the back/forward cache.
pub fn forget_everything() {
  with(|state| state.drafts.clear());
  lock();
}

pub fn touch() {
  with(|state| state.last_input = js_sys::Date::now());
}

/// Unsaved typing comes back when the box is opened again. What is being saved right now
/// can hold this up, but not for long.
pub fn lock_if_idle() {
  let (in_use, last_input) = with(|state| (!state.keyring.is_empty(), state.last_input));
  let idle = js_sys::Date::now() - last_input;
  if !in_use || idle <= IDLE_MS {
    return;
  }
  let overdue = idle > IDLE_MS + IDLE_GRACE_MS;
  let kept = keep_drafts(overdue);
  if !kept && !overdue {
    return;
  }
  lock();
  toast(if !kept {
    "Locked after five minutes without use. Changes that were still being saved couldn't be kept: check whether they arrived."
  } else if has_unsaved() {
    "Locked after five minutes without use. Your unsaved typing comes back when you open it."
  } else {
    "Locked after five minutes without use."
  });
}

pub fn has_unsaved() -> bool {
  with(|state| !state.drafts.is_empty()) || find(&document(), "[data-editor][data-dirty]").is_some()
}

/// The user agreed to leave; don't let `beforeunload` ask again.
pub fn discard_edits() {
  with(|state| state.drafts.clear());
  for editor in find_all(&document(), "[data-editor][data-dirty]") {
    let _ = editor.remove_attribute("data-dirty");
  }
}

// ---------------------------------------------------------------------------
// Showing items
// ---------------------------------------------------------------------------

/// Draw the box from [`STATE`]. Ends any editing.
fn render() {
  let Some(page) = by_id("box") else { return };
  with(|state| {
    let shown = if state.key.is_some() {
      "open"
    } else if state.sealed.is_empty() && state.drafts.is_empty() && state.envelope.is_none() {
      "new"
    } else {
      "locked"
    };
    let _ = page.set_attribute("data-state", shown);
    if let Some(list) = by_id("items") {
      list.set_text_content(None);
      for entry in &state.open {
        if let Some(row) = item_row(entry) {
          let _ = list.append_child(&row);
        }
      }
    }
  });
  if let Some(slot) = by_id("new-item") {
    slot.set_text_content(None);
  }
  for field in find_all(&document(), "#box [data-filter]") {
    dom::set_value(&field, "");
  }
  if let Some(button) = find(&document(), "[data-act=show-all]") {
    set_show_all(&button, false);
  }
  render_counts();
}

/// The parts that depend on how many items there are, and on the passkey.
fn render_counts() {
  let (open, sealed, version, weak, upgrade) = with(|state| {
    let weak = |passkey: &Passkey| passkey_strength(passkey) == Strength::Weak;
    (
      state.open.len(),
      state.sealed.len(),
      state.version,
      state.passkey.as_ref().is_some_and(weak),
      state.upgrade().filter(|_| !state.upgrading),
    )
  });
  dom::show("item-tools", open > 0);
  dom::show("items-empty", open == 0 && sealed == 0);
  // Before the upgrade it's in the way: changing the passkey needs every item open.
  dom::show("weak-passkey", weak && version == 2 && open > 0);
  dom::show("upgrade", upgrade.is_some());
  dom::show("upgrade-ask", upgrade != Some(Upgrade::ChoosePasskey));
  dom::show("upgrade-choose", upgrade == Some(Upgrade::ChoosePasskey));
  // In a v1 box another passkey may open the rest. A v2 box has only one key.
  for (panel, shown, one, many) in [
    (
      "strays",
      version == 1,
      "1 item is still locked",
      "items are still locked",
    ),
    (
      "damaged",
      version == 2,
      "1 item can't be read",
      "items can't be read",
    ),
  ] {
    dom::show(panel, shown && sealed > 0);
    if let Some(panel) = by_id(panel) {
      let title = match sealed {
        1 => one.to_owned(),
        n => format!("{n} {many}"),
      };
      dom::set_text(&panel, "[data-title]", &title);
    }
  }
  filter_items();
}

/// Names are looked up here rather than kept in attributes of the page.
pub fn filter_items() {
  let query = find(&document(), "#item-tools [data-filter]").map(|f| dom::value(&f));
  let name = |row: &HtmlElement| {
    if find(row, "[data-editor]").is_some() {
      return None;
    }
    let (_, id) = row_of(row)?;
    with(|state| state.entry(id).map(|entry| entry.name.to_string()))
  };
  let rows = find_all(&document(), "#items > li");
  dom::filter(rows, name, &query.unwrap_or_default(), "items-none");
}

/// Insert rows for open items that have none yet, in order, leaving the rest alone.
fn add_missing_rows() {
  let Some(list) = by_id("items") else { return };
  let mut rows = find_all(&list, ":scope > li").into_iter().peekable();
  with(|state| {
    for entry in &state.open {
      let id = entry.item.id.to_string();
      if rows
        .next_if(|row| row.get_attribute("data-id").as_deref() == Some(&id))
        .is_some()
      {
        continue;
      }
      if let Some(row) = item_row(entry) {
        let _ = list.insert_before(&row, rows.peek().map(AsRef::as_ref));
      }
    }
  });
}

fn item_row(entry: &Entry) -> Option<HtmlElement> {
  let row = dom::from_template("tpl-item")?;
  let _ = row.set_attribute("data-id", &entry.item.id.to_string());
  // The old app let names be blank.
  let name = match entry.name.trim() {
    "" => "(no name)",
    name => name,
  };
  dom::set_text(&row, "[data-name]", name);
  Some(row)
}

/// The row around `control`, and its item's id.
fn row_of(control: &Element) -> Option<(HtmlElement, i32)> {
  let row = closest(control, "#items > li")?;
  let id = row.get_attribute("data-id")?.parse().ok()?;
  Some((row, id))
}

pub fn toggle_item(control: &HtmlElement) {
  if let Some((row, _)) = row_of(control) {
    let shown = control.get_attribute("aria-expanded").as_deref() == Some("true");
    set_shown(&row, !shown);
  }
}

pub fn toggle_all(button: &HtmlElement) {
  let shown = button.get_attribute("aria-pressed").as_deref() != Some("true");
  set_show_all(button, shown);
  for row in find_all(&document(), "#items > li") {
    set_shown(&row, shown);
  }
}

fn set_show_all(button: &Element, pressed: bool) {
  button.set_text_content(Some(if pressed { "Hide all" } else { "Show all" }));
  let _ = button.set_attribute("aria-pressed", if pressed { "true" } else { "false" });
}

/// Show or hide an item's contents. Hidden contents are not in the page at all.
fn set_shown(row: &HtmlElement, shown: bool) {
  let (Some(toggle), Some(body)) = (find(row, "[data-act=toggle]"), find(row, "[data-body]"))
  else {
    return;
  };
  let Some((_, id)) = row_of(row) else { return };
  let _ = toggle.set_attribute("aria-expanded", if shown { "true" } else { "false" });
  body.set_hidden(!shown);
  body.set_text_content(None);
  if !shown {
    return;
  }
  with(|state| {
    let Some(entry) = state.entry(id) else { return };
    if entry.text.trim().is_empty() {
      body.set_text_content(Some("No contents."));
      return;
    }
    for (i, line) in entry.text.lines().enumerate() {
      let Some(element) = dom::from_template("tpl-line") else {
        return;
      };
      let _ = element.set_attribute("data-line", &i.to_string());
      let (label, value) = split_label(line).unwrap_or(("", line));
      dom::set_text(&element, "[data-label]", label);
      dom::set_text(&element, "[data-value]", value);
      if line.trim().is_empty()
        && let Some(button) = find(&element, "button")
      {
        button.remove();
      }
      let _ = body.append_child(&element);
    }
  });
}

pub fn copy_item(control: &HtmlElement) {
  let Some((_, id)) = row_of(control) else {
    return;
  };
  if let Some(text) = with(|state| state.entry(id).map(|entry| entry.text.clone())) {
    copy(text, "Copied the contents.".to_owned());
  }
}

/// Copy a line, or only the value if it is a `label: value` one.
pub fn copy_line(control: &HtmlElement) {
  let line = closest(control, "[data-line]").and_then(|l| l.get_attribute("data-line"));
  let (Some((_, id)), Some(at)) = (row_of(control), line.and_then(|l| l.parse().ok())) else {
    return;
  };
  let line = with(|state| {
    let line = state.entry(id)?.text.lines().nth(at)?.to_owned();
    Some(Zeroizing::new(line))
  });
  let Some(line) = line else { return };
  match split_label(&line) {
    Some((label, value)) => {
      let label = label.trim().trim_end_matches([':', '=']).trim();
      copy(
        Zeroizing::new(value.to_owned()),
        format!("Copied what follows “{label}”."),
      );
    }
    None => copy(line, "Copied the line.".to_owned()),
  }
}

fn copy(text: Secret, done: String) {
  spawn(async move {
    let clipboard = dom::window().navigator().clipboard();
    // Missing on pages not served over HTTPS (or localhost).
    let copied = if AsRef::<JsValue>::as_ref(&clipboard).is_undefined() {
      false
    } else {
      JsFuture::from(clipboard.write_text(&text)).await.is_ok()
    };
    drop(text);
    toast(if copied {
      &done
    } else {
      "The browser didn't allow copying. Select the text instead."
    });
  });
}

// ---------------------------------------------------------------------------
// Editing
// ---------------------------------------------------------------------------

fn editor(name: &str, text: &str) -> Option<HtmlElement> {
  let editor = dom::from_template("tpl-editor")?;
  for (field, value) in [("name", name), ("text", text)] {
    let field = find(&editor, &format!("[data-field={field}]"))?;
    dom::set_value(&field, value);
  }
  Some(editor)
}

fn field_of(form: &Element, name: &str) -> Secret {
  let field = find(form, &format!("[data-field={name}]"));
  Zeroizing::new(field.map_or_else(String::new, |f| dom::value(&f)))
}

/// Put `editor` in the row of `item`, or in the place for new items.
fn place_editor(editor: &HtmlElement, item: Option<i32>) {
  let place = match item {
    Some(id) => find(&document(), &format!("#items > li[data-id=\"{id}\"]")),
    None => by_id("new-item"),
  };
  let Some(place) = place else { return };
  if item.is_some() {
    place.set_class_name("");
  } else {
    let _ = editor.class_list().add_1("mt-6");
  }
  place.set_text_content(None);
  let _ = place.append_child(editor);
}

fn focus_editor(editor: &HtmlElement, field: &str) {
  if let Some(field) = find(editor, &format!("[data-field={field}]")) {
    let _ = field.focus();
  }
}

pub fn add_item() {
  let Some(slot) = by_id("new-item") else {
    return;
  };
  if let Some(open) = find(&slot, "[data-editor]") {
    focus_editor(&open, "name");
    return;
  }
  if let Some(editor) = editor("", "") {
    place_editor(&editor, None);
    focus_editor(&editor, "name");
  }
}

pub fn edit_item(control: &HtmlElement) {
  let Some((_, id)) = row_of(control) else {
    return;
  };
  let editor = with(|state| {
    let entry = state.entry(id)?;
    editor(&entry.name, &entry.text)
  });
  if let Some(editor) = editor {
    place_editor(&editor, Some(id));
    focus_editor(&editor, "text");
  }
}

pub fn cancel_edit(control: &HtmlElement) {
  let Some(form) = closest(control, "[data-editor]") else {
    return;
  };
  let dirty = form.has_attribute("data-dirty");
  if dirty && !dom::confirm("You haven't saved your changes. Drop them?") {
    return;
  }
  match row_of(&form) {
    Some((row, id)) => redraw(&row, id),
    None => form.remove(),
  }
}

/// Put an item's normal row back in place of `row`.
fn redraw(row: &HtmlElement, id: i32) {
  let new = with(|state| state.entry(id).and_then(item_row));
  match new {
    Some(new) => drop(row.replace_with_with_node_1(&new)),
    None => row.remove(),
  }
  render_counts();
}

pub fn generate_password(control: &HtmlElement) {
  let Some(form) = closest(control, "[data-editor]") else {
    return;
  };
  let area = find(&form, "[data-field=text]").and_then(|f| f.dyn_into().ok());
  let Some(area): Option<HtmlTextAreaElement> = area else {
    return;
  };
  let password = text::generate_password(GENERATED_LEN, || random::<1>()[0]);
  let end = area.value().encode_utf16().count() as u32;
  let from = area.selection_start().ok().flatten().unwrap_or(end);
  let to = area.selection_end().ok().flatten().unwrap_or(end);
  if area
    .set_range_text_with_start_and_end(&password, from, to)
    .is_ok()
  {
    let _ = form.set_attribute("data-dirty", "");
    let after = Some(from + GENERATED_LEN as u32);
    let _ = area.set_selection_start(after);
    let _ = area.set_selection_end(after);
  }
  let _ = area.focus();
}

/// One save, decided on when its turn has come.
struct Save {
  key: Key,
  sealed: vault_core::api::Sealed,
  base: String,
  known: Vec<(i32, String)>,
  initial_envelope: Option<String>,
  expected_envelope_rev: Option<String>,
}

/// `None` if the item or the key is gone.
fn plan_save(item: Option<i32>, name: &str, text: &str) -> Option<Result<Save, Failure>> {
  with(|state| {
    // An existing item keeps the key it was opened with.
    let (key, old) = match item {
      Some(id) => {
        let entry = state.entry(id)?;
        (entry.key.clone(), Some(entry.item.sealed.clone()))
      }
      None => (state.key.clone()?, None),
    };
    let sealed = state.unanswered.take().filter(|sent| {
      (sent.box_id, sent.item) == (state.box_id, item)
        && sent.key == key
        && key
          .open(&sent.sealed)
          .is_some_and(|(n, t)| n.as_str() == name && t.as_str() == text)
    });
    let sealed = match sealed {
      Some(sent) => Some(sent.sealed),
      None => key.seal(old.as_ref(), name, text),
    };
    let Some(sealed) = sealed else {
      return Some(Err(Failure::NotSaved(ENCRYPTING_FAILED.to_owned())));
    };
    let mut save = Save {
      base: old.map(|old| old.revision()).unwrap_or_default(),
      known: Vec::new(),
      initial_envelope: None,
      expected_envelope_rev: None,
      key,
      sealed,
    };
    // Of the key that sealed it, whatever the box has by now: the server compares.
    match save.key.envelope() {
      Some(envelope) if state.is_empty() => save.initial_envelope = Some(envelope.to_stored()),
      Some(envelope) => save.expected_envelope_rev = Some(envelope.envelope_revision()),
      None => {
        let known = state.open.iter().map(|entry| &entry.item);
        let known = known.chain(&state.sealed);
        save.known = known.map(|i| (i.id, i.sealed.revision())).collect();
      }
    }
    Some(Ok(save))
  })
}

pub fn save_item(form: HtmlFormElement) {
  let (name, text) = (
    Zeroizing::new(field_of(&form, "name").trim().to_owned()),
    field_of(&form, "text"),
  );
  if name.is_empty() {
    refuse(&form, "", "Give it a name.");
    focus_editor(&form, "name");
    return;
  }
  let row = row_of(&form);
  let item = row.as_ref().map(|(_, id)| *id);
  let box_id = with(|state| state.box_id);
  dom::show_error(&form, "");
  dom::set_busy(&form, true);
  // Unsaved until the server says otherwise, so leaving now still asks first.
  let _ = form.set_attribute("data-dirty", "");
  let _ = form.toggle_attribute_with_force("inert", true);
  spawn(async move {
    let _turn = turn().await;
    // Locked while it waited: the user agreed to drop it.
    let planned = if form.is_connected() {
      plan_save(item, &name, &text)
    } else {
      None
    };
    let (saved, sent) = match planned {
      None => {
        let _ = form.toggle_attribute_with_force("inert", false);
        dom::set_busy(&form, false);
        return;
      }
      Some(Err(failure)) => (Err(failure), None),
      Some(Ok(save)) => {
        let (key, sealed) = (save.key.clone(), save.sealed.clone());
        (send(box_id, item, save).await, Some((key, sealed)))
      }
    };
    let _ = form.toggle_attribute_with_force("inert", false);
    dom::set_busy(&form, false);
    match (saved, sent) {
      (Ok(id), Some((key, sealed))) => {
        let entry = Entry {
          item: Item { id, sealed },
          name,
          text,
          key,
        };
        with(|state| state.store(box_id, entry));
        match row {
          // Locked, or on another box, since the save began.
          _ if !form.is_connected() => {
            if with(|state| state.box_id == box_id && state.key.is_none()) {
              render();
            }
          }
          Some((row, _)) => redraw(&row, id),
          None => {
            form.remove();
            add_missing_rows();
            render_counts();
          }
        }
        toast("Saved.");
      }
      (saved, sent) => {
        let message = saved.err().map_or_else(String::new, |failure| {
          let was_v1 = matches!(sent, Some((Key::V1(_), _)));
          for_old_boxes(&failure, was_v1).to_owned()
        });
        with(|state| {
          if state.box_id == box_id
            && state.key.is_some()
            && let Some((key, sealed)) = sent
          {
            state.unanswered = Some(Unanswered {
              box_id,
              item,
              key,
              sealed,
            });
          }
        });
        if form.is_connected() {
          dom::show_error(&form, &message);
        } else {
          toast(&message);
        }
      }
    }
  });
}

/// Returns the item's id.
async fn send(box_id: i32, item: Option<i32>, save: Save) -> Result<i32, Failure> {
  let url = format!("/api/boxes/{box_id}/items");
  match item {
    Some(id) => {
      let edit = EditItem {
        base: save.base,
        sealed: save.sealed,
        expected_envelope_rev: save.expected_envelope_rev,
      };
      net::post::<()>(&format!("{url}/{id}"), &edit).await?;
      Ok(id)
    }
    None => {
      let add = AddItem {
        known: save.known,
        sealed: save.sealed,
        initial_envelope: save.initial_envelope,
        expected_envelope_rev: save.expected_envelope_rev,
      };
      Ok(net::post::<Item>(&url, &add).await?.id)
    }
  }
}

/// An item in the old format was fine when this tab loaded the box. If it isn't now,
/// another tab has upgraded the box.
fn for_old_boxes(failure: &Failure, was_v1: bool) -> &str {
  match failure {
    Failure::Refused(Refusal::Malformed) if was_v1 => Refusal::AlreadyMigrated.message(),
    _ => failure.message(),
  }
}

// ---------------------------------------------------------------------------
// Replacing everything in a box
// ---------------------------------------------------------------------------

/// Seconds to wait before sending an unanswered replacement again. The server
/// recognizes one that did arrive by its envelope.
const RETRY_AFTER: [i32; 2] = [1, 4];

/// Encrypt the open box again, every item, with a new key wrapped by `passkey`. The
/// caller holds the [`Turn`].
async fn replace_all(passkey: &Passkey, rekey: bool) -> Result<(), Failure> {
  let failed = |message: &str| Failure::NotSaved(message.to_owned());
  let locked = || failed("The box was locked, so nothing was changed.");
  let (box_id, epoch, old) = with(|state| (state.box_id, state.epoch, state.key.clone()));
  let old = old.ok_or_else(locked)?;
  // The box keeps its name for good; only what it's called inside is new to v1 boxes.
  let box_uid = match old.envelope() {
    Some(envelope) => envelope.box_uid().to_owned(),
    None => v2::uid(random()),
  };
  let (dek, envelope) = new_key(&box_uid, passkey).await?;
  let items = with(|state| {
    if state.epoch != epoch {
      return Err(locked());
    }
    if !state.sealed.is_empty() {
      return Err(failed("Some items are still locked."));
    }
    let items = state.open.iter().map(|entry| {
      let old = &entry.item.sealed;
      let sealed = seal_v2(&dek, &box_uid, Some(old), &entry.name, &entry.text);
      Ok(ReplaceItem {
        id: entry.item.id,
        base: old.revision(),
        sealed: sealed.ok_or_else(|| failed(ENCRYPTING_FAILED))?,
      })
    });
    items.collect::<Result<Vec<_>, Failure>>()
  })?;
  let key_envelope = envelope.to_stored();
  let url = format!("/api/boxes/{box_id}");
  let items = if rekey {
    let request = Rekey {
      key_envelope,
      expected_envelope_rev: old.envelope_revision(),
      items,
    };
    post_until_answered(&format!("{url}/rekey"), &request).await?;
    request.items
  } else {
    let request = Migrate {
      key_envelope,
      items,
    };
    post_until_answered(&format!("{url}/migrate"), &request).await?;
    request.items
  };
  let new = Key::v2(dek, envelope);
  let locked = with(|state| {
    state.adopt(box_id, old.envelope(), new, passkey, &items);
    state.key.is_none()
  });
  if locked {
    // If a key is being derived, it is from the envelope just replaced.
    stop_deriving();
  }
  Ok(())
}

async fn post_until_answered(url: &str, request: &impl serde::Serialize) -> Result<(), Failure> {
  for seconds in RETRY_AFTER {
    match net::post(url, request).await {
      Err(Failure::Unanswered) => dom::sleep(seconds * 1000).await,
      answer => return answer,
    }
  }
  net::post(url, request).await
}

/// The user has seen the items, and wants the box upgraded.
pub fn upgrade_by_hand(button: &HtmlElement) {
  upgrade(Some(button.clone()));
}

/// Turn a v1 box into a v2 box. Every item in it is open, and it is clear that they were
/// opened with the right passkey: see [`State::upgrade`]. Nothing depends on this working
/// out. Until it does, the box stays as it was, and offers a button to try again.
fn upgrade(button: Option<HtmlElement>) {
  if let Some(button) = &button {
    dom::set_button_busy(button, true);
  }
  let epoch = with(|state| state.epoch);
  spawn(async move {
    let turn = turn().await;
    let plan = with(|state| {
      let wanted = matches!(state.upgrade()?, Upgrade::Now | Upgrade::Ask);
      let passkey = state.passkey.clone()?;
      (wanted && state.epoch == epoch).then_some(passkey)
    });
    let upgraded = match &plan {
      Some(passkey) => Some(replace_all(passkey, false).await),
      None => None,
    };
    drop(turn);
    if let Some(button) = &button {
      dom::set_button_busy(button, false);
    }
    if with(|state| state.epoch != epoch) {
      return;
    }
    with(|state| state.upgrading = false);
    render_counts();
    match upgraded {
      None => {}
      Some(Ok(())) => toast("This box now uses stronger encryption."),
      Some(Err(Failure::Refused(Refusal::AlreadyMigrated))) => {
        if has_unsaved() {
          toast(Refusal::AlreadyMigrated.message());
        } else {
          nav::reload();
        }
      }
      Some(Err(failure)) => {
        web_sys::console::warn_1(&format!("upgrade: {}", failure.message()).into());
        toast(
          "This box works as before, but couldn't be upgraded yet. Try again with the button above its items.",
        );
      }
    }
  });
}

// ---------------------------------------------------------------------------
// Dialogs
// ---------------------------------------------------------------------------

fn dialog(id: &str) -> Option<HtmlDialogElement> {
  by_id(id)?.dyn_into().ok()
}

fn close_dialog(id: &str) {
  if let Some(dialog) = dialog(id) {
    dialog.close();
  }
}

pub fn ask_delete_item(control: &HtmlElement) {
  let (Some((_, id)), Some(dialog)) = (row_of(control), dialog("delete-item")) else {
    return;
  };
  let Some(name) = with(|state| state.entry(id).map(|e| e.name.clone())) else {
    return;
  };
  dom::set_text(&dialog, "[data-item-name]", &name);
  if let Some(form) = find(&dialog, "form") {
    let _ = form.set_attribute("data-item-id", &id.to_string());
    dom::show_error(&form, "");
  }
  let _ = dialog.show_modal();
}

pub fn delete_item(form: HtmlFormElement) {
  let id = form
    .get_attribute("data-item-id")
    .and_then(|id| id.parse().ok());
  let Some(id): Option<i32> = id else { return };
  let box_id = with(|state| state.box_id);
  dom::set_busy(&form, true);
  spawn(async move {
    let _turn = turn().await;
    let item = with(|state| {
      let entry = (state.box_id == box_id).then(|| state.entry(id))??;
      Some((entry.item.clone(), entry.key.envelope_revision()))
    });
    // Gone if the box was locked meanwhile, which also closed the dialog.
    let deleted = match item {
      Some((item, envelope_rev)) => Some(delete(box_id, &item, envelope_rev).await),
      None => None,
    };
    dom::set_busy(&form, false);
    match deleted {
      None => {}
      Some(Ok(())) => {
        if form.is_connected() {
          close_dialog("delete-item");
        }
        if let Some(row) = find(&document(), &format!("#items > li[data-id=\"{id}\"]")) {
          row.remove();
        }
        render_counts();
        toast("Deleted.");
      }
      Some(Err(failure)) => dom::show_error(&form, failure.message()),
    }
  });
}

/// `envelope_rev`: of the key the box was opened with. The caller holds the [`Turn`].
async fn delete(box_id: i32, item: &Item, envelope_rev: Option<String>) -> Result<(), Failure> {
  let request = DeleteItem {
    base: item.sealed.revision(),
    expected_envelope_rev: envelope_rev,
  };
  let url = format!("/api/boxes/{box_id}/items/{}/delete", item.id);
  net::post::<()>(&url, &request).await?;
  with(|state| {
    if state.box_id == box_id {
      state.forget_item(item.id);
    }
  });
  Ok(())
}

/// Delete the items nothing has opened.
pub fn delete_strays(form: HtmlFormElement) {
  let (box_id, epoch) = with(|state| (state.box_id, state.epoch));
  dom::set_busy(&form, true);
  dom::show_error(&form, "");
  spawn(async move {
    let turn = turn().await;
    // Once the box is locked, every item counts as not opened.
    let next = || {
      with(|state| {
        let key = state.key.as_ref().filter(|_| state.epoch == epoch)?;
        Some((state.sealed.first()?.clone(), key.envelope_revision()))
      })
    };
    let mut failed = None;
    while let Some((item, envelope_rev)) = next() {
      if let Err(failure) = delete(box_id, &item, envelope_rev).await {
        failed = Some(failure);
        break;
      }
    }
    drop(turn);
    dom::set_busy(&form, false);
    if !form.is_connected() || with(|state| state.epoch != epoch) {
      return;
    }
    render_counts();
    match failed {
      Some(failure) => dom::show_error(&form, failure.message()),
      None => {
        close_dialog("delete-strays");
        toast("Deleted.");
        // Some may have waited for a passkey that now won't come.
        restore_drafts();
      }
    }
  });
}

pub fn ask_rekey() {
  if let Some(menu) = by_id("box-menu") {
    let _ = menu.hide_popover();
  }
  let (is_open, sealed, is_empty, version) = with(|state| {
    (
      state.key.is_some(),
      state.sealed.len(),
      state.is_empty(),
      state.version,
    )
  });
  if is_empty {
    // Nothing is encrypted yet: just choose again.
    lock_by_hand();
  } else if !is_open {
    toast("Open the box first.");
  } else if sealed > 0 && version == 2 {
    toast("Delete the items that can't be read first.");
  } else if sealed > 0 {
    toast("Open the items that are still locked first.");
  } else if find(&document(), "[data-editor]").is_some() {
    toast("Save or cancel what you're editing first.");
  } else if let Some(dialog) = dialog("rekey-box") {
    dom::show_error(&dialog, "");
    let _ = dialog.show_modal();
  }
}

pub fn rekey(form: HtmlFormElement) {
  let Some(passkey) = take_new_passkey(&form, "rekey-new", "rekey-repeat") else {
    return;
  };
  dom::set_busy(&form, true);
  spawn(async move {
    let turn = turn().await;
    let changed = replace_all(&passkey, true).await;
    drop(turn);
    dom::set_busy(&form, false);
    match changed {
      Ok(()) => {
        close_dialog("rekey-box");
        render_counts();
        toast("Passkey changed.");
      }
      Err(Failure::Unanswered) => dom::show_error(
        &form,
        "The server didn't answer, so the passkey may have changed or not. Reload the page and try the new one first, then the old one.",
      ),
      Err(failure) => dom::show_error(&form, failure.message()),
    }
  });
}
