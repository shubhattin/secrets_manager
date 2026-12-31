//! The box page (`src/views/vault.rs`): opening, reading, editing, locking.
//!
//! Keys and decrypted items live in [`STATE`] and nowhere else. They are gone when
//! the box is locked, after [`IDLE_MS`] without input, and when the page goes away.

use std::cell::RefCell;

use vault_core::api::{AddItem, DeleteItem, EditItem, Item, Rekey, RekeyItem, Sealed};
use vault_core::crypto::{BoxKey, encrypt_checked, open_pair};
use vault_core::text::{self, split_label};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{Element, HtmlDialogElement, HtmlElement, HtmlFormElement, HtmlTextAreaElement};
use zeroize::Zeroize;

use crate::dom::{self, by_id, closest, document, find, find_all, random, spawn, toast};
use crate::net;

/// Lock after this long without mouse or keyboard input.
const IDLE_MS: f64 = 5.0 * 60.0 * 1000.0;

const GENERATED_LEN: usize = 20;

/// Shortest passkey that can be chosen, as in the old app. Opening takes any.
const PASSKEY_MIN: usize = 3;

#[derive(Default)]
struct State {
  /// The box on the page; 0 on other pages.
  box_id: i32,
  /// Items no key so far has opened.
  sealed: Vec<Item>,
  open: Vec<Entry>,
  /// The passkey new items get: the one this box was opened with.
  key: Option<BoxKey>,
  /// Every passkey that has worked since the last lock, tried on each box.
  keyring: Vec<BoxKey>,
  /// Unsaved typing from before the box locked itself.
  drafts: Vec<Draft>,
  /// What the last failed save sent. Sending exactly that again lets the server
  /// recognize a save that did arrive.
  unanswered: Option<Unanswered>,
  last_input: f64,
}

/// An unsaved edit, encrypted like the item it belongs to.
struct Draft {
  /// `None` for a new item.
  item: Option<i32>,
  sealed: Sealed,
}

struct Unanswered {
  box_id: i32,
  item: Option<i32>,
  key: BoxKey,
  sealed: Sealed,
}

struct Entry {
  item: Item,
  name: String,
  text: String,
  key: BoxKey,
}

impl Drop for Entry {
  fn drop(&mut self) {
    self.name.zeroize();
    self.text.zeroize();
  }
}

impl State {
  /// Open the sealed items that `key` fits; returns how many.
  fn open_with(&mut self, key: &BoxKey) -> usize {
    let before = self.sealed.len();
    for item in std::mem::take(&mut self.sealed) {
      match open_pair(
        &item.sealed.description_encrypted,
        &item.sealed.text_encrypted,
        key,
      ) {
        Ok((name, text)) => self.open.push(Entry {
          item,
          name,
          text,
          key: key.clone(),
        }),
        Err(_) => self.sealed.push(item),
      }
    }
    self.open.sort_by_key(|entry| entry.item.id);
    let opened = before - self.sealed.len();
    if opened > 0 {
      self.remember(key);
    }
    opened
  }

  fn remember(&mut self, key: &BoxKey) {
    if self.key.is_none() {
      self.key = Some(key.clone());
    }
    if !self.keyring.contains(key) {
      self.keyring.push(key.clone());
    }
  }

  fn lock(&mut self) {
    self.keyring.clear();
    self.key = None;
    self.unanswered = None;
    let items = self.open.iter().map(|entry| entry.item.clone());
    self.sealed.extend(items);
    self.sealed.sort_by_key(|item| item.id);
    self.open.clear();
  }

  fn entry(&self, id: i32) -> Option<&Entry> {
    self.open.iter().find(|entry| entry.item.id == id)
  }
}

thread_local! {
  static STATE: RefCell<State> = RefCell::default();
}

fn with<T>(action: impl FnOnce(&mut State) -> T) -> T {
  STATE.with_borrow_mut(action)
}

// ---------------------------------------------------------------------------
// Opening and locking
// ---------------------------------------------------------------------------

/// Read the box on the page, if there is one, and try the passkeys used so far.
pub fn mount() {
  touch();
  let page = by_id("box");
  let attr = |name: &str| page.as_ref()?.get_attribute(name);
  let items = attr("data-items").and_then(|json| serde_json::from_str(&json).ok());
  let is_box = page.is_some();
  with(|state| {
    state.box_id = attr("data-box-id")
      .and_then(|id| id.parse().ok())
      .unwrap_or(0);
    state.key = None;
    state.unanswered = None;
    state.drafts.clear();
    state.open.clear();
    state.sealed = items.unwrap_or_default();
    for key in state.keyring.clone() {
      state.open_with(&key);
    }
  });
  if is_box {
    render();
    if with(|state| state.key.is_none()) {
      focus_passkey();
    }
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
fn take_passkey(id: &str) -> String {
  let Some(field) = by_id(id) else {
    return String::new();
  };
  let passkey = dom::value(&field);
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

pub fn unlock(form: &HtmlFormElement) {
  if open_from(form, "passkey", "That passkey doesn't open this box.") {
    render();
    restore_drafts();
  }
}

pub fn unlock_strays(form: &HtmlFormElement) {
  if open_from(form, "passkey-strays", "That passkey doesn't open them.") {
    // Not `render`: another item may be in the middle of being edited.
    add_missing_rows();
    render_counts();
    restore_drafts();
  }
}

fn open_from(form: &HtmlFormElement, field: &str, refusal: &str) -> bool {
  let mut passkey = take_passkey(field);
  let key = BoxKey::derive(&passkey);
  passkey.zeroize();
  let opened = with(|state| {
    // In a box without items yet, a draft is all there is to check against.
    let opens_draft = state.sealed.is_empty()
      && state.open.is_empty()
      && state
        .drafts
        .iter()
        .any(|d| open_sealed(&d.sealed, &key).is_some());
    if opens_draft {
      state.remember(&key);
    }
    state.open_with(&key) > 0 || opens_draft
  });
  if !opened {
    refuse(form, field, refusal);
    return false;
  }
  dom::show_error(form, "");
  true
}

fn open_sealed(sealed: &Sealed, key: &BoxKey) -> Option<(String, String)> {
  open_pair(&sealed.description_encrypted, &sealed.text_encrypted, key).ok()
}

/// Encrypt what is being typed. False if that isn't possible right now.
fn keep_drafts() -> bool {
  for form in find_all(&document(), "[data-editor][data-dirty]") {
    if form.has_attribute("inert") {
      return false; // Being saved.
    }
    let item = row_of(&form).map(|(_, id)| id);
    let (mut name, mut text) = (field_of(&form, "name"), field_of(&form, "text"));
    let kept = with(|state| {
      let key = match item {
        Some(id) => state.entry(id)?.key.clone(),
        None => state.key.clone()?,
      };
      let sealed = seal(&name, &text, &key).ok()?;
      state.drafts.push(Draft { item, sealed });
      Some(())
    });
    name.zeroize();
    text.zeroize();
    if kept.is_none() {
      with(|state| state.drafts.clear());
      return false;
    }
  }
  true
}

/// Reopen the editors of the drafts that can be read now.
fn restore_drafts() {
  let ready = with(|state| {
    let mut ready = Vec::new();
    for draft in std::mem::take(&mut state.drafts) {
      let key = match draft.item {
        Some(id) => state.entry(id).map(|entry| &entry.key),
        None => state.key.as_ref(),
      };
      match key.and_then(|key| open_sealed(&draft.sealed, key)) {
        Some((name, text)) => ready.push((draft.item, name, text)),
        None => state.drafts.push(draft),
      }
    }
    ready
  });
  for (item, mut name, mut text) in ready {
    if let Some(editor) = editor(&name, &text) {
      let _ = editor.set_attribute("data-dirty", "");
      place_editor(&editor, item);
    }
    name.zeroize();
    text.zeroize();
  }
}

/// Read a passkey typed twice.
fn take_new_passkey(form: &Element, first: &str, again: &str) -> Option<BoxKey> {
  let mut passkey = by_id(first).map(|f| dom::value(&f)).unwrap_or_default();
  let mut repeated = by_id(again).map(|f| dom::value(&f)).unwrap_or_default();
  let problem = if passkey.chars().count() < PASSKEY_MIN {
    Some((
      first,
      "Use at least 3 characters, and preferably many more.",
    ))
  } else if passkey != repeated {
    Some((again, "The two passkeys aren't the same."))
  } else {
    None
  };
  let key = BoxKey::derive(&passkey);
  passkey.zeroize();
  repeated.zeroize();
  if let Some((field, message)) = problem {
    refuse(form, field, message);
    return None;
  }
  dom::show_error(form, "");
  take_passkey(first);
  take_passkey(again);
  Some(key)
}

pub fn choose_passkey(form: &HtmlFormElement) {
  let Some(key) = take_new_passkey(form, "passkey-new", "passkey-repeat") else {
    return;
  };
  with(|state| state.remember(&key));
  render();
  add_item();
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

/// Unsaved typing comes back when the box is opened again.
pub fn lock_if_idle() {
  let idle =
    with(|state| !state.keyring.is_empty() && js_sys::Date::now() - state.last_input > IDLE_MS);
  if !idle || !keep_drafts() {
    return;
  }
  lock();
  toast(if has_unsaved() {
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
    } else if state.sealed.is_empty() && state.drafts.is_empty() {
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

/// The parts that depend on how many items there are.
fn render_counts() {
  let (open, sealed) = with(|state| (state.open.len(), state.sealed.len()));
  dom::show("item-tools", open > 0);
  dom::show("items-empty", open == 0 && sealed == 0);
  dom::show("strays", sealed > 0);
  if let Some(strays) = by_id("strays") {
    let title = match sealed {
      1 => "1 item is still locked".to_owned(),
      n => format!("{n} items are still locked"),
    };
    dom::set_text(&strays, "[data-title]", &title);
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
    with(|state| state.entry(id).map(|entry| entry.name.clone()))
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
  let line = with(|state| Some(state.entry(id)?.text.lines().nth(at)?.to_owned()));
  let Some(line) = line else { return };
  match split_label(&line) {
    Some((label, value)) => {
      let label = label.trim().trim_end_matches([':', '=']).trim();
      copy(value.to_owned(), format!("Copied what follows “{label}”."));
    }
    None => copy(line, "Copied the line.".to_owned()),
  }
}

fn copy(mut text: String, done: String) {
  spawn(async move {
    let clipboard = dom::window().navigator().clipboard();
    // Missing on pages not served over HTTPS (or localhost).
    let copied = if AsRef::<JsValue>::as_ref(&clipboard).is_undefined() {
      false
    } else {
      JsFuture::from(clipboard.write_text(&text)).await.is_ok()
    };
    text.zeroize();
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

fn field_of(form: &Element, name: &str) -> String {
  find(form, &format!("[data-field={name}]")).map_or_else(String::new, |f| dom::value(&f))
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

fn seal(name: &str, text: &str, key: &BoxKey) -> Result<Sealed, String> {
  let encrypt = |text| {
    encrypt_checked(text, key, random())
      .ok_or_else(|| "Encrypting failed, so nothing was saved.".to_owned())
  };
  Ok(Sealed {
    description_encrypted: encrypt(name)?,
    text_encrypted: encrypt(text)?,
  })
}

pub fn save_item(form: HtmlFormElement) {
  let (name, text) = (
    field_of(&form, "name").trim().to_owned(),
    field_of(&form, "text"),
  );
  if name.is_empty() {
    refuse(&form, "", "Give it a name.");
    focus_editor(&form, "name");
    return;
  }
  let row = row_of(&form);
  // An existing item keeps the passkey it was opened with.
  let item = row.as_ref().map(|(_, id)| *id);
  let plan = with(|state| {
    let (key, base) = match &row {
      Some((_, id)) => {
        let entry = state.entry(*id)?;
        (entry.key.clone(), entry.item.sealed.revision())
      }
      None => (state.key.clone()?, String::new()),
    };
    let sealed = state.unanswered.take().filter(|sent| {
      (sent.box_id, sent.item) == (state.box_id, item)
        && sent.key == key
        && open_sealed(&sent.sealed, &key).is_some_and(|(n, t)| n == name && t == text)
    });
    let sealed = match sealed {
      Some(sent) => Ok(sent.sealed),
      None => seal(&name, &text, &key),
    };
    let known = state.open.iter().map(|entry| &entry.item);
    let known = known.chain(&state.sealed);
    let known = known.map(|i| (i.id, i.sealed.revision())).collect();
    Some((state.box_id, key, base, sealed, known))
  });
  let Some((box_id, key, base, sealed, known)) = plan else {
    return;
  };
  let sealed = match sealed {
    Ok(sealed) => sealed,
    Err(message) => return dom::show_error(&form, &message),
  };
  dom::show_error(&form, "");
  dom::set_busy(&form, true);
  // Unsaved until the server says otherwise, so leaving now still asks first.
  let _ = form.set_attribute("data-dirty", "");
  let _ = form.toggle_attribute_with_force("inert", true);
  spawn(async move {
    let saved = async {
      let sealed = sealed.clone();
      let url = format!("/api/boxes/{box_id}/items");
      match &row {
        Some((_, id)) => {
          let edit = EditItem {
            base,
            sealed: sealed.clone(),
          };
          net::post::<()>(&format!("{url}/{id}"), &edit).await?;
          Ok(Item { id: *id, sealed })
        }
        None => net::post::<Item>(&url, &AddItem { known, sealed }).await,
      }
    };
    let saved: Result<Item, String> = saved.await;
    let _ = form.toggle_attribute_with_force("inert", false);
    dom::set_busy(&form, false);
    match saved {
      Ok(item) => {
        let id = item.id;
        store(
          box_id,
          Entry {
            item,
            name,
            text,
            key,
          },
        );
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
      Err(message) => {
        with(|state| {
          if state.box_id == box_id && state.key.is_some() {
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

/// Keep a saved item, unless the page has moved on to another box.
fn store(box_id: i32, entry: Entry) {
  with(|state| {
    if state.box_id != box_id {
      return;
    }
    let id = entry.item.id;
    state.open.retain(|e| e.item.id != id);
    state.sealed.retain(|item| item.id != id);
    if state.key.is_some() {
      state.open.push(entry);
      state.open.sort_by_key(|e| e.item.id);
    } else {
      // Locked while it was being saved.
      state.sealed.push(entry.item.clone());
      state.sealed.sort_by_key(|item| item.id);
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
  let plan = with(|state| Some((state.box_id, state.entry(id)?.item.sealed.revision())));
  let Some((box_id, base)) = plan else { return };
  dom::set_busy(&form, true);
  spawn(async move {
    let url = format!("/api/boxes/{box_id}/items/{id}/delete");
    let deleted = net::post::<()>(&url, &DeleteItem { base }).await;
    dom::set_busy(&form, false);
    match deleted {
      Ok(()) => {
        with(|state| {
          if state.box_id == box_id {
            state.open.retain(|entry| entry.item.id != id);
            state.sealed.retain(|item| item.id != id);
          }
        });
        close_dialog("delete-item");
        if let Some(row) = find(&document(), &format!("#items > li[data-id=\"{id}\"]")) {
          row.remove();
        }
        render_counts();
        toast("Deleted.");
      }
      Err(message) => dom::show_error(&form, &message),
    }
  });
}

/// Delete the items no passkey has opened.
pub fn delete_strays(form: HtmlFormElement) {
  let (box_id, items) = with(|state| (state.box_id, state.sealed.clone()));
  dom::set_busy(&form, true);
  dom::show_error(&form, "");
  spawn(async move {
    let mut failed = None;
    for item in items {
      let url = format!("/api/boxes/{box_id}/items/{}/delete", item.id);
      let base = item.sealed.revision();
      if let Err(message) = net::post::<()>(&url, &DeleteItem { base }).await {
        failed = Some(message);
        break;
      }
      with(|state| {
        if state.box_id == box_id {
          state.sealed.retain(|i| i.id != item.id);
        }
      });
    }
    dom::set_busy(&form, false);
    if !form.is_connected() {
      return;
    }
    render_counts();
    match failed {
      Some(message) => dom::show_error(&form, &message),
      None => {
        close_dialog("delete-strays");
        toast("Deleted.");
      }
    }
  });
}

pub fn ask_rekey() {
  if let Some(menu) = by_id("box-menu") {
    let _ = menu.hide_popover();
  }
  let (is_open, sealed, items) = with(|state| {
    (
      state.key.is_some(),
      state.sealed.len(),
      state.open.len() + state.sealed.len(),
    )
  });
  if items == 0 {
    // Nothing is encrypted yet: just choose again.
    lock_by_hand();
  } else if !is_open {
    toast("Open the box first.");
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
  let Some(key) = take_new_passkey(&form, "rekey-new", "rekey-repeat") else {
    return;
  };
  let plan = with(|state| {
    if !state.sealed.is_empty() {
      return Err("Some items are still locked.".to_owned());
    }
    let items = state.open.iter().map(|entry| {
      Ok(RekeyItem {
        id: entry.item.id,
        base: entry.item.sealed.revision(),
        sealed: seal(&entry.name, &entry.text, &key)?,
      })
    });
    Ok((state.box_id, items.collect::<Result<Vec<_>, String>>()?))
  });
  let (box_id, items) = match plan {
    Ok(plan) => plan,
    Err(message) => return dom::show_error(&form, &message),
  };
  dom::set_busy(&form, true);
  spawn(async move {
    let request = Rekey { items };
    let changed = net::post::<()>(&format!("/api/boxes/{box_id}/rekey"), &request).await;
    dom::set_busy(&form, false);
    match changed {
      Ok(()) => {
        with(|state| {
          if state.box_id != box_id {
            return;
          }
          let was_open = state.key.is_some();
          for new in request.items {
            for entry in &mut state.open {
              if entry.item.id == new.id {
                entry.item.sealed = new.sealed.clone();
                entry.key = key.clone();
              }
            }
            for item in &mut state.sealed {
              if item.id == new.id {
                item.sealed = new.sealed.clone();
              }
            }
          }
          if was_open {
            state.key = None;
            state.remember(&key);
          }
        });
        close_dialog("rekey-box");
        toast("Passkey changed.");
      }
      Err(message) => dom::show_error(&form, &message),
    }
  });
}
