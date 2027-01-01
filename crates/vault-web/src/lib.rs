//! Everything that runs in the browser. Built by the root `build.rs`.
//!
//! - [`vault`]: the open box: keys, decrypted items, editing, locking, sorting, and
//!   key files ([`vault::recovery`]).
//! - [`export`]: the zip of every box on `/vault`, made here and sealed per box.
//! - [`nav`]: moves between boxes without a page load, so that keys stay in
//!   memory (they are never written to storage, cookies or URLs).
//! - [`kdf`]: turns a passkey into a key, in a worker.
//! - [`time`]: relative durations and browser-local timestamps.
//! - [`landing`]: the landing page's demo.
//! - [`net`] / [`dom`]: small wrappers around web-sys.
//!
//! The markup comes from the server (`src/views`). Elements say what they do with
//! `data-act` (clicks) and `data-submit` (forms), handled by the listeners here,
//! once for the whole document. Decrypted text only ever goes into the page as
//! text nodes and input values, never as HTML.

mod dom;
mod export;
mod kdf;
mod landing;
mod nav;
mod net;
mod time;
mod vault;

use dom::{closest, document, listen, window};
use wasm_bindgen::prelude::*;
use web_sys::{
  Element, Event, HtmlElement, HtmlFormElement, HtmlInputElement, KeyboardEvent, MouseEvent,
  PointerEvent, SubmitEvent, VisibilityState,
};

#[wasm_bindgen(start)]
pub fn start() {
  let doc = document();
  listen(&doc, "click", on_click);
  listen(&doc, "submit", on_submit);
  listen(&doc, "input", on_input);
  listen(&doc, "change", on_change);
  listen(&doc, "keydown", |_: KeyboardEvent| vault::touch());
  listen(&doc, "pointermove", |e: PointerEvent| {
    vault::touch();
    landing::on_pointer(&e);
  });
  listen(&doc, "visibilitychange", |_: Event| {
    // Timers barely run in background tabs, so catch up before anything is seen.
    if document().visibility_state() == VisibilityState::Visible {
      vault::lock_if_idle();
    }
  });
  let win = window();
  listen(&win, "popstate", |_: Event| nav::on_popstate());
  listen(&win, "pagehide", |_: Event| vault::forget_everything());
  listen(&win, "beforeunload", |e: Event| {
    if vault::has_unsaved() {
      e.prevent_default();
    }
  });
  dom::every(10_000, vault::lock_if_idle);

  nav::init();
  mount();
}

/// Take over whatever page part was just put into the document.
fn mount() {
  for control in dom::find_all(&document(), "[data-wasm][disabled]") {
    let _ = control.remove_attribute("disabled");
  }
  vault::mount();
  export::mount();
  landing::mount();
}

fn on_click(event: MouseEvent) {
  let Some(target) = dom::target(&event) else {
    return;
  };
  if let Some(link) = closest(&target, "a[data-nav]") {
    let plain = event.button() == 0
      && !(event.ctrl_key() || event.meta_key() || event.shift_key() || event.alt_key());
    if plain && !event.default_prevented() {
      event.prevent_default();
      nav::follow(&link);
    }
    return;
  }
  let Some(control) = closest(&target, "[data-act]") else {
    return;
  };
  match control.get_attribute("data-act").as_deref() {
    Some("peek") => peek(&control),
    Some("lock") => vault::lock_by_hand(),
    Some("show-all") => vault::toggle_all(&control),
    Some("toggle") => vault::toggle_item(&control),
    Some("copy-item") => vault::copy_item(&control),
    Some("copy-line") => vault::copy_line(&control),
    Some("add-item") => vault::add_item(),
    Some("edit-item") => vault::edit_item(&control),
    Some("cancel-edit") => vault::cancel_edit(&control),
    Some("generate") => vault::generate_password(&control),
    Some("delete-item-open") => vault::ask_delete_item(&control),
    Some("rekey-open") => vault::ask_rekey(),
    Some("key-file-ask") => vault::recovery::ask(),
    Some("key-file-save") => vault::recovery::save(),
    Some("key-file-dismiss") => vault::recovery::dismiss(),
    Some("export-open") => export::open(),
    Some("export-skip") => export::skip(&control, true),
    Some("export-include") => export::skip(&control, false),
    Some("export-retry") => export::retry(&control),
    Some("export-download") => export::download(),
    Some("close-showcase") => landing::close_showcase(),
    Some("demo-sample") => landing::fill_sample(),
    Some("demo-tamper") => landing::tamper(),
    _ => {}
  }
}

fn on_submit(event: SubmitEvent) {
  let Some(form) = dom::target(&event).and_then(|t| t.dyn_into::<HtmlFormElement>().ok()) else {
    return;
  };
  let Some(kind) = form.get_attribute("data-submit") else {
    return;
  };
  let submitter = event.submitter();
  event.prevent_default();
  match kind.as_str() {
    "unlock" => vault::unlock(form),
    "choose-passkey" => vault::choose_passkey(form),
    "save-item" => vault::save_item(form),
    "delete-item" => vault::delete_item(form),
    "delete-damaged" => vault::delete_damaged(form),
    "rekey" => vault::rekey(form),
    "export-passkey" => export::submit_passkey(form),
    "in-place" => nav::submit(form),
    "theme" => nav::switch_theme(&form, submitter),
    _ => {}
  }
}

fn on_change(event: Event) {
  if let Some(target) = dom::target(&event) {
    if let Some(input) = target.dyn_ref::<HtmlInputElement>()
      && input.id() == "key-file-input"
    {
      vault::recovery::picked(input);
    }
    match target.get_attribute("data-sort").as_deref() {
      Some("boxes") => vault::sort_boxes(),
      Some("items") => vault::sort_items(),
      _ => {}
    }
  }
  landing::on_change(&event);
}

fn on_input(event: Event) {
  let Some(target) = dom::target(&event) else {
    return;
  };
  match target.get_attribute("data-filter").as_deref() {
    Some("boxes") => {
      let rows = dom::find_all(&document(), "#wall > li");
      let name = |row: &HtmlElement| row.get_attribute("data-name");
      dom::filter(rows, name, &dom::value(&target), "wall-empty");
    }
    Some("items") => vault::filter_items(),
    _ => {}
  }
  rate_field(&target);
  if let Some(editor) = closest(&target, "[data-editor]") {
    let _ = editor.set_attribute("data-dirty", "");
  }
  landing::on_input(&target);
}

/// Update the strength bar and hint text tied to `target`, if it has `data-meter`.
pub(crate) fn rate_field(target: &Element) {
  if let Some(meter) = target
    .get_attribute("data-meter")
    .and_then(|id| dom::by_id(&id))
  {
    rate(&meter, &dom::value(target));
  }
}

/// Show or hide the passkey in the field next to `button`.
fn peek(button: &HtmlElement) {
  let field = button
    .parent_element()
    .and_then(|parent| dom::find(&parent, "input"))
    .and_then(|field| field.dyn_into::<HtmlInputElement>().ok());
  if let Some(field) = field {
    let show = field.type_() == "password";
    field.set_type(if show { "text" } else { "password" });
    let _ = button.set_attribute("aria-pressed", if show { "true" } else { "false" });
    let _ = field.focus();
  }
}

fn rate(meter: &HtmlElement, passkey: &str) {
  use vault_core::text::{Strength, passkey_strength};
  let (level, hint) = match passkey_strength(passkey) {
    _ if passkey.is_empty() => ("", ""),
    Strength::Weak => (
      "weak",
      "Easy to guess. Make it longer, for example a few random words.",
    ),
    Strength::Fair => (
      "fair",
      "Fair. Another word or two would make it much harder to guess.",
    ),
    Strength::Good => ("good", "Looks hard to guess, unless it's a known phrase."),
  };
  let _ = meter.set_attribute("data-strength", level);
  if let Some(line) = dom::find(meter, "[data-meter-text]") {
    line.set_text_content(Some(hint));
  } else {
    meter.set_text_content(Some(hint));
  }
}
