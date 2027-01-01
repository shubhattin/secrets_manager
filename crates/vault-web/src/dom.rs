//! Small wrappers around web-sys. Lookups return `Option`: a page part that isn't
//! there is simply skipped.

use std::cell::Cell;

use wasm_bindgen::convert::FromWasmAbi;
use wasm_bindgen::prelude::*;
use web_sys::{
  Blob, BlobPropertyBag, Document, Element, Event, EventTarget, File, HtmlAnchorElement,
  HtmlDialogElement, HtmlElement, HtmlFormElement, HtmlInputElement, HtmlSelectElement,
  HtmlTemplateElement, HtmlTextAreaElement, Url, Window,
};
use zeroize::Zeroizing;

pub fn window() -> Window {
  web_sys::window().expect("runs in a window")
}

pub fn document() -> Document {
  window().document().expect("window has a document")
}

pub fn by_id(id: &str) -> Option<HtmlElement> {
  document().get_element_by_id(id)?.dyn_into().ok()
}

/// Anything with `querySelector`: an element or the document.
pub trait Root {
  fn one(&self, selector: &str) -> Option<Element>;
  fn all(&self, selector: &str) -> Option<web_sys::NodeList>;
}

macro_rules! roots {
  ($($type:ty),*) => { $(
    impl Root for $type {
      fn one(&self, selector: &str) -> Option<Element> {
        self.query_selector(selector).ok()?
      }
      fn all(&self, selector: &str) -> Option<web_sys::NodeList> {
        self.query_selector_all(selector).ok()
      }
    }
  )* };
}
roots!(
  Document,
  Element,
  HtmlElement,
  HtmlFormElement,
  HtmlDialogElement
);

pub fn find(root: &impl Root, selector: &str) -> Option<HtmlElement> {
  root.one(selector)?.dyn_into().ok()
}

pub fn find_all(root: &impl Root, selector: &str) -> Vec<HtmlElement> {
  let Some(list) = root.all(selector) else {
    return Vec::new();
  };
  (0..list.length())
    .filter_map(|i| list.item(i)?.dyn_into().ok())
    .collect()
}

pub fn closest(element: &Element, selector: &str) -> Option<HtmlElement> {
  element.closest(selector).ok()??.dyn_into().ok()
}

pub fn target(event: &Event) -> Option<Element> {
  event.target()?.dyn_into().ok()
}

/// A copy of what's inside `<template id=…>`.
pub fn from_template(id: &str) -> Option<HtmlElement> {
  let template: HtmlTemplateElement = by_id(id)?.dyn_into().ok()?;
  let element = template.content().first_element_child()?;
  element.clone_node_with_deep(true).ok()?.dyn_into().ok()
}

pub fn set_text(root: &impl Root, selector: &str, text: &str) {
  if let Some(element) = find(root, selector) {
    element.set_text_content(Some(text));
  }
}

pub fn show(id: &str, visible: bool) {
  if let Some(element) = by_id(id) {
    element.set_hidden(!visible);
  }
}

/// The value of an input, textarea, or select (empty for anything else).
pub fn value(field: &Element) -> String {
  if let Some(input) = field.dyn_ref::<HtmlInputElement>() {
    input.value()
  } else if let Some(area) = field.dyn_ref::<HtmlTextAreaElement>() {
    area.value()
  } else if let Some(select) = field.dyn_ref::<HtmlSelectElement>() {
    select.value()
  } else {
    String::new()
  }
}

pub fn set_value(field: &Element, value: &str) {
  if let Some(input) = field.dyn_ref::<HtmlInputElement>() {
    input.set_value(value);
  } else if let Some(area) = field.dyn_ref::<HtmlTextAreaElement>() {
    area.set_value(value);
  } else if let Some(select) = field.dyn_ref::<HtmlSelectElement>() {
    select.set_value(value);
  }
}

pub fn focus(id: &str) {
  if let Some(element) = by_id(id) {
    let _ = element.focus();
  }
}

/// The error line of a form (`[data-error]`); empty hides it.
pub fn show_error(form: &Element, message: &str) {
  if let Some(line) = find(form, "[data-error]") {
    line.set_text_content(Some(message));
    line.set_hidden(message.is_empty());
  }
}

/// Disable a form's submit button while it is being handled. A disabled button
/// also stops Enter from submitting again.
pub fn set_busy(form: &Element, busy: bool) {
  if let Some(button) = find(form, "button[type=submit]") {
    set_button_busy(&button, busy);
  }
}

pub fn set_button_busy(button: &Element, busy: bool) {
  let _ = button.toggle_attribute_with_force("disabled", busy);
  let _ = button.set_attribute("aria-busy", if busy { "true" } else { "false" });
}

/// Hide the rows whose name doesn't contain `query`, and show the element `empty`
/// if none is left. Rows without a name (being edited) stay.
pub fn filter(
  rows: Vec<HtmlElement>,
  name: impl Fn(&HtmlElement) -> Option<String>,
  query: &str,
  empty: &str,
) {
  let query = query.trim().to_lowercase();
  let any = !rows.is_empty();
  let mut shown = false;
  for row in rows {
    let matches = name(&row).is_none_or(|name| name.to_lowercase().contains(&query));
    row.set_hidden(!matches);
    shown |= matches;
  }
  show(empty, any && !shown);
}

/// Listen for as long as the page lives.
pub fn listen<E: FromWasmAbi + 'static>(
  target: &EventTarget,
  name: &str,
  handler: impl FnMut(E) + 'static,
) {
  let closure = Closure::<dyn FnMut(E)>::new(handler);
  let _ = target.add_event_listener_with_callback(name, closure.as_ref().unchecked_ref());
  closure.forget();
}

pub fn every(ms: i32, action: impl FnMut() + 'static) {
  let closure = Closure::<dyn FnMut()>::new(action);
  let _ = window()
    .set_interval_with_callback_and_timeout_and_arguments_0(closure.as_ref().unchecked_ref(), ms);
  closure.forget();
}

/// Does something after a while, unless it is dropped before.
pub struct Timer {
  id: Option<i32>,
  _action: Closure<dyn FnMut()>,
}

impl Timer {
  pub fn after(ms: i32, action: impl FnMut() + 'static) -> Self {
    let action = Closure::<dyn FnMut()>::new(action);
    let id = window()
      .set_timeout_with_callback_and_timeout_and_arguments_0(action.as_ref().unchecked_ref(), ms);
    Self {
      id: id.ok(),
      _action: action,
    }
  }
}

impl Drop for Timer {
  fn drop(&mut self) {
    if let Some(id) = self.id {
      window().clear_timeout_with_handle(id);
    }
  }
}

/// Resolves after `ms`.
pub async fn sleep(ms: i32) {
  let promise = js_sys::Promise::new(&mut |resolve, _| {
    let _ = window().set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms);
  });
  let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

pub fn spawn(task: impl Future<Output = ()> + 'static) {
  wasm_bindgen_futures::spawn_local(task);
}

/// Random bytes from the browser's cryptographic generator.
pub fn random<const N: usize>() -> [u8; N] {
  let mut bytes = [0; N];
  window()
    .crypto()
    .and_then(|crypto| crypto.get_random_values_with_u8_array(&mut bytes))
    .expect("crypto.getRandomValues");
  bytes
}

thread_local! {
  /// Object URLs of downloads that may not have been read yet.
  static DOWNLOADS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Forget downloads handed to the browser: their files can't be read through this page
/// any more. On locking, since a key file is one.
pub fn forget_downloads() {
  for url in DOWNLOADS.take() {
    let _ = Url::revoke_object_url(&url);
  }
}

/// Hand `bytes` to the browser as a download called `name`. False if it refused.
pub fn save_file(name: &str, bytes: &[u8], mime: &str) -> bool {
  let saved = || -> Option<()> {
    let parts = js_sys::Array::of1(&js_sys::Uint8Array::from(bytes));
    let options = BlobPropertyBag::new();
    options.set_type(mime);
    let blob = Blob::new_with_u8_array_sequence_and_options(&parts, &options).ok()?;
    let url = Url::create_object_url_with_blob(&blob).ok()?;
    DOWNLOADS.with_borrow_mut(|urls| urls.push(url.clone()));
    let link: HtmlAnchorElement = document().create_element("a").ok()?.dyn_into().ok()?;
    link.set_href(&url);
    link.set_download(name);
    link.set_hidden(true);
    document().body()?.append_child(&link).ok()?;
    // Clicked once the handler that called this has returned: the click bubbles up to
    // the document's own listener, which mustn't run inside itself.
    spawn(async move {
      link.click();
      link.remove();
      // Some browsers read the file only after the click has been handled.
      sleep(30_000).await;
      DOWNLOADS.with_borrow_mut(|urls| urls.retain(|known| *known != url));
      let _ = Url::revoke_object_url(&url);
    });
    Some(())
  };
  saved().is_some()
}

/// The text of a file the user picked, invalid UTF-8 replaced. `None` if it couldn't be
/// read.
pub async fn read_text(file: &File) -> Option<Zeroizing<String>> {
  let text = wasm_bindgen_futures::JsFuture::from(file.text())
    .await
    .ok()?;
  text.as_string().map(Zeroizing::new)
}

/// A list of strings in `localStorage`; empty if there is none, or no storage at all.
/// Never for anything secret.
pub fn stored_list(key: &str) -> Vec<String> {
  let storage = window().local_storage().ok().flatten();
  let json = storage.and_then(|s| s.get_item(key).ok().flatten());
  json
    .and_then(|json| serde_json::from_str(&json).ok())
    .unwrap_or_default()
}

pub fn store_list(key: &str, list: &[String]) {
  if let Some(storage) = window().local_storage().ok().flatten()
    && let Ok(json) = serde_json::to_string(list)
  {
    let _ = storage.set_item(key, &json);
  }
}

pub fn confirm(question: &str) -> bool {
  window().confirm_with_message(question).unwrap_or(false)
}

pub fn prefers_reduced_motion() -> bool {
  window()
    .match_media("(prefers-reduced-motion: reduce)")
    .ok()
    .flatten()
    .is_some_and(|query| query.matches())
}

thread_local! {
  static TOASTS: Cell<u32> = const { Cell::new(0) };
}

pub fn toast(message: &str) {
  let Some(toast) = by_id("toast") else { return };
  set_text(&toast, "[data-text]", message);
  toast.set_hidden(false);
  let mine = TOASTS.get().wrapping_add(1);
  TOASTS.set(mine);
  spawn(async move {
    sleep(4000).await;
    // Leave a newer toast alone.
    if TOASTS.get() == mine {
      clear_toast();
    }
  });
}

/// Its text can hold a label from an item, so it doesn't stay behind.
pub fn clear_toast() {
  if let Some(toast) = by_id("toast") {
    toast.set_hidden(true);
    set_text(&toast, "[data-text]", "");
  }
}
