//! Moves within the vault without a page load: fetch the page, put its `#main`
//! in place of the current one. Keys already entered stay in memory that way.
//! Anything unexpected falls back to an ordinary page load.

use std::cell::{Cell, RefCell};

use wasm_bindgen::prelude::*;
use web_sys::{
  DomParser, FormData, HtmlElement, HtmlFormElement, Request, RequestInit, Response, SupportedType,
  UrlSearchParams,
};

use crate::dom::{by_id, confirm, document, spawn, window};
use crate::{dom, net, vault};

const LEAVE: &str = "You haven't saved your changes. Leave without saving?";

thread_local! {
  /// Path and query of the page shown.
  static CURRENT: RefCell<String> = const { RefCell::new(String::new()) };
  /// Counts visits, so that a slow answer can't replace a newer page.
  static VISIT: Cell<u32> = const { Cell::new(0) };
}

fn address() -> String {
  let location = window().location();
  location.pathname().unwrap_or_default() + &location.search().unwrap_or_default()
}

pub fn init() {
  CURRENT.set(address());
}

/// Ask before unsaved edits are lost. Once agreed they no longer count as unsaved.
fn may_leave() -> bool {
  let leave = !vault::has_unsaved() || confirm(LEAVE);
  if leave {
    vault::discard_edits();
  }
  leave
}

/// A click on an `a[data-nav]`.
pub fn follow(link: &HtmlElement) {
  let Some(url) = link.get_attribute("href") else {
    return;
  };
  if !may_leave() {
    return;
  }
  let is_door = link.class_list().contains("door");
  if is_door {
    let _ = link.class_list().add_1("opening");
  }
  let pause = if is_door && !dom::prefers_reduced_motion() {
    320
  } else {
    0
  };
  visit(url, true, pause);
}

/// Fetch the page shown again, because another tab changed what's on it.
pub fn reload() {
  visit(CURRENT.with_borrow(Clone::clone), false, 0);
}

/// Back and forward. Also fires for `#fragment` links, which are left alone.
pub fn on_popstate() {
  let url = address();
  let current = CURRENT.with_borrow(Clone::clone);
  if url == current {
    return;
  }
  if may_leave() {
    visit(url, false, 0);
  } else {
    push(&current);
  }
}

fn push(url: &str) {
  if let Ok(history) = window().history() {
    let _ = history.push_state_with_url(&JsValue::NULL, "", Some(url));
  }
}

fn begin() -> u32 {
  let visit = VISIT.get().wrapping_add(1);
  VISIT.set(visit);
  visit
}

fn visit(url: String, new_entry: bool, pause: i32) {
  let visit = begin();
  spawn(async move {
    let page = async {
      let response = net::fetch(&Request::new_with_str(&url)?).await?;
      let html = net::text(&response).await?;
      Ok::<_, JsValue>((response, html))
    };
    let page = page.await;
    if pause > 0 {
      dom::sleep(pause).await;
    }
    if VISIT.get() != visit {
      return;
    }
    if vault::has_unsaved() {
      // Someone began typing while this was loading: stay with them.
      if !new_entry {
        push(&CURRENT.with_borrow(Clone::clone));
      }
      return;
    }
    let shown = page.is_ok_and(|(response, html)| show(&response, &html, new_entry));
    if !shown {
      let _ = window().location().set_href(&url);
    }
  });
}

/// Submit a plain form and show the page it leads to.
pub fn submit(form: HtmlFormElement) {
  if !may_leave() {
    return;
  }
  dom::set_busy(&form, true);
  let visit = begin();
  spawn(async move {
    let page = async {
      let fields = FormData::new_with_form(&form)?;
      let body = UrlSearchParams::new_with_str_sequence_sequence(&fields)?;
      let init = RequestInit::new();
      init.set_method("POST");
      init.set_body(&body);
      // `form.action` would be shadowed by a field called "action".
      let action = form.get_attribute("action").unwrap_or_default();
      let response = net::fetch(&Request::new_with_str_and_init(&action, &init)?).await?;
      let html = net::text(&response).await?;
      Ok::<_, JsValue>((response, html))
    };
    let page = page.await;
    if VISIT.get() != visit {
      return;
    }
    match page {
      Ok((response, html)) if response.ok() => {
        if !show(&response, &html, true) {
          let _ = window().location().set_href(&response.url());
        }
      }
      _ => {
        dom::set_busy(&form, false);
        dom::toast("That didn't work. Check your connection and try again.");
      }
    }
  });
}

/// Replace `#main` with the one in `html`. False if this isn't a vault page
/// (signed out, server error).
fn show(response: &Response, html: &str, new_entry: bool) -> bool {
  let Ok(url) = web_sys::Url::new(&response.url()) else {
    return false;
  };
  let path = url.pathname();
  let in_vault = path == "/vault" || path.starts_with("/vault/");
  if !in_vault || !(response.ok() || response.status() == 404) {
    return false;
  }
  let replaced = || -> Option<()> {
    let parsed = DomParser::new().ok()?;
    let page = parsed
      .parse_from_string(html, SupportedType::TextHtml)
      .ok()?;
    let new = page.get_element_by_id("main")?;
    let new = document().adopt_node(&new).ok()?;
    by_id("main")?.replace_with_with_node_1(&new).ok()
  };
  if replaced().is_none() {
    return false;
  }
  let shown = path + &url.search();
  if new_entry && CURRENT.with_borrow(|current| *current != shown) {
    push(&shown);
  }
  CURRENT.set(shown);
  window().scroll_to_with_x_and_y(0.0, 0.0);
  crate::mount();
  true
}

/// Store the theme and apply it to the page as it is.
pub fn switch_theme(form: &HtmlFormElement, submitter: Option<HtmlElement>) {
  let Some(button) = submitter else { return };
  let Some(theme) = button.get_attribute("value") else {
    return;
  };
  for option in dom::find_all(form, "button[name=theme]") {
    let pressed = option.get_attribute("value").as_deref() == Some(&theme);
    let _ = option.set_attribute("aria-pressed", if pressed { "true" } else { "false" });
  }
  if let Some(root) = document().document_element() {
    // The same classes as `Theme::html_class` on the server.
    root.set_class_name(if theme == "system" { "" } else { &theme });
  }
  let action = form.get_attribute("action").unwrap_or_default();
  spawn(async move {
    let stored = async {
      let body = UrlSearchParams::new()?;
      body.append("theme", &theme);
      let init = RequestInit::new();
      init.set_method("POST");
      init.set_body(&body);
      init.set_redirect(web_sys::RequestRedirect::Manual);
      net::fetch(&Request::new_with_str_and_init(&action, &init)?).await
    };
    let _ = stored.await;
  });
}
