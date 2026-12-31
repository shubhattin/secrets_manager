//! The landing page: sample doors, and encryption to try out. Uses the vault's own
//! [`vault_core::crypto`]; nothing here is sent or stored.

use std::cell::{Cell, RefCell};

use vault_core::crypto::{BoxKey, decrypt, encrypt};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::Closure;
use web_sys::{
  Element, Event, HtmlElement, HtmlInputElement, IntersectionObserver, IntersectionObserverEntry,
  IntersectionObserverInit, PointerEvent,
};

use crate::dom::{self, by_id, closest, document, find, find_all, random, set_text, spawn};

const SAMPLE_PASSKEY: &str = "copper-lantern-orbit-9";

thread_local! {
  /// The demo's current ciphertext, or empty.
  static LOCKED: RefCell<String> = const { RefCell::new(String::new()) };
  /// Counts unscramble effects, so that a new one ends the one before.
  static EFFECT: Cell<u32> = const { Cell::new(0) };
  static TOUCHED_WALL: Cell<bool> = const { Cell::new(false) };
}

pub fn mount() {
  let Some(wall) = by_id("showcase") else {
    return;
  };
  // Browsers restore form fields and checkboxes on reload.
  update_showcase_count();
  lock_note();
  if let Some(passkey) = by_id("demo-passkey") {
    crate::rate_field(&passkey);
  }
  if !dom::prefers_reduced_motion() {
    spawn(nudge_doors(wall));
    observe_reveals();
  }
}

/// Progressive scroll-reveal for landing sections below the fold.
fn observe_reveals() {
  let sections = find_all(&document(), ".reveal-section");
  if sections.is_empty() {
    return;
  }
  let Some(root) = document().document_element() else {
    return;
  };
  let opts = IntersectionObserverInit::new();
  opts.set_threshold(&wasm_bindgen::JsValue::from_f64(0.12));

  let callback = Closure::<dyn FnMut(js_sys::Array, IntersectionObserver)>::new(
    move |entries: js_sys::Array, observer: IntersectionObserver| {
      for entry in entries.iter() {
        let Ok(entry) = entry.dyn_into::<IntersectionObserverEntry>() else {
          continue;
        };
        if entry.is_intersecting() {
          let target = entry.target();
          let _ = target.class_list().add_1("is-visible");
          observer.unobserve(&target);
        }
      }
    },
  );
  let Ok(observer) =
    IntersectionObserver::new_with_options(callback.as_ref().unchecked_ref(), &opts)
  else {
    return;
  };
  let _ = root.set_attribute("data-reveal", "ready");
  for section in sections {
    observer.observe(&section);
  }
  callback.forget();
}

/// Every few seconds one door comes ajar, until the visitor opens one.
async fn nudge_doors(wall: HtmlElement) {
  let doors = find_all(&wall, ".door");
  while !TOUCHED_WALL.get() && wall.is_connected() {
    dom::sleep(2600).await;
    if TOUCHED_WALL.get() || !wall.is_connected() {
      return;
    }
    let Some(door) = doors.get(usize::from(random::<1>()[0]) % doors.len().max(1)) else {
      return;
    };
    let _ = door.class_list().add_1("ajar");
    dom::sleep(1200).await;
    let _ = door.class_list().remove_1("ajar");
  }
}

/// The vault chassis leans subtly towards the pointer and tracks a metallic sheen.
pub fn on_pointer(event: &PointerEvent) {
  let Some(chassis) = by_id("showcase-chassis") else {
    return;
  };
  if event.pointer_type() != "mouse" || dom::prefers_reduced_motion() {
    return;
  }
  let area = chassis.get_bounding_client_rect();
  if area.width() <= 0.0 || area.height() <= 0.0 {
    return;
  }
  let rx = (f64::from(event.client_x()) - area.left()) / area.width();
  let ry = (f64::from(event.client_y()) - area.top()) / area.height();
  let inside = (0.0..=1.0).contains(&rx) && (0.0..=1.0).contains(&ry);
  let style = chassis.style();
  if inside {
    let x = (rx - 0.5) * 2.0;
    let y = (ry - 0.5) * 2.0;
    let _ = style.set_property("--tilt-x", &format!("{:.2}deg", y * -2.6));
    let _ = style.set_property("--tilt-y", &format!("{:.2}deg", x * 3.2));
    let _ = style.set_property("--mx", &format!("{:.1}%", rx * 100.0));
    let _ = style.set_property("--my", &format!("{:.1}%", ry * 100.0));
    let _ = style.set_property("--sheen-on", "1");
  } else {
    let _ = style.set_property("--tilt-x", "0deg");
    let _ = style.set_property("--tilt-y", "0deg");
    let _ = style.set_property("--sheen-on", "0");
  }
}

/// A sample door was opened or closed: unscramble its slip and update the counter.
pub fn on_change(event: &Event) {
  let Some(target) = dom::target(event) else {
    return;
  };
  let Some(door) = closest(&target, "#showcase .door") else {
    return;
  };
  TOUCHED_WALL.set(true);
  let opened = target
    .dyn_ref::<HtmlInputElement>()
    .is_some_and(HtmlInputElement::checked);
  if let (true, Some(slip)) = (opened, find(&door, ".door-slip")) {
    let plain = slip.get_attribute("data-plain").unwrap_or_default();
    spawn(unscramble(slip, plain, || true));
  }
  update_showcase_count();
}

/// Close all open sample doors in a crisp staggered wave.
pub fn close_showcase() {
  let Some(wall) = by_id("showcase") else {
    return;
  };
  TOUCHED_WALL.set(true);
  let checked: Vec<HtmlInputElement> = find_all(&wall, "input[type=checkbox]")
    .into_iter()
    .filter_map(|el| el.dyn_into::<HtmlInputElement>().ok())
    .filter(HtmlInputElement::checked)
    .collect();
  if checked.is_empty() {
    update_showcase_count();
    return;
  }
  let stagger = !dom::prefers_reduced_motion();
  spawn(async move {
    for input in checked {
      input.set_checked(false);
      update_showcase_count();
      if stagger {
        dom::sleep(55).await;
      }
    }
  });
}

fn update_showcase_count() {
  let Some(wall) = by_id("showcase") else {
    return;
  };
  let inputs = find_all(&wall, "input[type=checkbox]");
  let total = inputs.len();
  let open = inputs
    .into_iter()
    .filter_map(|el| el.dyn_into::<HtmlInputElement>().ok())
    .filter(HtmlInputElement::checked)
    .count();
  if let Some(pill) = by_id("showcase-count") {
    pill.set_text_content(Some(&format!("{open} / {total} open")));
  }
  dom::show("showcase-reset", open > 0);
}

/// Fill the demo workbench with a sample passkey so visitors can see live encryption in one click.
pub fn fill_sample() {
  let Some(passkey) = by_id("demo-passkey") else {
    return;
  };
  dom::set_value(&passkey, SAMPLE_PASSKEY);
  crate::rate_field(&passkey);
  lock_note();
  if let Some(attempt) = by_id("demo-attempt") {
    dom::set_value(&attempt, "");
    try_to_open();
    let _ = attempt.focus();
  }
}

pub fn on_input(target: &Element) {
  match target.id().as_str() {
    "demo-text" | "demo-passkey" => lock_note(),
    "demo-attempt" => try_to_open(),
    _ => {}
  }
}

fn field(id: &str) -> String {
  by_id(id).map(|f| dom::value(&f)).unwrap_or_default()
}

fn lock_note() {
  let Some(output) = by_id("demo-cipher") else {
    return;
  };
  let effect = EFFECT.get().wrapping_add(1);
  EFFECT.set(effect);
  let passkey = field("demo-passkey");
  let sealed = !passkey.is_empty();
  if let Some(status) = by_id("demo-status") {
    let _ = status.set_attribute("data-sealed", if sealed { "true" } else { "false" });
    status.set_text_content(Some(if sealed {
      "Sealed in browser"
    } else {
      "Awaiting passkey"
    }));
  }
  if let Some(chamber) = by_id("demo-chamber") {
    let _ = chamber.set_attribute("data-sealed", if sealed { "true" } else { "false" });
  }
  if !sealed {
    LOCKED.set(String::new());
    output.set_text_content(Some("Pick a passkey to lock the note."));
    if let Some(meta) = by_id("demo-meta") {
      meta.set_text_content(Some("IV 16B · waiting"));
    }
  } else {
    let cipher = encrypt(&field("demo-text"), &BoxKey::derive(&passkey), random());
    let chars = cipher.len();
    if let Some(meta) = by_id("demo-meta") {
      meta.set_text_content(Some(&format!("IV 16B · {chars} chars")));
    }
    LOCKED.set(cipher.clone());
    spawn(unscramble(output, cipher, move || EFFECT.get() == effect));
  }
  try_to_open();
}

fn try_to_open() {
  let Some(result) = by_id("demo-result") else {
    return;
  };
  let attempt = field("demo-attempt");
  let locked = LOCKED.with_borrow(Clone::clone);
  let (state, text) = if locked.is_empty() || attempt.is_empty() {
    ("idle", "Enter the same passkey, or a wrong one.".to_owned())
  } else {
    match decrypt(&locked, &BoxKey::derive(&attempt)) {
      // A wrong key can, rarely, turn the text into other text.
      Ok(text) if text == field("demo-text") => ("open", format!("Unlocked: “{text}”")),
      _ => (
        "shut",
        "Still locked — that passkey does not match.".to_owned(),
      ),
    }
  };
  set_text(&result, "[data-result-text]", &text);
  let _ = result.set_attribute("data-result", state);
}

/// Let `text` settle out of random characters, left to right, for as long as
/// `current` says so.
async fn unscramble(element: HtmlElement, text: String, current: impl Fn() -> bool) {
  const STEPS: usize = 14;
  const NOISE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let chars: Vec<char> = text.chars().collect();
  if !dom::prefers_reduced_motion() {
    for step in 0..STEPS {
      let settled = chars.len() * step / STEPS;
      let noise: [u8; 64] = random();
      let frame: String = chars
        .iter()
        .enumerate()
        .map(|(i, c)| {
          if i < settled || c.is_whitespace() {
            *c
          } else {
            char::from(NOISE[usize::from(noise[i % 64]) % NOISE.len()])
          }
        })
        .collect();
      element.set_text_content(Some(&frame));
      dom::sleep(32).await;
      if !current() {
        return;
      }
    }
  }
  element.set_text_content(Some(&text));
}
