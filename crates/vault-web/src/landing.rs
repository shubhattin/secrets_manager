//! The landing page: sample doors, and encryption to try out. Uses the vault's own
//! [`vault_core::crypto`]; nothing here is sent or stored.

use std::cell::{Cell, RefCell};

use vault_core::crypto::{BoxKey, decrypt, encrypt};
use wasm_bindgen::JsCast;
use web_sys::{Element, Event, HtmlElement, HtmlInputElement, PointerEvent};

use crate::dom::{self, by_id, closest, find, find_all, random, spawn};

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
  // Browsers restore form fields on reload.
  lock_note();
  if !dom::prefers_reduced_motion() {
    spawn(nudge_doors(wall));
  }
}

/// Every few seconds one door comes ajar, until the visitor opens one.
async fn nudge_doors(wall: HtmlElement) {
  let doors = find_all(&wall, ".door");
  while !TOUCHED_WALL.get() && wall.is_connected() {
    dom::sleep(2600).await;
    let Some(door) = doors.get(usize::from(random::<1>()[0]) % doors.len().max(1)) else {
      return;
    };
    let _ = door.class_list().add_1("ajar");
    dom::sleep(1100).await;
    let _ = door.class_list().remove_1("ajar");
  }
}

/// The wall leans a little towards the pointer.
pub fn on_pointer(event: &PointerEvent) {
  let Some(wall) = by_id("showcase") else {
    return;
  };
  if event.pointer_type() != "mouse" || dom::prefers_reduced_motion() {
    return;
  }
  let area = wall.get_bounding_client_rect();
  let along = |at: i32, start: f64, size: f64| ((f64::from(at) - start) / size - 0.5) * 2.0;
  let x = along(event.client_x(), area.left(), area.width());
  let y = along(event.client_y(), area.top(), area.height());
  let inside = x.abs() <= 1.0 && y.abs() <= 1.0;
  let (x, y) = if inside { (x, y) } else { (0.0, 0.0) };
  let style = wall.style();
  let _ = style.set_property("--tilt-x", &format!("{:.2}deg", y * -3.0));
  let _ = style.set_property("--tilt-y", &format!("{:.2}deg", x * 4.0));
}

/// A sample door was opened: unscramble its slip.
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
  if passkey.is_empty() {
    LOCKED.set(String::new());
    output.set_text_content(Some("Pick a passkey to lock the note."));
  } else {
    let cipher = encrypt(&field("demo-text"), &BoxKey::derive(&passkey), random());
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
      Ok(text) if text == field("demo-text") => ("open", format!("It opens: “{text}”")),
      _ => ("shut", "Still locked. That's not the passkey.".to_owned()),
    }
  };
  result.set_text_content(Some(&text));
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
