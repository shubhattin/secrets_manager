//! The landing page: sample doors, and encryption to try out. Uses the vault's own
//! [`vault_core::crypto::v2`] and worker; nothing here is sent or stored.

use std::cell::{Cell, RefCell};

use vault_core::crypto::v2::{self, BoxDek, KdfParams, KeyEnvelope};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::Closure;
use web_sys::{
  Element, Event, HtmlElement, HtmlInputElement, IntersectionObserver, IntersectionObserverEntry,
  IntersectionObserverInit, PointerEvent,
};

use zeroize::Zeroizing;

use crate::dom::{self, by_id, closest, document, find, find_all, random, set_text, spawn};
use crate::kdf;

const SAMPLE_PASSKEY: &str = "copper-lantern-orbit-9";

/// A key is only derived once typing has paused for this long.
const PAUSE_MS: i32 = 250;

/// The note as the server would store it, and the key that opens it.
struct Locked {
  envelope: KeyEnvelope,
  dek: BoxDek,
  item_uid: String,
  payload: String,
  /// The payload before a character of it was changed.
  untouched: Option<String>,
}

impl Locked {
  fn open(&self, dek: &BoxDek) -> Option<String> {
    let box_uid = self.envelope.box_uid();
    let opened = v2::open_item(&self.payload, dek, box_uid, &self.item_uid);
    opened.ok().map(|(_, text)| text)
  }
}

thread_local! {
  /// `None` without a passkey, and while the key is being derived.
  static LOCKED: RefCell<Option<Locked>> = const { RefCell::new(None) };
  /// Counts changes to the ciphertext shown, so that a slow derivation or a running
  /// effect can't replace a newer one.
  static EFFECT: Cell<u32> = const { Cell::new(0) };
  /// The same for attempts to open it.
  static ATTEMPT: Cell<u32> = const { Cell::new(0) };
  /// The key being derived, to seal the note or to open it. One at a time: a new note
  /// makes both pointless, and it can only be opened once it is sealed.
  static DERIVING: kdf::Slot = kdf::Slot::default();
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

fn secret(id: &str) -> Zeroizing<String> {
  Zeroizing::new(field(id))
}

fn next(counter: &'static std::thread::LocalKey<Cell<u32>>) -> u32 {
  counter.set(counter.get().wrapping_add(1));
  counter.get()
}

async fn derive(passkey: &str, salt: &[u8; v2::SALT_LEN]) -> Result<v2::Kek, String> {
  let slot = DERIVING.with(Clone::clone);
  kdf::derive(&slot, passkey, salt, KdfParams::default()).await
}

/// Seal the note as soon as typing pauses.
fn lock_note() {
  if by_id("demo-cipher").is_none() {
    return;
  }
  let effect = next(&EFFECT);
  DERIVING.with(kdf::Slot::stop);
  LOCKED.set(None);
  show_tampered(false);
  let waiting = !field("demo-passkey").is_empty();
  if waiting {
    show_sealed(false, "Deriving key…", "Deriving key…");
    spawn(async move {
      dom::sleep(PAUSE_MS).await;
      if EFFECT.get() == effect {
        seal_note(effect).await;
      }
    });
  } else {
    show_sealed(false, "Awaiting passkey", "Argon2id · waiting");
    show_cipher("Pick a passkey to lock the note.");
  }
  try_to_open();
}

/// The same steps as for the first item of a box.
async fn seal_note(effect: u32) {
  let now = || dom::window().performance().map_or(0.0, |p| p.now());
  let started = now();
  let (text, passkey) = (secret("demo-text"), secret("demo-passkey"));
  let (params, salt) = (KdfParams::default(), random());
  let kek = derive(&passkey, &salt).await;
  if EFFECT.get() != effect {
    return;
  }
  let kek = match kek {
    Ok(kek) => kek,
    Err(message) => {
      show_sealed(false, "Didn't work", "No key");
      return show_cipher(&message);
    }
  };
  let locked = {
    let (dek, box_uid) = (BoxDek::new(random()), v2::uid(random()));
    let item_uid = v2::uid(random());
    let envelope = v2::wrap_dek_checked(&dek, &kek, &box_uid, params, salt, random());
    let payload = v2::seal_item_checked("Note", &text, &dek, &box_uid, &item_uid, random());
    envelope.zip(payload).map(|(envelope, payload)| Locked {
      envelope,
      payload,
      dek,
      item_uid,
      untouched: None,
    })
  };
  let Some(locked) = locked else {
    show_sealed(false, "Didn't work", "No key");
    return show_cipher("Encrypting failed. Type again to retry.");
  };
  let about = format!(
    "Argon2id {} MiB · Salt {}B · Nonce {}B · Tag {}B · {:.0} ms",
    params.m_cost / 1024,
    v2::SALT_LEN,
    v2::NONCE_LEN,
    v2::TAG_LEN,
    now() - started,
  );
  show_sealed(true, "Sealed in browser", &about);
  if let Some(output) = by_id("demo-cipher") {
    let payload = locked.payload.clone();
    spawn(unscramble(output, payload, move || EFFECT.get() == effect));
  }
  LOCKED.set(Some(locked));
  try_to_open();
}

fn show_sealed(sealed: bool, status: &str, about: &str) {
  for (id, text) in [
    ("demo-status", Some(status)),
    ("demo-chamber", None),
    ("demo-meta", Some(about)),
  ] {
    let Some(element) = by_id(id) else { continue };
    let _ = element.set_attribute("data-sealed", if sealed { "true" } else { "false" });
    if text.is_some() {
      element.set_text_content(text);
    }
  }
  if let Some(button) = by_id("demo-tamper") {
    let _ = button.toggle_attribute_with_force("disabled", !sealed);
  }
}

fn show_cipher(text: &str) {
  if let Some(output) = by_id("demo-cipher") {
    output.set_text_content(Some(text));
  }
}

fn show_tampered(tampered: bool) {
  if let Some(button) = by_id("demo-tamper") {
    let _ = button.set_attribute("aria-pressed", if tampered { "true" } else { "false" });
    let label = if tampered {
      "Undo the change"
    } else {
      "Tamper 1 char"
    };
    set_text(&button, "[data-label]", label);
  }
}

fn show_result(state: &str, text: &str) {
  if let Some(result) = by_id("demo-result") {
    set_text(&result, "[data-result-text]", text);
    let _ = result.set_attribute("data-result", state);
  }
}

/// Change one character of the ciphertext, as someone with access to the database
/// could, and show what opening it with the right key says. Again: change it back.
pub fn tamper() {
  next(&EFFECT);
  let tampered = LOCKED.with_borrow_mut(|locked| {
    let locked = locked.as_mut()?;
    if let Some(untouched) = locked.untouched.take() {
      show_cipher(&untouched);
      locked.payload = untouched;
      return Some(false);
    }
    // Anywhere but in the last characters, which can hold padding.
    let places = locked.payload.len() - 4;
    let at = usize::from(u16::from_be_bytes(random())) % places;
    let (before, rest) = locked.payload.split_at(at);
    let (old, after) = rest.split_at(1);
    let new = if old == "A" { "B" } else { "A" };
    show_changed(before, new, after);
    let changed = format!("{before}{new}{after}");
    locked.untouched = Some(std::mem::replace(&mut locked.payload, changed));
    Some(true)
  });
  let Some(tampered) = tampered else { return };
  show_tampered(tampered);
  if !tampered {
    return try_to_open();
  }
  next(&ATTEMPT);
  DERIVING.with(kdf::Slot::stop);
  // No need for the passkey: this is the key it would lead to.
  let opened = LOCKED.with_borrow(|locked| {
    let locked = locked.as_ref()?;
    locked.open(&locked.dek)
  });
  if opened.is_none() {
    show_result("shut", TAMPERED);
  }
}

const TAMPERED: &str = "Rejected: with one character changed, the 128-bit tag doesn't match, even for the right passkey.";

/// The ciphertext with the changed character marked.
fn show_changed(before: &str, changed: &str, after: &str) {
  let (Some(output), Ok(mark)) = (by_id("demo-cipher"), document().create_element("mark")) else {
    return;
  };
  mark.set_text_content(Some(changed));
  output.set_text_content(Some(before));
  let _ = output.append_child(&mark);
  let _ = output.append_with_str_1(after);
}

/// Try the passkey in the third field, as soon as typing pauses.
fn try_to_open() {
  let attempt = next(&ATTEMPT);
  let ready = LOCKED.with_borrow(Option::is_some);
  if !ready {
    show_result("idle", "Enter the same passkey, or a wrong one.");
    return;
  }
  DERIVING.with(kdf::Slot::stop);
  if field("demo-attempt").is_empty() {
    show_result("idle", "Enter the same passkey, or a wrong one.");
    return;
  }
  show_result("idle", "Deriving key…");
  spawn(async move {
    dom::sleep(PAUSE_MS).await;
    let envelope = LOCKED.with_borrow(|locked| Some(locked.as_ref()?.envelope.clone()));
    let (Some(envelope), true) = (envelope, ATTEMPT.get() == attempt) else {
      return;
    };
    let passkey = secret("demo-attempt");
    let kek = derive(&passkey, envelope.salt()).await;
    if ATTEMPT.get() != attempt {
      return;
    }
    let (state, text) = match kek {
      Err(message) => ("shut", message),
      Ok(kek) => match v2::unwrap_dek(&envelope, &kek) {
        Err(_) => (
          "shut",
          "Still locked — that passkey does not match.".to_owned(),
        ),
        Ok(dek) => LOCKED.with_borrow(|locked| {
          let opened = locked.as_ref().and_then(|locked| locked.open(&dek));
          match opened {
            Some(text) => ("open", format!("Unlocked: “{text}”")),
            None => ("shut", TAMPERED.to_owned()),
          }
        }),
      },
    };
    show_result(state, &text);
  });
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
