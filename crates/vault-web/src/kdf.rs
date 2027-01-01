//! Argon2id in a worker of its own (`crates/vault-kdf`; the worker's script is in the
//! root `build.rs`).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use js_sys::{Function, Object, Promise, Reflect, Uint8Array};
use vault_core::crypto::v2::{KEY_LEN, KdfParams, Kek, SALT_LEN};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{MessageEvent, Worker, WorkerOptions, WorkerType};
use zeroize::Zeroize;

use crate::dom::{Timer, document, find};

/// Far longer than it takes, even on a slow phone.
const TIMEOUT_MS: i32 = 30_000;

/// Holds at most one derivation. Starting another ends the one before, and so does
/// [`Slot::stop`]: each takes 32 MiB, and nobody waits for a superseded one.
#[derive(Clone, Default)]
pub struct Slot {
  running: Rc<RefCell<Option<Job>>>,
  count: Rc<Cell<u32>>,
}

struct Job {
  number: u32,
  worker: Worker,
  reject: Function,
}

impl Slot {
  /// End what is running. Whoever waits for it gets an error.
  pub fn stop(&self) {
    let job = self.running.borrow_mut().take();
    if let Some(job) = job {
      job.worker.terminate();
      let _ = job.reject.call1(&JsValue::NULL, &STOPPED.into());
    }
  }
}

/// Ends the worker when dropped, however a derivation turns out: that frees the memory
/// Argon2 filled, and the passkey in it.
struct Running<'a> {
  slot: &'a Slot,
  number: u32,
  worker: Worker,
}

impl Drop for Running<'_> {
  fn drop(&mut self) {
    self.worker.terminate();
    let mut running = self.slot.running.borrow_mut();
    if running
      .as_ref()
      .is_some_and(|job| job.number == self.number)
    {
      *running = None;
    }
  }
}

// How a derivation can fail. The worker says which step it was at.
const STOPPED: &str = "stopped";
const TIMEOUT: &str = "timeout";
const LOAD: &str = "load";
const START: &str = "start";
const DERIVE: &str = "derive";

fn message(step: &str) -> &'static str {
  match step {
    STOPPED => "This was stopped, because the box was locked or left.",
    TIMEOUT => "Working out the key took too long, so it was stopped. Try again.",
    LOAD => "Couldn't load the part that works out keys. Check your connection, then try again.",
    START => {
      "This browser couldn't run the part that works out keys. It needs WebAssembly and module workers: update the browser, or check whether an extension or setting blocks them."
    }
    DERIVE => {
      "Working out the key failed, most likely for lack of memory. Close some tabs or apps, then try again."
    }
    _ => "Working out the key failed. Reload the page and try again.",
  }
}

/// The key-encryption key of `passkey`. The error is a message for the user.
pub async fn derive(
  slot: &Slot,
  passkey: &str,
  salt: &[u8; SALT_LEN],
  params: KdfParams,
) -> Result<Kek, String> {
  run(slot, passkey, salt, params).await.map_err(|failed| {
    if failed.step != STOPPED {
      web_sys::console::error_3(
        &"key derivation failed:".into(),
        &(&failed.step).into(),
        &failed.detail,
      );
    }
    message(&failed.step).to_owned()
  })
}

struct Failed {
  step: String,
  detail: JsValue,
}

/// Anything that goes wrong on this side, before the worker runs.
impl From<JsValue> for Failed {
  fn from(detail: JsValue) -> Self {
    // Rejected by `Slot::stop` or the timer, with the step itself.
    let step = match detail.as_string() {
      Some(step) if step == STOPPED || step == TIMEOUT => step,
      _ => START.to_owned(),
    };
    Self { step, detail }
  }
}

async fn run(
  slot: &Slot,
  passkey: &str,
  salt: &[u8; SALT_LEN],
  params: KdfParams,
) -> Result<Kek, Failed> {
  slot.stop();
  let options = WorkerOptions::new();
  options.set_type(WorkerType::Module);
  let worker = Worker::new_with_options(&asset("vault-kdf-worker")?, &options)?;
  let number = slot.count.get().wrapping_add(1);
  slot.count.set(number);
  let running = Running {
    slot,
    number,
    worker: worker.clone(),
  };

  let passkey = Uint8Array::from(passkey.as_bytes());
  let request = Object::new();
  for (name, value) in [
    ("jsUrl", asset("vault-kdf-js")?.into()),
    ("wasmUrl", asset("vault-kdf-wasm")?.into()),
    ("jsUrlNoSimd", asset("vault-kdf-js-nosimd")?.into()),
    ("wasmUrlNoSimd", asset("vault-kdf-wasm-nosimd")?.into()),
    ("passkey", passkey.clone().into()),
    ("salt", Uint8Array::from(salt.as_slice()).into()),
    ("m", params.m_cost.into()),
    ("t", params.t_cost.into()),
    ("p", params.p_cost.into()),
  ] {
    Reflect::set(&request, &name.into(), &value)?;
  }

  let mut timer = None;
  let answer = Promise::new(&mut |resolve, reject| {
    worker.set_onmessage(Some(&resolve));
    worker.set_onmessageerror(Some(&reject));
    worker.set_onerror(Some(&reject));
    *slot.running.borrow_mut() = Some(Job {
      number,
      worker: worker.clone(),
      reject: reject.clone(),
    });
    timer = Some(Timer::after(TIMEOUT_MS, move || {
      let _ = reject.call1(&JsValue::NULL, &TIMEOUT.into());
    }));
  });
  // Handed over rather than copied, so none stays behind on this side.
  let hand_over = js_sys::Array::of1(&passkey.buffer());
  worker.post_message_with_transfer(&request, &hand_over)?;
  let answer = match JsFuture::from(answer).await {
    Ok(answer) => answer,
    // An `error` event: the worker's own script didn't load.
    Err(event) if event.is_instance_of::<web_sys::Event>() => {
      return Err(Failed {
        step: LOAD.to_owned(),
        detail: event,
      });
    }
    Err(e) => return Err(e.into()),
  };
  drop((running, timer));

  let answer = answer.dyn_into::<MessageEvent>()?.data();
  let part = |name: &str| Reflect::get(&answer, &name.into());
  if !part("ok")?.is_truthy() {
    return Err(Failed {
      step: part("step")?.as_string().unwrap_or_default(),
      detail: part("error")?,
    });
  }
  let key: Uint8Array = part("key")?.dyn_into()?;
  if key.length() as usize != KEY_LEN {
    return Err(Failed {
      step: DERIVE.to_owned(),
      detail: "a key of the wrong length".into(),
    });
  }
  let mut bytes = [0; KEY_LEN];
  key.copy_to(&mut bytes);
  key.fill(0, 0, key.length());
  let kek = Kek::new(bytes);
  bytes.zeroize();
  Ok(kek)
}

/// Assets have hashed names, so the page has their URLs in `<meta>` tags.
fn asset(name: &str) -> Result<String, JsValue> {
  find(&document(), &format!("meta[name={name}]"))
    .and_then(|meta| meta.get_attribute("content"))
    .ok_or_else(|| format!("no <meta name={name}>").into())
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Only a part that didn't load has to do with the connection.
  #[test]
  fn messages_name_the_real_reason() {
    for step in [STOPPED, TIMEOUT, LOAD, START, DERIVE, ""] {
      assert_eq!(message(step).contains("connection"), step == LOAD, "{step}");
    }
  }
}
