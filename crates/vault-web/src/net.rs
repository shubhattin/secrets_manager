//! Requests to this app's own server.

use serde::Serialize;
use serde::de::DeserializeOwned;
use vault_core::api::{Refusal, Reply};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{AbortController, Request, RequestInit, Response};

use crate::dom::{Timer, window};

pub async fn fetch(request: &Request) -> Result<Response, JsValue> {
  JsFuture::from(window().fetch_with_request(request))
    .await?
    .dyn_into()
}

pub async fn text(response: &Response) -> Result<String, JsValue> {
  let text = JsFuture::from(response.text()?).await?;
  text.as_string().ok_or(JsValue::NULL)
}

/// Why a [`post`] didn't work out.
#[derive(Debug)]
pub enum Failure {
  /// The server said no. Nothing was saved.
  Refused(Refusal),
  /// Nothing was saved, for the reason given.
  NotSaved(String),
  /// No usable answer: it may have been saved, or not.
  Unanswered,
}

impl Failure {
  /// For the user.
  pub fn message(&self) -> &str {
    match self {
      Self::Refused(refusal) => refusal.message(),
      Self::NotSaved(message) => message,
      Self::Unanswered => {
        "Couldn't reach the server, so this may not be saved. Check your connection and try again."
      }
    }
  }
}

/// How long an answer may take: half a minute, and on top of that the time a large
/// request needs at 50 KB a second.
fn timeout_ms(request_bytes: usize) -> i32 {
  30_000 + i32::try_from(request_bytes / 50).unwrap_or(i32::MAX / 2)
}

/// `POST` JSON to an `/api/boxes/*` endpoint.
pub async fn post<T: DeserializeOwned>(url: &str, body: &impl Serialize) -> Result<T, Failure> {
  let json = serde_json::to_string(body).map_err(|e| Failure::NotSaved(e.to_string()))?;
  let answer = exchange(url, &json).await;
  let (status, body) = answer.map_err(|_| Failure::Unanswered)?;
  outcome(status, &body)
}

/// `GET` JSON from an `/api/boxes/*` endpoint that only reads. The error is a message
/// for the user.
pub async fn get<T: DeserializeOwned>(url: &str) -> Result<T, String> {
  let offline = "Couldn't reach the server. Check your connection and try again.";
  let answer = async {
    let controller = AbortController::new()?;
    let init = RequestInit::new();
    init.set_signal(Some(&controller.signal()));
    let request = Request::new_with_str_and_init(url, &init)?;
    // Long enough for the largest box there can be on a slow connection.
    let _timer = Timer::after(timeout_ms(8 * 1024 * 1024), move || controller.abort());
    let response = fetch(&request).await?;
    Ok::<_, JsValue>((response.status(), text(&response).await?))
  };
  let (status, body) = answer.await.map_err(|_| offline.to_owned())?;
  match status {
    200 => match serde_json::from_str::<Reply<T>>(&body) {
      Ok(Ok(value)) => Ok(value),
      Ok(Err(Refusal::NoSuchBox)) => Err("This box no longer exists.".to_owned()),
      Ok(Err(_)) => Err("The database didn't answer. Try again.".to_owned()),
      Err(_) => Err(offline.to_owned()),
    },
    401 => Err("You've been signed out. Sign in again in another tab, then retry here.".to_owned()),
    _ => Err(offline.to_owned()),
  }
}

/// Send `json`; returns the status and the whole body of the answer.
async fn exchange(url: &str, json: &str) -> Result<(u16, String), JsValue> {
  let controller = AbortController::new()?;
  let init = RequestInit::new();
  init.set_method("POST");
  init.set_body(&JsValue::from_str(json));
  init.set_signal(Some(&controller.signal()));
  let request = Request::new_with_str_and_init(url, &init)?;
  request.headers().set("content-type", "application/json")?;
  // Until the body is there, too: dropped at the end of this function.
  let _timer = Timer::after(timeout_ms(json.len()), move || controller.abort());
  let response = fetch(&request).await?;
  Ok((response.status(), text(&response).await?))
}

/// What an answer says about the write. Only this app's own refusals, and statuses from
/// before it does anything, mean that nothing was saved: a gateway can fail or give up
/// after the database has committed.
fn outcome<T: DeserializeOwned>(status: u16, body: &str) -> Result<T, Failure> {
  let not_saved = match status {
    200 => {
      let reply: Reply<T> = serde_json::from_str(body).map_err(|_| Failure::Unanswered)?;
      return reply.map_err(Failure::Refused);
    }
    401 => {
      "You've been signed out, so nothing was saved. Sign in again in another tab, then retry here."
        .to_owned()
    }
    413 => "That's too large to save (the limit is about 4 MB).".to_owned(),
    400..=499 => format!("The server refused this (error {status}). Try again."),
    _ => return Err(Failure::Unanswered),
  };
  Err(Failure::NotSaved(not_saved))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn only_a_clear_no_means_that_nothing_was_saved() {
    assert!(matches!(outcome::<()>(200, r#"{"Ok":null}"#), Ok(())));
    let refused = outcome::<()>(200, r#"{"Err":"Changed"}"#);
    assert!(matches!(refused, Err(Failure::Refused(Refusal::Changed))));
    for status in [400, 401, 403, 404, 413, 422] {
      let refused = outcome::<()>(status, "");
      assert!(matches!(refused, Err(Failure::NotSaved(_))), "{status}");
    }
    for (status, body) in [
      (500, ""),
      (502, "Bad gateway"),
      (504, r#"{"Ok":null}"#),
      (200, ""),
      (200, "<html>"),
      (200, r#"{"Ok":nu"#),
      (204, ""),
      (302, ""),
      (0, ""),
    ] {
      let unclear = outcome::<()>(status, body);
      assert!(matches!(unclear, Err(Failure::Unanswered)), "{status}");
    }
  }

  #[test]
  fn large_requests_get_more_time() {
    assert_eq!(timeout_ms(100), 30_002);
    assert_eq!(timeout_ms(4 * 1024 * 1024), 113_886);
  }
}
