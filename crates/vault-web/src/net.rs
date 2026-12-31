//! Requests to this app's own server.

use serde::Serialize;
use serde::de::DeserializeOwned;
use vault_core::api::Reply;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Request, RequestInit, Response};

use crate::dom::window;

pub async fn fetch(request: &Request) -> Result<Response, JsValue> {
  JsFuture::from(window().fetch_with_request(request))
    .await?
    .dyn_into()
}

pub async fn text(response: &Response) -> Result<String, JsValue> {
  let text = JsFuture::from(response.text()?).await?;
  text.as_string().ok_or(JsValue::NULL)
}

/// `POST` JSON to an `/api/boxes/*` endpoint. The error is a message for the user;
/// in each case nothing was saved.
pub async fn post<T: DeserializeOwned>(url: &str, body: &impl Serialize) -> Result<T, String> {
  let json = serde_json::to_string(body).map_err(|e| e.to_string())?;
  let offline = |_: JsValue| {
    "Couldn't reach the server, so this may not be saved. Check your connection and try again."
      .to_owned()
  };
  let init = RequestInit::new();
  init.set_method("POST");
  init.set_body(&JsValue::from_str(&json));
  let request = Request::new_with_str_and_init(url, &init).map_err(offline)?;
  let _ = request.headers().set("content-type", "application/json");
  let response = fetch(&request).await.map_err(offline)?;
  match response.status() {
    200 => {}
    401 => {
      return Err(
        "You've been signed out, so nothing was saved. Sign in again in another tab, then retry here."
          .to_owned(),
      );
    }
    413 => return Err("That's too large to save (the limit is about 4 MB).".to_owned()),
    status => {
      return Err(format!(
        "The server refused this (error {status}). Try again."
      ));
    }
  }
  let body = text(&response).await.map_err(offline)?;
  let reply: Reply<T> =
    serde_json::from_str(&body).map_err(|_| "The server's answer made no sense.".to_owned())?;
  reply.map_err(|refusal| refusal.message().to_owned())
}
