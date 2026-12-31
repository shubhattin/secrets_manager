//! Authentication via the shared Better Auth server (`PUBLIC_BETTER_AUTH_URL`).
//!
//! The session cookie belongs to the auth server and is shared across subdomains, so this app
//! keeps no user/session tables. Every signed-in user has their own boxes; there are no roles.
//!
//! - [`current_user`]: forwards the request's `Cookie` header to
//!   `GET {auth}/api/auth/get-session` (memoized per request). Banned users count as signed out.
//! - [`require_user`]: guard for every `/api/boxes/*` route.
//! - `POST /api/auth/sign-in` / `POST /api/auth/sign-out`: form posts relayed to the auth server;
//!   its `Set-Cookie` headers are passed back to the browser. Errors come back as
//!   `/login?error=<code>`.
//! - `GET /api/auth/google`, `GET /api/auth/github`: hand off to the auth server's social
//!   sign-in flow, which returns to `/vault`.

use http::header::{COOKIE, HeaderValue, ORIGIN, SET_COOKIE};
use serde::{Deserialize, Serialize};
use serde_json::json;
use topcoat::{
  Result,
  context::{Cx, context, memoize},
  cookie::{Cookies, SameSite, cookie_store, cookies, time::Duration},
  router::{
    content::Form,
    error::{SeeOther, internal_server_error, see_other, unauthorized},
    request::headers,
    response::response_headers,
    route,
  },
};

use crate::state::AppState;

/// The signed-in user, as returned by the auth server's `get-session`.
#[derive(Clone, Debug, Deserialize)]
pub struct User {
  pub id: String,
  pub name: String,
  pub email: String,
  #[serde(default)]
  pub banned: Option<bool>,
}

fn state(cx: &Cx) -> &AppState {
  context::<AppState>(cx)
}

fn auth_url(cx: &Cx, path: &str) -> String {
  format!("{}{path}", state(cx).config.auth_url)
}

fn request_cookie(cx: &Cx) -> Option<String> {
  headers(cx)
    .get(COOKIE)
    .and_then(|v| v.to_str().ok())
    .map(str::to_owned)
}

#[derive(Deserialize)]
struct SessionPayload {
  user: User,
}

/// The signed-in user, or `None` when signed out. Cached for the request.
#[memoize(as_ref)]
pub async fn current_user(cx: &Cx) -> Result<Option<User>> {
  let Some(cookie) = request_cookie(cx) else {
    return Ok(None);
  };
  let response = state(cx)
    .http
    .get(auth_url(cx, "/api/auth/get-session"))
    .header(COOKIE, cookie)
    .send()
    .await
    .and_then(|r| r.error_for_status())
    .map_err(|e| {
      eprintln!("auth server session lookup failed: {e}");
      internal_server_error(e)
    })?;
  // Better Auth answers `null` when there is no valid session.
  let payload: Option<SessionPayload> = response.json().await.map_err(|e| {
    eprintln!("invalid get-session response: {e}");
    internal_server_error(e)
  })?;
  Ok(
    payload
      .map(|p| p.user)
      .filter(|user| !user.banned.unwrap_or(false)),
  )
}

/// Guard for the API: 401 when signed out.
pub async fn require_user(cx: &Cx) -> Result<&User> {
  current_user(cx)
    .await?
    .as_ref()
    .ok_or_else(|| unauthorized().into())
}

/// Public origin of this request (`https://secrets.example.org`), as the browser
/// sees it. Vercel and local dev both send `Host`; Vercel adds
/// `X-Forwarded-Proto`.
pub fn public_origin(cx: &Cx) -> String {
  let headers = headers(cx);
  let header = |name: &str| {
    headers
      .get(name)
      .and_then(|v| v.to_str().ok())
      .map(|v| v.split(',').next().unwrap_or(v).trim().to_owned())
      .filter(|v| !v.is_empty())
  };
  let host = header("x-forwarded-host")
    .or_else(|| header("host"))
    .unwrap_or_else(|| "localhost".to_owned());
  let proto = header("x-forwarded-proto").unwrap_or_else(|| {
    if host.starts_with("localhost") || host.starts_with("127.0.0.1") {
      "http".to_owned()
    } else {
      "https".to_owned()
    }
  });
  format!("{proto}://{host}")
}

/// `/login?error=<code>`: the sign-in screen shows the code as a message.
fn error_redirect(code: &str) -> SeeOther {
  see_other(format!("/login?{}", query(&[("error", code)])))
}

/// `a=1&b=2`, percent-encoded.
fn query(pairs: &[(&str, &str)]) -> String {
  let url = reqwest::Url::parse_with_params("http://localhost", pairs).expect("valid url");
  url.query().unwrap_or_default().to_owned()
}

/// Human-readable form of an `?error=` code (`invalid_credentials` /
/// `INVALID_USERNAME_OR_PASSWORD` → lower-case words).
pub fn error_message(code: &str) -> String {
  if code == "too_many_attempts" {
    return "too many attempts. Wait 10 seconds and try again.".to_owned();
  }
  // Anyone can craft a link with an `error`; only show what looks like a code.
  if code.len() > 60 || !code.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_') {
    return "that didn't work. Try again.".to_owned();
  }
  code.replace('_', " ").to_lowercase()
}

// ---------------------------------------------------------------------------
// Identifier prefill after a failed password sign-in
// ---------------------------------------------------------------------------

const IDENTIFIER_COOKIE: &str = "sign_in_email";

#[derive(Serialize, Deserialize)]
struct IdentifierPrefill(String);

fn prefill_jar(cx: &Cx) -> impl Cookies + '_ {
  cookies(cx)
    .default_path("/")
    .default_http_only(true)
    .default_same_site(SameSite::Lax)
    .default_max_age(Duration::minutes(5))
}

/// The email/username typed into the last failed sign-in, to refill the form.
pub fn email_prefill(cx: &Cx) -> String {
  match cookie_store::<IdentifierPrefill, _>(prefill_jar(cx), IDENTIFIER_COOKIE).parse() {
    Ok(Some(store)) => store.read().0.clone(),
    _ => String::new(),
  }
}

// ---------------------------------------------------------------------------
// Form routes (relayed to the auth server)
// ---------------------------------------------------------------------------

/// Pass the auth server's `Set-Cookie` headers on to the browser.
fn relay_set_cookies(cx: &Cx, response: &reqwest::Response) {
  let out = response_headers(cx);
  for value in response.headers().get_all(SET_COOKIE) {
    if let Ok(value) = HeaderValue::from_bytes(value.as_bytes()) {
      out.append(SET_COOKIE, value);
    }
  }
}

#[derive(Deserialize)]
struct AuthError {
  code: Option<String>,
}

#[derive(Deserialize)]
pub struct SignInForm {
  /// Email address or username.
  email: String,
  password: String,
}

/// `POST /api/auth/sign-in` (form: `email` (email or username), `password`).
#[route(POST "/api/auth/sign-in")]
pub async fn sign_in(cx: &Cx, Form(form): Form<SignInForm>) -> Result<SeeOther> {
  let identifier = form.email.trim();
  let password = form.password.as_str();
  let (path, body) = if identifier.contains('@') {
    (
      "/api/auth/sign-in/email",
      json!({ "email": identifier, "password": password }),
    )
  } else {
    (
      "/api/auth/sign-in/username",
      json!({ "username": identifier, "password": password }),
    )
  };
  let result = state(cx)
    .http
    .post(auth_url(cx, path))
    .header(ORIGIN, public_origin(cx))
    .json(&body)
    .send()
    .await;

  let prefill = cookie_store::<IdentifierPrefill, _>(prefill_jar(cx), IDENTIFIER_COOKIE);
  let code = match result {
    Ok(response) if response.status().is_success() => {
      relay_set_cookies(cx, &response);
      prefill.remove();
      return Ok(see_other("/vault"));
    }
    // The auth server allows a few sign-in attempts per 10 s; its 429 has no `code`.
    Ok(response) if response.status() == http::StatusCode::TOO_MANY_REQUESTS => {
      "too_many_attempts".to_owned()
    }
    Ok(response) => response
      .json::<AuthError>()
      .await
      .ok()
      .and_then(|e| e.code)
      .unwrap_or_else(|| "invalid_credentials".to_owned()),
    Err(e) => {
      eprintln!("auth server sign-in failed: {e}");
      "auth_unavailable".to_owned()
    }
  };
  let typed: String = identifier.chars().take(320).collect();
  if let Err(e) = prefill.set(IdentifierPrefill(typed)).commit() {
    eprintln!("could not store sign-in identifier: {e}");
  }
  Ok(error_redirect(&code))
}

/// `POST /api/auth/sign-out`: end the session on the auth server and go to the landing page.
#[route(POST "/api/auth/sign-out")]
pub async fn sign_out(cx: &Cx) -> Result<SeeOther> {
  let mut request = state(cx)
    .http
    .post(auth_url(cx, "/api/auth/sign-out"))
    .header(ORIGIN, public_origin(cx))
    .json(&json!({}));
  if let Some(cookie) = request_cookie(cx) {
    request = request.header(COOKIE, cookie);
  }
  match request.send().await {
    Ok(response) => relay_set_cookies(cx, &response),
    Err(e) => eprintln!("auth server sign-out failed: {e}"),
  }
  Ok(see_other("/"))
}

/// Start `provider` sign-in on the auth server; it returns to `/vault` (on failure to
/// `/login?error=<code>`).
fn social_sign_in(cx: &Cx, provider: &str) -> SeeOther {
  let origin = public_origin(cx);
  let query = query(&[
    ("callbackURL", &format!("{origin}/vault")),
    ("errorCallbackURL", &format!("{origin}/login")),
  ]);
  see_other(auth_url(cx, &format!("/api/social/{provider}?{query}")))
}

/// `GET /api/auth/google`: Google sign-in via the auth server.
#[route(GET "/api/auth/google")]
pub async fn google(cx: &Cx) -> Result<SeeOther> {
  Ok(social_sign_in(cx, "google"))
}

/// `GET /api/auth/github`: GitHub sign-in via the auth server.
#[route(GET "/api/auth/github")]
pub async fn github(cx: &Cx) -> Result<SeeOther> {
  Ok(social_sign_in(cx, "github"))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn error_codes_read_as_text() {
    assert_eq!(error_message("invalid_credentials"), "invalid credentials");
    assert_eq!(
      error_message("INVALID_USERNAME_OR_PASSWORD"),
      "invalid username or password"
    );
    assert!(error_message("too_many_attempts").contains("Wait 10 seconds"));
    assert!(!error_message("call 555-0100 to unlock").contains("555"));
  }

  #[test]
  fn session_user_parses() {
    let raw = r#"{"session":{},"user":{"id":"u1","name":"A","email":"a@b.c","emailVerified":true,"role":"admin","banned":false,"image":null}}"#;
    let SessionPayload { user } = serde_json::from_str(raw).unwrap();
    assert_eq!(user.id, "u1");
    let none: Option<SessionPayload> = serde_json::from_str("null").unwrap();
    assert!(none.is_none());
  }
}
