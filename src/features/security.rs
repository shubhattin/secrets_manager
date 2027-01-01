//! Response headers for every page and API answer.
//!
//! Decrypted secrets live in the page's memory, so the content security policy
//! allows only this app's own files: no inline or third-party scripts, styles or
//! fonts, and no requests to other origins.

use http::header::{self, HeaderName, HeaderValue};
use topcoat::{
  context::Cx,
  router::{Body, LayerFuture, Next, request::original_uri, response::response_headers},
};

const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
  worker-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; \
  manifest-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

/// Pathless layer (registered in `app::router`), so it also covers 404s.
pub fn headers<'a>(cx: &'a Cx, body: Body, next: Next<'a>) -> LayerFuture<'a> {
  Box::pin(async move {
    let out = response_headers(cx);
    let set = |name: HeaderName, value: &'static str| {
      out.append(name, HeaderValue::from_static(value));
    };
    // `topcoat dev` injects a live-reload script from its own port.
    if std::env::var_os("TOPCOAT_DEV_URL").is_none() {
      set(header::CONTENT_SECURITY_POLICY, CSP);
    }
    set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(header::REFERRER_POLICY, "same-origin");
    set(
      HeaderName::from_static("permissions-policy"),
      "camera=(), microphone=(), geolocation=(), clipboard-write=(self)",
    );
    set(
      HeaderName::from_static("cross-origin-opener-policy"),
      "same-origin",
    );
    let path = original_uri(cx).path();
    if !path.starts_with("/_topcoat/") {
      set(header::CACHE_CONTROL, "no-store");
    }
    next.run(cx, body).await
  })
}
