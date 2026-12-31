//! `/login`: sign-in. Signed-in users go straight to `/vault`.

use topcoat::{
  Result,
  context::Cx,
  router::{error::redirect, page, query_params},
  view::{View, view},
};

use crate::features::auth::{current_user, email_prefill, error_message};
use crate::views::login::sign_in;

#[query_params]
pub struct LoginQuery {
  /// Sign-in error code from `/api/auth/*` redirects.
  error: Option<String>,
}

#[page]
pub async fn login(cx: &Cx) -> Result<impl View> {
  if current_user(cx).await?.is_some() {
    return Err(redirect("/vault").into());
  }
  let error = match query_params::<LoginQuery>(cx) {
    Ok(q) => q.error.as_deref().map(error_message),
    Err(_) => None,
  };
  let email = email_prefill(cx);
  Ok(view! { sign_in(error: error.as_deref(), email: &email) })
}
