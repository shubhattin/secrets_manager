//! `/vault`: every box, as a wall of doors. `/vault/{box_id}`: one box, still
//! encrypted; `crates/vault-web` opens it. Signed-out visitors go to `/login`.

use topcoat::{
  Result,
  context::Cx,
  router::{
    error::{not_found, redirect},
    page, query_params,
  },
  view::{View, view},
};

use crate::features::auth::{User, current_user};
use crate::features::boxes::{box_id, items_of, list};
use crate::views::vault::{box_page, wall_page};

#[query_params]
pub struct VaultQuery {
  /// Why a box form was refused: `name` or `confirm`.
  error: Option<String>,
}

async fn user_or_login(cx: &Cx) -> Result<&User> {
  match current_user(cx).await?.as_ref() {
    Some(user) => Ok(user),
    None => Err(redirect("/login").into()),
  }
}

fn form_error(cx: &Cx) -> Option<&'static str> {
  let code = query_params::<VaultQuery>(cx).ok()?.error.as_deref()?;
  match code {
    "name" => Some("A box name needs 1 to 60 characters."),
    "confirm" => Some("The name didn't match, so the box was not deleted."),
    _ => None,
  }
}

#[page]
pub async fn wall(cx: &Cx) -> Result<impl View> {
  let user = user_or_login(cx).await?;
  let boxes = list(cx, &user.id).await?;
  let error = form_error(cx);
  Ok(view! { wall_page(user: user, boxes: &boxes, error: error) })
}

#[page("./{box_id}")]
pub async fn open_box(cx: &Cx) -> Result<impl View> {
  let user = user_or_login(cx).await?;
  let id = *box_id(cx)?;
  let boxes = list(cx, &user.id).await?;
  // `list` only returns the user's own boxes.
  if !boxes.iter().any(|b| b.id == id) {
    return Err(not_found().into());
  }
  let items = items_of(cx, id).await?;
  let error = form_error(cx);
  Ok(view! { box_page(user: user, boxes: &boxes, id: id, items: &items, error: error) })
}
