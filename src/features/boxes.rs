//! Boxes (`categories`) and their encrypted items (`items`).
//!
//! Forms (they work without the browser code, which submits them in place):
//! - `POST /api/boxes`, `/api/boxes/{box_id}/rename`, `/api/boxes/{box_id}/delete`
//!
//! JSON ([`vault_core::api`]), called by `crates/vault-web`:
//! - `POST /api/boxes/{box_id}/items`, `…/items/{item_id}`, `…/items/{item_id}/delete`
//! - `POST /api/boxes/{box_id}/rekey`
//!
//! Every query is limited to the signed-in user's boxes. Every write to an item
//! names the revision it is based on, and is refused if the row has moved on.

use std::collections::HashMap;

use sea_orm::{
  ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseTransaction, DbErr, EntityTrait,
  PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Select, TransactionTrait,
};
use serde::Deserialize;
use topcoat::{
  Result,
  context::{Cx, context},
  router::{
    BodyLimit,
    content::{Form, Json},
    error::{SeeOther, internal_server_error, see_other},
    path_param, route,
  },
};
use vault_core::api::{AddItem, DeleteItem, EditItem, Item, Refusal, Rekey, Reply, Sealed};
use vault_core::text::clean_box_name;

use crate::entities::{categories, items};
use crate::features::auth::require_user;
use crate::state::AppState;
use crate::utils::db::DbPool;

path_param!(pub box_id: i32 else not_found);
path_param!(pub item_id: i32 else not_found);

/// Vercel functions take request bodies up to 4.5 MB.
const MAX_BODY: usize = 4 * 1024 * 1024;

fn db(cx: &Cx) -> &DbPool {
  &context::<AppState>(cx).db
}

fn sealed(row: items::Model) -> Item {
  Item {
    id: row.id,
    sealed: Sealed {
      description_encrypted: row.description_encrypted,
      text_encrypted: row.text_encrypted,
    },
  }
}

/// Logs a failed query; the browser only learns that it failed.
fn unavailable(action: &'static str) -> impl Fn(DbErr) -> Refusal {
  move |e| {
    eprintln!("{action} failed: {e}");
    Refusal::Unavailable
  }
}

/// The same for pages, as a 500.
fn page_error(action: &'static str) -> impl Fn(DbErr) -> topcoat::Error {
  move |e| {
    eprintln!("{action} failed: {e}");
    internal_server_error(e).into()
  }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// A box as listed on `/vault`.
pub struct BoxSummary {
  pub id: i32,
  pub name: String,
  pub items: u64,
}

/// The user's boxes by name, with how many items each holds.
pub async fn list(cx: &Cx, user_id: &str) -> Result<Vec<BoxSummary>> {
  let boxes = categories::Entity::find()
    .filter(categories::Column::UserId.eq(user_id))
    .order_by_asc(categories::Column::Description)
    .order_by_asc(categories::Column::Id)
    .all(db(cx))
    .await
    .map_err(page_error("list boxes"))?;
  let counts: Vec<(i32, i64)> = items::Entity::find()
    .select_only()
    .column(items::Column::CategoryId)
    .column_as(items::Column::Id.count(), "count")
    .filter(items::Column::CategoryId.is_in(boxes.iter().map(|b| b.id)))
    .group_by(items::Column::CategoryId)
    .into_tuple()
    .all(db(cx))
    .await
    .map_err(page_error("count items"))?;
  let counts: HashMap<i32, i64> = counts.into_iter().collect();
  Ok(
    boxes
      .into_iter()
      .map(|b| BoxSummary {
        items: counts
          .get(&b.id)
          .map_or(0, |n| u64::try_from(*n).unwrap_or(0)),
        id: b.id,
        name: b.description,
      })
      .collect(),
  )
}

/// The encrypted items of a box, oldest first. The caller has checked who owns it.
pub async fn items_of(cx: &Cx, box_id: i32) -> Result<Vec<Item>> {
  let rows = items::Entity::find()
    .filter(items::Column::CategoryId.eq(box_id))
    .order_by_asc(items::Column::Id)
    .all(db(cx))
    .await
    .map_err(page_error("load items"))?;
  Ok(rows.into_iter().map(sealed).collect())
}

/// The box, if it is this user's.
fn owned(user_id: &str, box_id: i32) -> Select<categories::Entity> {
  categories::Entity::find_by_id(box_id).filter(categories::Column::UserId.eq(user_id))
}

/// Lock a box and load its items. Writes to a box wait for each other this way,
/// so its passkey can't change halfway through one.
async fn lock_items(
  txn: &DatabaseTransaction,
  user_id: &str,
  box_id: i32,
) -> std::result::Result<Vec<Item>, Refusal> {
  let row = owned(user_id, box_id).lock_exclusive().one(txn).await;
  if row.map_err(unavailable("lock box"))?.is_none() {
    return Err(Refusal::NoSuchBox);
  }
  let rows = items::Entity::find()
    .filter(items::Column::CategoryId.eq(box_id))
    .all(txn)
    .await
    .map_err(unavailable("load items"))?;
  Ok(rows.into_iter().map(sealed).collect())
}

// ---------------------------------------------------------------------------
// Box forms
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct NameForm {
  name: String,
}

#[route(POST "/api/boxes")]
pub async fn create(cx: &Cx, Form(form): Form<NameForm>) -> Result<SeeOther> {
  let user = require_user(cx).await?;
  let Some(name) = clean_box_name(&form.name) else {
    return Ok(see_other("/vault?error=name"));
  };
  let row = categories::ActiveModel {
    user_id: Set(user.id.clone()),
    description: Set(name),
    ..Default::default()
  };
  let row = row.insert(db(cx)).await.map_err(page_error("create box"))?;
  Ok(see_other(format!("/vault/{}", row.id)))
}

#[route(POST "/api/boxes/{box_id}/rename")]
pub async fn rename(cx: &Cx, Form(form): Form<NameForm>) -> Result<SeeOther> {
  let user = require_user(cx).await?;
  let id = *box_id(cx)?;
  let Some(name) = clean_box_name(&form.name) else {
    return Ok(see_other(format!("/vault/{id}?error=name")));
  };
  categories::Entity::update_many()
    .col_expr(categories::Column::Description, name.into())
    .filter(categories::Column::Id.eq(id))
    .filter(categories::Column::UserId.eq(&user.id))
    .exec(db(cx))
    .await
    .map_err(page_error("rename box"))?;
  Ok(see_other(format!("/vault/{id}")))
}

#[derive(Deserialize)]
pub struct DeleteForm {
  /// The box's name, typed by the user. Not needed for an empty box.
  #[serde(default)]
  confirm: String,
}

#[route(POST "/api/boxes/{box_id}/delete")]
pub async fn delete(cx: &Cx, Form(form): Form<DeleteForm>) -> Result<SeeOther> {
  let user = require_user(cx).await?;
  let id = *box_id(cx)?;
  let txn = db(cx).begin().await.map_err(page_error("begin"))?;
  // Locked, so that an item added right now can't be deleted unconfirmed.
  let Some(row) = owned(&user.id, id)
    .lock_exclusive()
    .one(&txn)
    .await
    .map_err(page_error("load box"))?
  else {
    return Ok(see_other("/vault"));
  };
  let count = items::Entity::find()
    .filter(items::Column::CategoryId.eq(id))
    .count(&txn)
    .await
    .map_err(page_error("count items"))?;
  if count > 0 && !same_name(&form.confirm, &row.description) {
    return Ok(see_other(format!("/vault/{id}?error=confirm")));
  }
  categories::Entity::delete_by_id(id)
    .exec(&txn)
    .await
    .map_err(page_error("delete box"))?;
  txn.commit().await.map_err(page_error("commit"))?;
  Ok(see_other("/vault"))
}

/// Names from the old app may hold doubled or trailing spaces nobody can see.
fn same_name(typed: &str, name: &str) -> bool {
  typed.split_whitespace().eq(name.split_whitespace())
}

// ---------------------------------------------------------------------------
// Items
// ---------------------------------------------------------------------------

#[route(POST "/api/boxes/{box_id}/items", with(BodyLimit::max(MAX_BODY)))]
pub async fn add_item(cx: &Cx, Json(new): Json<AddItem>) -> Result<Json<Reply<Item>>> {
  let user = require_user(cx).await?;
  let id = *box_id(cx)?;
  Ok(Json(insert(db(cx), &user.id, id, new).await))
}

async fn insert(db: &DbPool, user_id: &str, box_id: i32, request: AddItem) -> Reply<Item> {
  let new = request.sealed;
  if !new.is_well_formed() {
    return Err(Refusal::Malformed);
  }
  let txn = db.begin().await.map_err(unavailable("begin"))?;
  let current = lock_items(&txn, user_id, box_id).await?;
  // The same ciphertext again is a retry whose first answer got lost.
  if let Some(item) = current.iter().find(|item| item.sealed == new) {
    return Ok(item.clone());
  }
  let known: HashMap<i32, String> = request.known.into_iter().collect();
  let up_to_date = |item: &Item| known.get(&item.id) == Some(&item.sealed.revision());
  if !current.is_empty() && !current.iter().any(up_to_date) {
    return Err(Refusal::Changed);
  }
  let row = items::ActiveModel {
    category_id: Set(box_id),
    description_encrypted: Set(new.description_encrypted),
    text_encrypted: Set(new.text_encrypted),
    ..Default::default()
  };
  let row = row.insert(&txn).await.map_err(unavailable("add item"))?;
  txn.commit().await.map_err(unavailable("commit"))?;
  Ok(sealed(row))
}

#[route(POST "/api/boxes/{box_id}/items/{item_id}", with(BodyLimit::max(MAX_BODY)))]
pub async fn edit_item(cx: &Cx, Json(edit): Json<EditItem>) -> Result<Json<Reply<()>>> {
  let user = require_user(cx).await?;
  let change = Change {
    id: *item_id(cx)?,
    base: edit.base,
    to: Some(edit.sealed),
  };
  Ok(Json(
    apply(db(cx), &user.id, *box_id(cx)?, vec![change], Scope::Some).await,
  ))
}

#[route(POST "/api/boxes/{box_id}/items/{item_id}/delete")]
pub async fn delete_item(cx: &Cx, Json(request): Json<DeleteItem>) -> Result<Json<Reply<()>>> {
  let user = require_user(cx).await?;
  let change = Change {
    id: *item_id(cx)?,
    base: request.base,
    to: None,
  };
  Ok(Json(
    apply(db(cx), &user.id, *box_id(cx)?, vec![change], Scope::Some).await,
  ))
}

#[route(POST "/api/boxes/{box_id}/rekey", with(BodyLimit::max(MAX_BODY)))]
pub async fn rekey(cx: &Cx, Json(request): Json<Rekey>) -> Result<Json<Reply<()>>> {
  let user = require_user(cx).await?;
  let changes = request
    .items
    .into_iter()
    .map(|item| Change {
      id: item.id,
      base: item.base,
      to: Some(item.sealed),
    })
    .collect();
  Ok(Json(
    apply(db(cx), &user.id, *box_id(cx)?, changes, Scope::All).await,
  ))
}

/// New contents for an item, or its removal (`to: None`).
pub struct Change {
  pub id: i32,
  /// [`Sealed::revision`] the change is based on.
  pub base: String,
  pub to: Option<Sealed>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scope {
  /// Any items of the box.
  Some,
  /// Exactly the items of the box: one missing would be left with the old passkey.
  All,
}

/// Apply `changes` to a box's items: all of them, or none.
pub async fn apply(
  db: &DbPool,
  user_id: &str,
  box_id: i32,
  changes: Vec<Change>,
  scope: Scope,
) -> Reply<()> {
  if !changes
    .iter()
    .all(|c| c.to.as_ref().is_none_or(Sealed::is_well_formed))
  {
    return Err(Refusal::Malformed);
  }
  // Dropping `txn` on any early return rolls it back.
  let txn = db.begin().await.map_err(unavailable("begin"))?;
  let rows = lock_items(&txn, user_id, box_id).await?;
  let count = rows.len();
  // `remove` below also refuses the same item twice.
  let mut current: HashMap<i32, String> = rows
    .into_iter()
    .map(|item| (item.id, item.sealed.revision()))
    .collect();
  if scope == Scope::All && changes.len() != count {
    return Err(Refusal::Changed);
  }
  for change in changes {
    let found = current.remove(&change.id);
    // Already there: a retry whose first answer got lost.
    if change.to.is_some() && found == change.to.as_ref().map(Sealed::revision) {
      continue;
    }
    if found.as_ref() != Some(&change.base) {
      return Err(Refusal::Changed);
    }
    let written = match change.to {
      Some(new) => {
        let row = items::ActiveModel {
          id: Set(change.id),
          description_encrypted: Set(new.description_encrypted),
          text_encrypted: Set(new.text_encrypted),
          ..Default::default()
        };
        row.update(&txn).await.map(|_| ())
      }
      None => items::Entity::delete_by_id(change.id)
        .exec(&txn)
        .await
        .map(|_| ()),
    };
    written.map_err(unavailable("write item"))?;
  }
  txn.commit().await.map_err(unavailable("commit"))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn names_are_confirmed_regardless_of_spacing() {
    assert!(same_name("Work mail", " Work  mail "));
    assert!(!same_name("work mail", "Work mail"));
    assert!(!same_name("", "Work mail"));
  }
}
