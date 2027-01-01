//! Boxes (`categories`) and their encrypted items (`items`).
//!
//! Forms (they work without the browser code, which submits them in place):
//! - `POST /api/boxes`, `/api/boxes/{box_id}/rename`, `/api/boxes/{box_id}/delete`
//!
//! JSON ([`vault_core::api`]), called by `crates/vault-web`:
//! - `POST /api/boxes/{box_id}/items`, `…/items/{item_id}`, `…/items/{item_id}/delete`
//! - `POST /api/boxes/{box_id}/migrate`, `/api/boxes/{box_id}/rekey`
//!
//! Every query is limited to the signed-in user's boxes. Every write to an item locks
//! its box first, and then does what [`rules`] says.

pub mod rules;
#[cfg(test)]
mod tests;

use std::collections::HashMap;

use sea_orm::{
  AccessMode, ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseTransaction, DbErr,
  EntityTrait, IsolationLevel, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Select,
  TransactionTrait,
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
use vault_core::api::{
  AddItem, DeleteItem, EditItem, Item, Migrate, Refusal, Rekey, ReplaceItem, Reply, Sealed,
  SealedV1, SealedV2,
};
use vault_core::text::clean_box_name;

use crate::entities::{categories, items};
use crate::features::auth::require_user;
use crate::state::AppState;
use crate::utils::db::DbPool;
use rules::{Action, Add, Change, Current, Replace, V2, Why};

path_param!(pub box_id: i32 else not_found);
path_param!(pub item_id: i32 else not_found);

/// Vercel functions take request bodies up to 4.5 MB.
const MAX_BODY: usize = 4 * 1024 * 1024;

fn db(cx: &Cx) -> &DbPool {
  &context::<AppState>(cx).db
}

fn item_of(row: items::Model) -> Item {
  let sealed = match (row.item_uid, row.payload) {
    (Some(item_uid), Some(payload)) if row.crypto_version == V2 => {
      Sealed::V2(SealedV2 { item_uid, payload })
    }
    _ => Sealed::V1(SealedV1 {
      description_encrypted: row.description_encrypted,
      text_encrypted: row.text_encrypted,
    }),
  };
  Item { id: row.id, sealed }
}

/// The columns that hold an item's contents. The ones its format doesn't use are emptied.
fn columns_of(sealed: Sealed) -> items::ActiveModel {
  let (version, old, item_uid, payload) = match sealed {
    Sealed::V1(old) => (rules::V1, old, None, None),
    Sealed::V2(new) => {
      let unused = SealedV1 {
        description_encrypted: String::new(),
        text_encrypted: String::new(),
      };
      (V2, unused, Some(new.item_uid), Some(new.payload))
    }
  };
  items::ActiveModel {
    description_encrypted: Set(old.description_encrypted),
    text_encrypted: Set(old.text_encrypted),
    crypto_version: Set(version),
    item_uid: Set(item_uid),
    payload: Set(payload),
    ..Default::default()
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

/// A box as the browser gets it: still encrypted, items oldest first.
pub struct BoxContents {
  pub version: i16,
  pub key_envelope: Option<String>,
  pub items: Vec<Item>,
}

/// What's in a box, or `None` if this user has no such box.
pub async fn contents(cx: &Cx, user_id: &str, box_id: i32) -> Result<Option<BoxContents>> {
  // Both queries must see the same moment: an envelope doesn't fit the items from
  // before or after its time.
  let txn = db(cx)
    .begin_with_config(
      Some(IsolationLevel::RepeatableRead),
      Some(AccessMode::ReadOnly),
    )
    .await
    .map_err(page_error("begin"))?;
  let row = owned(user_id, box_id).one(&txn).await;
  let Some(row) = row.map_err(page_error("load box"))? else {
    return Ok(None);
  };
  let items = items::Entity::find()
    .filter(items::Column::CategoryId.eq(box_id))
    .order_by_asc(items::Column::Id)
    .all(&txn)
    .await
    .map_err(page_error("load items"))?;
  Ok(Some(BoxContents {
    version: row.crypto_version,
    key_envelope: row.key_envelope,
    items: items.into_iter().map(item_of).collect(),
  }))
}

/// The box, if it is this user's.
fn owned(user_id: &str, box_id: i32) -> Select<categories::Entity> {
  categories::Entity::find_by_id(box_id).filter(categories::Column::UserId.eq(user_id))
}

/// Lock a box and load its items. Writes to a box wait for each other this way,
/// so its passkey can't change halfway through one.
async fn lock_items(txn: &DatabaseTransaction, user_id: &str, box_id: i32) -> Reply<Current> {
  let row = owned(user_id, box_id).lock_exclusive().one(txn).await;
  let Some(row) = row.map_err(unavailable("lock box"))? else {
    return Err(Refusal::NoSuchBox);
  };
  let rows = items::Entity::find()
    .filter(items::Column::CategoryId.eq(box_id))
    .all(txn)
    .await
    .map_err(unavailable("load items"))?;
  Ok(Current {
    version: row.crypto_version,
    key_envelope: row.key_envelope,
    items: rows.into_iter().map(item_of).collect(),
  })
}

/// Give a locked box an envelope, which makes it a v2 box, or take it away.
async fn set_envelope(
  txn: &DatabaseTransaction,
  box_id: i32,
  envelope: Option<String>,
) -> Reply<()> {
  let row = categories::ActiveModel {
    id: Set(box_id),
    crypto_version: Set(V2),
    key_envelope: Set(envelope),
    ..Default::default()
  };
  let written = row.update(txn).await;
  written.map(|_| ()).map_err(unavailable("write envelope"))
}

async fn write_item(txn: &DatabaseTransaction, id: i32, sealed: Sealed) -> Reply<()> {
  let row = items::ActiveModel {
    id: Set(id),
    ..columns_of(sealed)
  };
  let written = row.update(txn).await;
  written.map(|_| ()).map_err(unavailable("write item"))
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
    // Its envelope comes with the first item.
    crypto_version: Set(V2),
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

pub async fn insert(db: &DbPool, user_id: &str, box_id: i32, request: AddItem) -> Reply<Item> {
  // Here and below, dropping `txn` on any early return rolls it back.
  let txn = db.begin().await.map_err(unavailable("begin"))?;
  let current = lock_items(&txn, user_id, box_id).await?;
  let (sealed, envelope) = match rules::add(&current, request)? {
    Add::Present(item) => return Ok(item),
    Add::Insert { sealed, envelope } => (sealed, envelope),
  };
  if envelope.is_some() {
    set_envelope(&txn, box_id, envelope).await?;
  }
  let row = items::ActiveModel {
    category_id: Set(box_id),
    ..columns_of(sealed)
  };
  let row = row.insert(&txn).await.map_err(unavailable("add item"))?;
  txn.commit().await.map_err(unavailable("commit"))?;
  Ok(item_of(row))
}

#[route(POST "/api/boxes/{box_id}/items/{item_id}", with(BodyLimit::max(MAX_BODY)))]
pub async fn edit_item(cx: &Cx, Json(edit): Json<EditItem>) -> Result<Json<Reply<()>>> {
  let user = require_user(cx).await?;
  let change = Change {
    id: *item_id(cx)?,
    base: edit.base,
    expected_envelope_rev: edit.expected_envelope_rev,
    to: Some(edit.sealed),
  };
  Ok(Json(apply(db(cx), &user.id, *box_id(cx)?, change).await))
}

#[route(POST "/api/boxes/{box_id}/items/{item_id}/delete")]
pub async fn delete_item(cx: &Cx, Json(request): Json<DeleteItem>) -> Result<Json<Reply<()>>> {
  let user = require_user(cx).await?;
  let change = Change {
    id: *item_id(cx)?,
    base: request.base,
    expected_envelope_rev: request.expected_envelope_rev,
    to: None,
  };
  Ok(Json(apply(db(cx), &user.id, *box_id(cx)?, change).await))
}

/// Edit or delete one item.
pub async fn apply(db: &DbPool, user_id: &str, box_id: i32, change: Change) -> Reply<()> {
  let id = change.id;
  let txn = db.begin().await.map_err(unavailable("begin"))?;
  let current = lock_items(&txn, user_id, box_id).await?;
  match rules::change(&current, change)? {
    Action::Nothing => return Ok(()),
    Action::Write(sealed) => write_item(&txn, id, sealed).await?,
    Action::Delete { clear_envelope } => {
      let deleted = items::Entity::delete_by_id(id).exec(&txn).await;
      deleted.map_err(unavailable("delete item"))?;
      if clear_envelope {
        set_envelope(&txn, box_id, None).await?;
      }
    }
  }
  txn.commit().await.map_err(unavailable("commit"))
}

#[route(POST "/api/boxes/{box_id}/migrate", with(BodyLimit::max(MAX_BODY)))]
pub async fn migrate(cx: &Cx, Json(request): Json<Migrate>) -> Result<Json<Reply<()>>> {
  let user = require_user(cx).await?;
  let id = *box_id(cx)?;
  let (envelope, items) = (request.key_envelope, request.items);
  Ok(Json(
    replace(db(cx), &user.id, id, Why::Migrate, &envelope, items).await,
  ))
}

#[route(POST "/api/boxes/{box_id}/rekey", with(BodyLimit::max(MAX_BODY)))]
pub async fn rekey(cx: &Cx, Json(request): Json<Rekey>) -> Result<Json<Reply<()>>> {
  let user = require_user(cx).await?;
  let id = *box_id(cx)?;
  let why = Why::Rekey {
    expected_envelope_rev: request.expected_envelope_rev,
  };
  let (envelope, items) = (request.key_envelope, request.items);
  Ok(Json(
    replace(db(cx), &user.id, id, why, &envelope, items).await,
  ))
}

/// Replace a box's envelope and the contents of every item in it: all, or nothing.
pub async fn replace(
  db: &DbPool,
  user_id: &str,
  box_id: i32,
  why: Why,
  key_envelope: &str,
  items: Vec<ReplaceItem>,
) -> Reply<()> {
  let txn = db.begin().await.map_err(unavailable("begin"))?;
  let current = lock_items(&txn, user_id, box_id).await?;
  let envelope = match rules::replace_all(&current, &why, key_envelope, &items)? {
    Replace::Nothing => return Ok(()),
    Replace::All { envelope } => envelope,
  };
  set_envelope(&txn, box_id, Some(envelope)).await?;
  for item in items {
    write_item(&txn, item.id, Sealed::V2(item.sealed)).await?;
  }
  txn.commit().await.map_err(unavailable("commit"))
}
