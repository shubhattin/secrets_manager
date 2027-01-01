//! Boxes (`categories`) and their encrypted items (`items`).
//!
//! Forms (they work without the browser code, which submits them in place):
//! - `POST /api/boxes`, `/api/boxes/{box_id}/rename`, `/api/boxes/{box_id}/delete`
//!
//! JSON ([`vault_core::api`]), called by `crates/vault-web`:
//! - `POST /api/boxes/{box_id}/items`, `…/items/{item_id}`, `…/items/{item_id}/delete`
//! - `POST /api/boxes/{box_id}/rekey`
//! - `GET /api/boxes/{box_id}/export`: a box exactly as stored, for the export that the
//!   browser makes (the zip is built there, because only there can boxes be opened)
//!
//! Every query is limited to the signed-in user's boxes. Every write to an item locks
//! its box first, and then does what [`rules`] says.

pub mod rules;
#[cfg(test)]
mod tests;

use std::collections::HashMap;

use chrono::Utc;
use sea_orm::{
  AccessMode, ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseTransaction, DbErr,
  EntityTrait, IsolationLevel, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Select,
  TransactionTrait, prelude::DateTimeWithTimeZone,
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
  AddItem, BoxStamp, DeleteItem, EditItem, ExportedBox, Item, Refusal, Rekey, ReplaceItem, Reply,
  Sealed,
};
use vault_core::text::clean_box_name;

use crate::entities::{categories, items};
use crate::features::auth::require_user;
use crate::state::AppState;
use crate::utils::db::DbPool;
use rules::{Action, Add, Change, Current, Replace};

path_param!(pub box_id: i32 else not_found);
path_param!(pub item_id: i32 else not_found);

/// Vercel functions take request bodies up to 4.5 MB.
const MAX_BODY: usize = 4 * 1024 * 1024;

fn db(cx: &Cx) -> &DbPool {
  &context::<AppState>(cx).db
}

fn now_utc() -> DateTimeWithTimeZone {
  Utc::now().fixed_offset()
}

fn ts_ms(dt: Option<DateTimeWithTimeZone>) -> Option<i64> {
  dt.map(|t| t.timestamp_millis())
}

fn item_of(row: items::Model) -> Item {
  Item {
    id: row.id,
    sealed: Sealed {
      item_uid: row.item_uid,
      payload: row.payload,
    },
    created_at: ts_ms(row.created_at),
    updated_at: ts_ms(row.updated_at),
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
  pub created_at: Option<i64>,
  pub updated_at: Option<i64>,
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
        created_at: ts_ms(b.created_at),
        updated_at: ts_ms(b.updated_at),
      })
      .collect(),
  )
}

/// A box as the browser gets it: still encrypted, items oldest first.
pub struct BoxContents {
  pub key_envelope: Option<String>,
  pub created_at: Option<i64>,
  pub updated_at: Option<i64>,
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
    key_envelope: row.key_envelope,
    created_at: ts_ms(row.created_at),
    updated_at: ts_ms(row.updated_at),
    items: items.into_iter().map(item_of).collect(),
  }))
}

/// A box exactly as stored, envelope and items read at the same moment.
pub async fn export(db: &DbPool, user_id: &str, box_id: i32) -> Reply<ExportedBox> {
  let txn = db
    .begin_with_config(
      Some(IsolationLevel::RepeatableRead),
      Some(AccessMode::ReadOnly),
    )
    .await
    .map_err(unavailable("begin"))?;
  let row = owned(user_id, box_id).one(&txn).await;
  let row = row.map_err(unavailable("load box"))?;
  let row = row.ok_or(Refusal::NoSuchBox)?;
  let items = items::Entity::find()
    .filter(items::Column::CategoryId.eq(box_id))
    .order_by_asc(items::Column::Id)
    .all(&txn)
    .await
    .map_err(unavailable("load items"))?;
  Ok(ExportedBox {
    id: row.id,
    name: row.description,
    key_envelope: row.key_envelope,
    created_at: ts_ms(row.created_at),
    updated_at: ts_ms(row.updated_at),
    items: items.into_iter().map(item_of).collect(),
  })
}

#[route(GET "/api/boxes/{box_id}/export")]
pub async fn export_box(cx: &Cx) -> Result<Json<Reply<ExportedBox>>> {
  let user = require_user(cx).await?;
  Ok(Json(export(db(cx), &user.id, *box_id(cx)?).await))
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
) -> Reply<(Current, Option<i64>)> {
  let row = owned(user_id, box_id).lock_exclusive().one(txn).await;
  let Some(row) = row.map_err(unavailable("lock box"))? else {
    return Err(Refusal::NoSuchBox);
  };
  let updated_at = ts_ms(row.updated_at);
  let rows = items::Entity::find()
    .filter(items::Column::CategoryId.eq(box_id))
    .all(txn)
    .await
    .map_err(unavailable("load items"))?;
  Ok((
    Current {
      key_envelope: row.key_envelope,
      items: rows.into_iter().map(item_of).collect(),
    },
    updated_at,
  ))
}

/// Touch a locked box's `updated_at`, optionally updating `key_envelope` as well.
async fn update_box(
  txn: &DatabaseTransaction,
  box_id: i32,
  envelope: Option<Option<String>>,
  at: DateTimeWithTimeZone,
) -> Reply<()> {
  let mut row = categories::ActiveModel {
    id: Set(box_id),
    updated_at: Set(Some(at)),
    ..Default::default()
  };
  if let Some(envelope) = envelope {
    row.key_envelope = Set(envelope);
  }
  row
    .update(txn)
    .await
    .map(|_| ())
    .map_err(unavailable("update box"))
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
  let now = now_utc();
  let row = categories::ActiveModel {
    user_id: Set(user.id.clone()),
    description: Set(name),
    created_at: Set(Some(now)),
    updated_at: Set(Some(now)),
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
  let now = now_utc();
  categories::Entity::update_many()
    .col_expr(categories::Column::Description, name.into())
    .col_expr(categories::Column::UpdatedAt, Some(now).into())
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

/// Names from earlier versions may hold doubled or trailing spaces nobody can see.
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
  let (current, _) = lock_items(&txn, user_id, box_id).await?;
  let (sealed, envelope) = match rules::add(&current, request)? {
    Add::Present(item) => return Ok(item),
    Add::Insert { sealed, envelope } => (sealed, envelope),
  };
  let now = now_utc();
  let env_update = envelope.map(Some);
  update_box(&txn, box_id, env_update, now).await?;
  let row = items::ActiveModel {
    category_id: Set(box_id),
    item_uid: Set(sealed.item_uid),
    payload: Set(sealed.payload),
    created_at: Set(Some(now)),
    updated_at: Set(Some(now)),
    ..Default::default()
  };
  let row = row.insert(&txn).await.map_err(unavailable("add item"))?;
  txn.commit().await.map_err(unavailable("commit"))?;
  Ok(item_of(row))
}

#[route(POST "/api/boxes/{box_id}/items/{item_id}", with(BodyLimit::max(MAX_BODY)))]
pub async fn edit_item(cx: &Cx, Json(edit): Json<EditItem>) -> Result<Json<Reply<Item>>> {
  let user = require_user(cx).await?;
  let change = Change {
    id: *item_id(cx)?,
    base: edit.base,
    expected_envelope_rev: edit.expected_envelope_rev,
    to: Some(edit.sealed),
  };
  Ok(Json(
    apply_edit(db(cx), &user.id, *box_id(cx)?, change).await,
  ))
}

pub async fn apply_edit(db: &DbPool, user_id: &str, box_id: i32, change: Change) -> Reply<Item> {
  let id = change.id;
  let txn = db.begin().await.map_err(unavailable("begin"))?;
  let (current, _) = lock_items(&txn, user_id, box_id).await?;
  let sealed = match rules::change(&current, change)? {
    Action::Nothing(item) => return Ok(item),
    Action::Write(sealed) => sealed,
    Action::Delete { .. } => return Err(Refusal::Malformed),
  };
  let now = now_utc();
  let row = items::ActiveModel {
    id: Set(id),
    item_uid: Set(sealed.item_uid),
    payload: Set(sealed.payload),
    updated_at: Set(Some(now)),
    ..Default::default()
  };
  let row = row.update(&txn).await.map_err(unavailable("write item"))?;
  update_box(&txn, box_id, None, now).await?;
  txn.commit().await.map_err(unavailable("commit"))?;
  Ok(item_of(row))
}

#[route(POST "/api/boxes/{box_id}/items/{item_id}/delete")]
pub async fn delete_item(
  cx: &Cx,
  Json(request): Json<DeleteItem>,
) -> Result<Json<Reply<BoxStamp>>> {
  let user = require_user(cx).await?;
  let change = Change {
    id: *item_id(cx)?,
    base: request.base,
    expected_envelope_rev: request.expected_envelope_rev,
    to: None,
  };
  Ok(Json(
    apply_delete(db(cx), &user.id, *box_id(cx)?, change).await,
  ))
}

pub async fn apply_delete(
  db: &DbPool,
  user_id: &str,
  box_id: i32,
  change: Change,
) -> Reply<BoxStamp> {
  let id = change.id;
  let txn = db.begin().await.map_err(unavailable("begin"))?;
  let (current, box_updated) = lock_items(&txn, user_id, box_id).await?;
  let clear_envelope = match rules::change(&current, change)? {
    Action::Nothing(_) => {
      return Ok(BoxStamp {
        updated_at: box_updated.unwrap_or_else(|| now_utc().timestamp_millis()),
      });
    }
    Action::Delete { clear_envelope } => clear_envelope,
    Action::Write(_) => return Err(Refusal::Malformed),
  };
  items::Entity::delete_by_id(id)
    .exec(&txn)
    .await
    .map_err(unavailable("delete item"))?;
  let now = now_utc();
  let env_update = clear_envelope.then_some(None);
  update_box(&txn, box_id, env_update, now).await?;
  txn.commit().await.map_err(unavailable("commit"))?;
  Ok(BoxStamp {
    updated_at: now.timestamp_millis(),
  })
}

#[route(POST "/api/boxes/{box_id}/rekey", with(BodyLimit::max(MAX_BODY)))]
pub async fn rekey(cx: &Cx, Json(request): Json<Rekey>) -> Result<Json<Reply<BoxStamp>>> {
  let user = require_user(cx).await?;
  let id = *box_id(cx)?;
  Ok(Json(
    replace(
      db(cx),
      &user.id,
      id,
      &request.expected_envelope_rev,
      &request.key_envelope,
      request.items,
    )
    .await,
  ))
}

/// Replace a box's envelope and the contents of every item in it: all, or nothing.
/// Individual items keep their `created_at` and `updated_at` timestamps; only the
/// box's `updated_at` advances.
pub async fn replace(
  db: &DbPool,
  user_id: &str,
  box_id: i32,
  expected_envelope_rev: &str,
  key_envelope: &str,
  items: Vec<ReplaceItem>,
) -> Reply<BoxStamp> {
  let txn = db.begin().await.map_err(unavailable("begin"))?;
  let (current, box_updated) = lock_items(&txn, user_id, box_id).await?;
  let envelope = match rules::replace_all(&current, expected_envelope_rev, key_envelope, &items)? {
    Replace::Nothing => {
      return Ok(BoxStamp {
        updated_at: box_updated.unwrap_or_else(|| now_utc().timestamp_millis()),
      });
    }
    Replace::All { envelope } => envelope,
  };
  let now = now_utc();
  update_box(&txn, box_id, Some(Some(envelope)), now).await?;
  for item in items {
    let row = items::ActiveModel {
      id: Set(item.id),
      item_uid: Set(item.sealed.item_uid),
      payload: Set(item.sealed.payload),
      ..Default::default()
    };
    row.update(&txn).await.map_err(unavailable("write item"))?;
  }
  txn.commit().await.map_err(unavailable("commit"))?;
  Ok(BoxStamp {
    updated_at: now.timestamp_millis(),
  })
}
