//! A secret in a box, encrypted in the browser ([`vault_core::crypto`]); deleting the
//! box deletes its items.
//!
//! Version 1 uses the two `*_encrypted` columns, version 2 uses `item_uid` and
//! `payload` and leaves the others empty.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "items")]
pub struct Model {
  #[sea_orm(primary_key)]
  pub id: i32,
  pub category_id: i32,
  #[sea_orm(column_type = "Text")]
  pub description_encrypted: String,
  #[sea_orm(column_type = "Text")]
  pub text_encrypted: String,
  /// The same as the box's.
  pub crypto_version: i16,
  /// Chosen by the browser; part of what `payload` is bound to.
  #[sea_orm(column_type = "Text", nullable)]
  pub item_uid: Option<String>,
  #[sea_orm(column_type = "Text", nullable)]
  pub payload: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
