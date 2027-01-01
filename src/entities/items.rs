//! A secret in a box, encrypted in the browser ([`vault_core::crypto::v2`]);
//! deleting the box deletes its items.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "items")]
pub struct Model {
  #[sea_orm(primary_key)]
  pub id: i32,
  pub category_id: i32,
  /// Chosen by the browser; part of what `payload` is bound to.
  #[sea_orm(column_type = "Text")]
  pub item_uid: String,
  #[sea_orm(column_type = "Text")]
  pub payload: String,
  /// `None` for items created before timestamps were tracked.
  pub created_at: Option<DateTimeWithTimeZone>,
  /// `None` for items untouched since before timestamps were tracked.
  pub updated_at: Option<DateTimeWithTimeZone>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
