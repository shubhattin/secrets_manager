//! A secret in a box. Both texts are encrypted in the browser
//! ([`vault_core::crypto`]); deleting the box deletes its items.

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
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
