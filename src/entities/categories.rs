//! A box. `description` is its name, in plain text.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "categories")]
pub struct Model {
  #[sea_orm(primary_key)]
  pub id: i32,
  /// Auth-server user id of the owner.
  #[sea_orm(column_type = "Text")]
  pub user_id: String,
  #[sea_orm(column_type = "Text")]
  pub description: String,
  /// The format of all its items: 1 or 2 ([`vault_core::crypto`]). Never goes down.
  pub crypto_version: i16,
  /// [`vault_core::crypto::v2::KeyEnvelope`]. `None` in version 1, and in a version 2
  /// box without items: the first item brings it.
  #[sea_orm(column_type = "Text", nullable)]
  pub key_envelope: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
