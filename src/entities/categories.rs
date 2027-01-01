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
  /// [`vault_core::crypto::v2::KeyEnvelope`]. `None` in an empty box: the first
  /// item brings it, deleting the last one clears it.
  #[sea_orm(column_type = "Text", nullable)]
  pub key_envelope: Option<String>,
  /// `None` for boxes created before timestamps were tracked.
  pub created_at: Option<DateTimeWithTimeZone>,
  /// `None` for boxes untouched since before timestamps were tracked.
  pub updated_at: Option<DateTimeWithTimeZone>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
