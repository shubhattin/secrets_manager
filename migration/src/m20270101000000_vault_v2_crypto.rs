//! Columns for the second encryption format (`vault_core::crypto::v2`).
//!
//! Only adds: existing rows stay as they are and count as version 1. Each box is
//! converted by the browser of its owner, the next time it is opened.
//!
//! In version 2 rows `description_encrypted` and `text_encrypted` are empty strings,
//! because both columns are `NOT NULL`.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP: &str = r#"
ALTER TABLE public.categories ADD COLUMN IF NOT EXISTS crypto_version smallint NOT NULL DEFAULT 1;
ALTER TABLE public.categories ADD COLUMN IF NOT EXISTS key_envelope text NULL;

ALTER TABLE public.items ADD COLUMN IF NOT EXISTS crypto_version smallint NOT NULL DEFAULT 1;
ALTER TABLE public.items ADD COLUMN IF NOT EXISTS item_uid text NULL;
ALTER TABLE public.items ADD COLUMN IF NOT EXISTS payload text NULL;

CREATE UNIQUE INDEX IF NOT EXISTS items_category_item_uid_idx
  ON public.items (category_id, item_uid) WHERE item_uid IS NOT NULL;
"#;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
  async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
    manager.get_connection().execute_unprepared(UP).await?;
    Ok(())
  }

  /// Refuses: the new columns hold the only copy of every item in a version 2 box.
  async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
    Err(DbErr::Migration(
      "refusing to drop `key_envelope` and `payload`: they hold the secrets of v2 boxes".to_owned(),
    ))
  }
}
