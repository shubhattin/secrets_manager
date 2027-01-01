//! Retire legacy v1 columns and add `created_at` / `updated_at` timestamps.
//!
//! Guards against dropping v1 columns if any unmigrated row remains. Existing
//! rows keep `NULL` timestamps rather than backfilling synthetic dates; newly
//! inserted rows receive `now()` by default.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP: &str = r#"
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'categories'
      AND column_name = 'crypto_version'
  ) THEN
    IF EXISTS (SELECT 1 FROM public.categories WHERE crypto_version <> 2) THEN
      RAISE EXCEPTION 'refusing to drop legacy columns: unmigrated v1 categories exist';
    END IF;
  END IF;

  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'items'
      AND column_name = 'crypto_version'
  ) THEN
    IF EXISTS (SELECT 1 FROM public.items WHERE crypto_version <> 2) THEN
      RAISE EXCEPTION 'refusing to drop legacy columns: unmigrated v1 items exist';
    END IF;
  END IF;

  IF EXISTS (SELECT 1 FROM public.items WHERE item_uid IS NULL OR payload IS NULL) THEN
    RAISE EXCEPTION 'refusing to drop legacy columns: items with NULL item_uid or payload exist';
  END IF;
END $$;

ALTER TABLE public.items
  DROP COLUMN IF EXISTS description_encrypted,
  DROP COLUMN IF EXISTS text_encrypted,
  DROP COLUMN IF EXISTS crypto_version;

ALTER TABLE public.items
  ALTER COLUMN item_uid SET NOT NULL,
  ALTER COLUMN payload SET NOT NULL;

ALTER TABLE public.categories
  DROP COLUMN IF EXISTS crypto_version;

ALTER TABLE public.categories
  ADD COLUMN IF NOT EXISTS created_at timestamptz NULL,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NULL;

ALTER TABLE public.categories
  ALTER COLUMN created_at SET DEFAULT now(),
  ALTER COLUMN updated_at SET DEFAULT now();

ALTER TABLE public.items
  ADD COLUMN IF NOT EXISTS created_at timestamptz NULL,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NULL;

ALTER TABLE public.items
  ALTER COLUMN created_at SET DEFAULT now(),
  ALTER COLUMN updated_at SET DEFAULT now();
"#;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
  async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
    manager.get_connection().execute_unprepared(UP).await?;
    Ok(())
  }

  /// Refuses: recreating dropped v1 columns cannot restore anything, and
  /// dropping timestamp columns would erase history.
  async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
    Err(DbErr::Migration(
      "refusing to reverse v1 cleanup and timestamp migration".to_owned(),
    ))
  }
}
