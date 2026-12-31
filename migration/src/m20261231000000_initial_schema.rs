//! Initial schema: exactly the tables the SvelteKit app had (its Drizzle
//! migrations are void).
//!
//! Every statement is idempotent (`IF NOT EXISTS`), so running it against a
//! database created by the old app only records it in `seaql_migrations`; the
//! tables and their rows are not touched.
//!
//! Users live on the shared auth server, so `user_id` holds its id with no
//! foreign key.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP: &str = r#"
CREATE TABLE IF NOT EXISTS public.categories (
  id serial CONSTRAINT categories_pkey PRIMARY KEY,
  user_id text NOT NULL,
  description text NOT NULL
);

CREATE TABLE IF NOT EXISTS public.items (
  id serial CONSTRAINT items_pkey PRIMARY KEY,
  category_id integer NOT NULL
    CONSTRAINT items_category_id_categories_id_fk
    REFERENCES public.categories (id) ON DELETE CASCADE,
  description_encrypted text NOT NULL,
  text_encrypted text DEFAULT '' NOT NULL
);
"#;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
  async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
    manager.get_connection().execute_unprepared(UP).await?;
    Ok(())
  }

  /// Refuses: undoing the first migration would drop every secret, and nothing
  /// could bring them back.
  async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
    Err(DbErr::Migration(
      "refusing to drop `categories` and `items`: they hold the secrets".to_owned(),
    ))
  }
}
