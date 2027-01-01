pub use sea_orm_migration::prelude::*;

mod m20261231000000_initial_schema;
mod m20270101000000_vault_v2_crypto;
mod m20270101010000_drop_v1_and_add_timestamps;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
  fn migrations() -> Vec<Box<dyn MigrationTrait>> {
    vec![
      Box::new(m20261231000000_initial_schema::Migration),
      Box::new(m20270101000000_vault_v2_crypto::Migration),
      Box::new(m20270101010000_drop_v1_and_add_timestamps::Migration),
    ]
  }
}
