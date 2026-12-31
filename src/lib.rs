//! secrets_manager: boxes of notes that only their passkey opens, one Topcoat app.
//!
//! - [`app`]: the module-routed pages (`/`, `/login`, `/vault`, `/vault/{box_id}`).
//! - [`features`]: server-side logic (auth, boxes, security headers, theme) and
//!   the `/api/*` routes.
//! - [`views`]: page bodies. [`components`]: shared markup.
//! - [`entities`] / [`utils`]: SeaORM models and infrastructure (DB, config).
//!
//! Encryption happens in the browser (`crates/vault-web`). Nothing in this crate
//! ever receives a passkey or decrypted text.

pub mod app;
pub mod components;
pub mod entities;
pub mod features;
pub mod state;
pub mod utils;
pub mod views;

pub use app::{AssetSource, init_state, router};
