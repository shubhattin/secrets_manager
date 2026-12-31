//! What the server and the browser must agree on:
//!
//! - [`crypto`]: the encryption format of `items` (unchanged from the SvelteKit app).
//! - [`api`]: request and response types of `/api/boxes/*`.
//! - [`text`]: small text rules (box names, `label: value` lines, generated passwords).
//!
//! No I/O and no randomness of its own, so all of it runs under plain `cargo test`.

pub mod api;
pub mod crypto;
pub mod text;
