//! Local server. Run with `topcoat dev` (rebuilds, bundles assets, reloads), or
//! `topcoat asset bundle --bin main && cargo run --bin main`.
//!
//! Listens on `HOST`/`PORT` (default `127.0.0.1:5790`).

use secrets_manager::AssetSource;

#[tokio::main]
async fn main() {
  let state = match secrets_manager::init_state().await {
    Ok(state) => state,
    Err(e) => {
      eprintln!("startup failed: {e}");
      std::process::exit(1);
    }
  };
  if std::env::var_os("PORT").is_none() {
    // SAFETY: no other thread touches the environment before the server starts.
    unsafe { std::env::set_var("PORT", "5790") };
  }
  let router = secrets_manager::router(state, AssetSource::NextToExecutable);
  topcoat::start(router).await.unwrap();
}
