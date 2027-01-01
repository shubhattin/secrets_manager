//! Module-routed pages. `module_router!()` maps this module to `/`:
//!
//! - `/`: the landing page; signed-in users go straight to `/vault`
//! - `/login`: sign-in ([`login`])
//! - `/vault`: the wall of boxes; `/vault/{box_id}`: one box ([`vault`])
//!
//! The `/api/*` routes live in [`crate::features`] and are registered by `.discover()`.

pub mod login;
pub mod vault;

use std::path::PathBuf;
use std::sync::Arc;

use topcoat::{
  Result,
  asset::{Asset, AssetBundle, RouterBuilderAssetExt, asset},
  context::Cx,
  cookie::CookieLayer,
  font::{Font, fontsource::fontsource_font},
  icon::iconify::iconify_icon,
  router::{
    LayerFn, Path, Router, RouterBuilderDiscoverExt, Slot, StatusCode,
    error::{NotFoundError, redirect},
    layout, module_router, page,
  },
  tailwind,
  view::{View, attributes, error_boundary, view},
};

use crate::components::button::{ButtonSize, ButtonVariant, button_variants};
use crate::components::icon::icon;
use crate::features::auth::current_user;
use crate::features::security;
use crate::features::theme::theme;
use crate::state::AppState;
use crate::utils::config::EnvConfig;
use crate::views::landing::landing;

const INTER: Font = fontsource_font!(
    INTER,
    weight: [400, 500, 600],
    style: Normal,
    subset: Latin,
    host: Asset,
);
/// Geometric display type for headlines and vault titles.
const SPACE_GROTESK: Font = fontsource_font!(
    SPACE_GROTESK,
    weight: [500, 600, 700],
    style: Normal,
    subset: Latin,
    host: Asset,
);
/// What's in the boxes, plate numbers, and ciphertext.
const JETBRAINS_MONO: Font = fontsource_font!(
    JETBRAINS_MONO,
    weight: [400, 500],
    style: Normal,
    subset: Latin,
    host: Asset,
);

/// `crates/vault-web`, compiled by build.rs.
const VAULT_JS: Asset = asset!("{out_dir}/vault.js");
const VAULT_WASM: Asset = asset!(
    "{out_dir}/vault_bg.wasm",
    content_type: "application/wasm",
);
/// `crates/vault-kdf` and the worker it runs in. The page only names them;
/// `vault-web` starts one whenever a passkey is turned into a key.
const KDF_WORKER_JS: Asset = asset!("{out_dir}/kdf_worker.js");
const KDF_JS: Asset = asset!("{out_dir}/kdf.js");
const KDF_WASM: Asset = asset!("{out_dir}/kdf_bg.wasm", content_type: "application/wasm");
/// For browsers without SIMD; the worker picks.
const KDF_NOSIMD_JS: Asset = asset!("{out_dir}/kdf_nosimd.js");
const KDF_NOSIMD_WASM: Asset =
  asset!("{out_dir}/kdf_nosimd_bg.wasm", content_type: "application/wasm");

/// Where the Topcoat asset bundle (CSS, WebAssembly, fonts) lives at runtime.
pub enum AssetSource {
  /// `assets/` next to the executable (`topcoat dev`, `topcoat asset bundle`).
  NextToExecutable,
  /// A bundle directory, resolved against the executable's directory first and
  /// then the working directory (Vercel ships it via `includeFiles`).
  Directory(&'static str),
}

impl AssetSource {
  fn load(self) -> AssetBundle {
    match self {
      Self::NextToExecutable => AssetBundle::load().expect("asset bundle next to the executable"),
      Self::Directory(dir) => {
        let exe_dir = std::env::current_exe()
          .ok()
          .and_then(|p| p.parent().map(|p| p.join(dir)));
        for candidate in exe_dir.into_iter().chain([PathBuf::from(dir)]) {
          if candidate.join("manifest.toml").is_file() {
            return AssetBundle::load_dir(&candidate).expect("load asset bundle");
          }
        }
        panic!("asset bundle `{dir}` not found (run build.sh / topcoat asset bundle)");
      }
    }
  }
}

/// Load env, validate config and connect to Postgres.
pub async fn init_state() -> std::result::Result<AppState, String> {
  let _ = dotenvy::dotenv();
  let _ = dotenvy::from_filename(".env.local");

  let config = EnvConfig::from_env()?;
  let database_url = std::env::var("PG_DATABASE_URL")
    .map_err(|_| "PG_DATABASE_URL must be set: missing environment variable".to_owned())?;
  let db = crate::utils::db::connect(&database_url)
    .await
    .map_err(|e| format!("failed to connect to database: {e}"))?;

  Ok(AppState {
    db,
    config: Arc::new(config),
    http: reqwest::Client::new(),
  })
}

/// The application router.
pub fn router(state: AppState, assets: AssetSource) -> Router {
  module_router!()
    .discover()
    .with(state)
    .assets(assets.load())
    .layer(CookieLayer::new())
    .layer(LayerFn::new(None::<&Path>, security::headers))
    .build()
}

#[layout]
async fn root(cx: &Cx, slot: Slot<'_>) -> Result<impl View> {
  let theme = theme(cx);
  Ok(view! {
    <!DOCTYPE html>
    <html lang="en" class=(theme.html_class())>
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <meta name="robots" content="noindex">
            <meta
                name="description"
                content="Boxes for passwords and private notes, encrypted in your browser with a passkey only you know."
            >
            <title>"Secrets"</title>
            <link rel="icon" href="/favicon.ico" sizes="32x32">
            <link rel="icon" href="/favicon.svg" type="image/svg+xml">
            <link rel="apple-touch-icon" href="/img/apple-touch-icon.png">
            <link rel="manifest" href="/manifest.json">
            topcoat::font::link(font: INTER)
            topcoat::font::link(font: SPACE_GROTESK)
            topcoat::font::link(font: JETBRAINS_MONO, preload: false)
            <link rel="stylesheet" href=(tailwind::stylesheet!())>
            <meta name="vault-wasm" content=(VAULT_WASM)>
            <meta name="vault-kdf-worker" content=(KDF_WORKER_JS)>
            <meta name="vault-kdf-js" content=(KDF_JS)>
            <meta name="vault-kdf-wasm" content=(KDF_WASM)>
            <meta name="vault-kdf-js-nosimd" content=(KDF_NOSIMD_JS)>
            <meta name="vault-kdf-wasm-nosimd" content=(KDF_NOSIMD_WASM)>
            <link
                rel="preload"
                href=(VAULT_WASM)
                as="fetch"
                type="application/wasm"
                crossorigin=""
            >
            <script type="module" src=(VAULT_JS)></script>
            topcoat::dev::script()
        </head>
        <body class="min-h-svh antialiased">
            error_boundary(
                fallback: |error| {
                    if error.downcast_ref::<NotFoundError>().is_none() {
                        return Err(error);
                    }
                    Ok(
                        view! {
                            (StatusCode::NOT_FOUND)
                            missing_page()
                        },
                    )
                },
                (slot)
            )
            <div id="toast" role="status" aria-live="polite" hidden="">
                <span data-text=""></span>
            </div>
        </body>
    </html>
})
}

/// A box that doesn't exist, or isn't yours.
#[topcoat::view::component]
async fn missing_page(cx: &Cx) -> Result<impl View> {
  Ok(view! {
    <main
        id="main"
        class="mx-auto flex min-h-svh max-w-md flex-col items-start justify-center gap-4 px-5"
    >
        <h1 class="font-display text-3xl">"There's no box here"</h1>
        <p class="text-muted-foreground">
            "It may have been deleted, or it belongs to another account."
        </p>
        <a
            href="/vault"
            class=(button_variants(ButtonVariant::Primary, ButtonSize::Md))
        >
            icon(
                data: iconify_icon!("lucide:arrow-left"),
                attrs: attributes! { class="size-4" }
            )
            "All boxes"
        </a>
    </main>
})
}

/// `/`: the landing page.
#[page]
pub async fn home(cx: &Cx) -> Result<impl View> {
  // The page works without the auth server; only the redirect needs it.
  if let Ok(Some(_)) = current_user(cx).await {
    return Err(redirect("/vault").into());
  }
  Ok(view! { landing() })
}

#[cfg(test)]
mod tests {
  use std::path::Path;

  #[test]
  fn icons_exist() {
    let public = Path::new(env!("CARGO_MANIFEST_DIR")).join("public");
    for rel in ["favicon.ico", "favicon.svg", "img/apple-touch-icon.png"] {
      assert!(public.join(rel).is_file(), "missing icon: {rel}");
    }
    let manifest = std::fs::read_to_string(public.join("manifest.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    for icon in manifest["icons"].as_array().unwrap() {
      let src = icon["src"].as_str().unwrap().trim_start_matches('/');
      assert!(public.join(src).is_file(), "missing manifest icon: {src}");
    }
  }
}
