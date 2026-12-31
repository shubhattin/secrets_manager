# AGENTS.md

Notes for anyone (human or agent) changing this repo. The README covers what the
app is and how to run it; this file covers conventions and quirks. The sibling
projects `rent_record` and `links_tool` use the same stack and layout.

## Rules that protect existing data

- **The encryption format and the two tables must not change**
  (`crates/vault-core/src/crypto.rs`, `src/entities`). Existing rows can only be
  read this way, and nobody can re-encrypt them without their passkeys. A new
  format has to live next to the old one and be told apart on read.
- `crates/vault-core/tests/legacy.rs` checks against ciphertext written by the old
  app's own code. If it fails, the change is wrong, not the fixture.
- Passkeys are used exactly as typed: no trimming, no Unicode normalization.
- The migration is idempotent (`IF NOT EXISTS`); its `down` and `migrate fresh`
  refuse to run, because they would drop the secrets.
- Writes to items name the revision they are based on (`Sealed::revision`, the IVs)
  and are refused when the row has moved on. Changing a passkey replaces all items
  of a box in one transaction, or none. Adding an item names the items the tab
  knows, so a tab from before a passkey change can't add one under the old passkey.
- Every write locks its box row first (`lock_items`). Sending the same ciphertext
  again counts as a retry, not as a second write.
- `encrypt_checked` decrypts what it just encrypted before anything is sent.

## Rules that keep secrets in the browser

- **No passkey or decrypted text may reach the server**: not in requests, URLs,
  forms, logs or cookies, and not in browser storage either.
- Passkey inputs have no `name`, so a form can't submit them even if the
  WebAssembly fails to load.
- Decrypted text goes into the page as text nodes and input values, never as HTML,
  and only while it is shown. Not into attributes: `vault::filter_items` looks names
  up in `STATE`. `lock` must leave nothing readable behind, dialogs and toast
  included.
- Locking by itself keeps unsaved typing as encrypted drafts (`Draft`).
- Every `/api/boxes/*` route calls `require_user` and limits its queries to that
  user's boxes. Topcoat's `OriginPolicy` refuses cross-site posts.
- `features::security` sets a CSP without inline scripts or styles. That rules out
  `style="…"` in markup (use classes; `components::icon` replaces Topcoat's icon
  for this reason) and third-party fonts or scripts. `topcoat dev` runs without it.

## Browser code

- **No Topcoat runtime** (`$(…)`, signals, shards, procedures). It evaluates
  expressions with `new Function`, which needs `unsafe-eval`, and it posts signal
  values back to the server. Instead `crates/vault-web` is Rust compiled to
  WebAssembly.
- `build.rs` compiles it (own target directory `target/wasm`, profile `wasm`), runs
  wasm-bindgen as a library, and leaves `vault.js` + `vault_bg.wasm` in `OUT_DIR`,
  served as Topcoat assets. `wasm-bindgen` and `wasm-bindgen-cli-support` must have
  exactly the same version.
- All markup stays in `src/views`: `vault-web` copies `<template>`s and fills them.
  The two sides meet at ids and `data-*` attributes (`data-act` for clicks,
  `data-submit` for forms), so change them together.
- `nav` swaps `#main` instead of loading pages, so that keys already entered stay in
  memory and open other boxes. Box forms (`data-submit="in-place"`) are ordinary
  form posts that also work without it.
- Dialogs and menus are native (`command="show-modal"`, `popover`) and need no code.

## Where things go

- `src/app.rs` + `src/app/`: the module tree **is** the URL tree
  (`module_router!()`): `/`, `/login`, `/vault`, `/vault/{box_id}`.
- `src/views/`: page bodies. `src/components/`: shared markup.
- `src/features/`: server logic and the `/api/*` routes (`auth`, `boxes`,
  `security`, `theme`).
- `crates/vault-core`: crypto, wire types and text rules, used on both sides.
- `migration/`, `tools/asset-bundle`: as in `rent_record`.
- In the UI a `categories` row is a "box" and an `items` row an "item".

## Styling

- `styles.css` is the tweakcn **Tangerine** theme (shadcn tokens), one
  `light-dark()` value per token, plus `--door*`, `--wall` and `--plate` for the
  deposit boxes. Don't overwrite it with `topcoat ui init` / `update --theme`.
- Inputs use a filled `bg-input` with `border-border`: the theme's light `--input`
  is nearly white and vanishes as a border.

## Topcoat quirks

- Version **0.12.1** (pinned): read docs and source at that tag or in
  `~/.cargo/registry`.
- Text nodes in `view!` are quoted; boolean attributes need a value (`required=""`).
- Utilities on `popover_content` don't beat its own classes: write `[&]:w-56`.
- A route function's name becomes a type, so an argument can't have the same name.
- Use **`topcoat fmt --rustfmt`**; plain `cargo fmt` disagrees on macro bodies.
- Files in `public/` are served by Vercel's CDN, not by the local dev server.

## Deployment (Vercel)

- `build.sh` runs before Vercel's own `cargo build --release --bin vercel`. It
  builds the binary and runs `tools/asset-bundle` to write `dist/assets/`, which
  `includeFiles` ships with the function. The bundle must come from the same build
  as the binary.
- `api/vercel.rs` adapts `Router::handle` to `vercel_runtime`.
- Sign-in only works on origins the auth server trusts (`*.shubhattin.in`,
  localhost in dev), not on Vercel preview URLs.
