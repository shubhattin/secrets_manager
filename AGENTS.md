# AGENTS.md

Notes for anyone (human or agent) changing this repo. The README covers what the
app is and how to run it; this file covers conventions and quirks. The sibling
projects `rent_record` and `links_tool` use the same stack and layout.

## Rules that protect existing data

- **The encryption format must not change**, nor the encrypted columns of the two
  tables (`crates/vault-core/src/crypto/v2.rs`, `src/entities`). Existing rows can only
  be read this way, and nobody can re-encrypt them without their passkeys. Another
  format has to live next to this one and be told apart on read.
- `crates/vault-core/tests/v2.rs` checks the format against values computed with
  libsodium. If one fails, the change is wrong, not the fixture.
- Passkeys are used exactly as typed: no trimming, no Unicode normalization.
- Ciphertexts are bound to random uids stored with them: `box_uid` (in the envelope,
  kept when the passkey changes) and `item_uid`. **Never bind them to `user_id`, `id` or
  anything else** a restore or another auth server could change: everything would be lost.
- A box has a `key_envelope` exactly as long as it has items: the first item brings
  it, deleting the last one clears it. Costs in an envelope are checked on both sides
  (`KdfParams::is_acceptable`); raising the default leaves old envelopes readable.
- Migrations are idempotent (`IF NOT EXISTS` / `IF EXISTS`); their `down` and
  `migrate fresh` refuse to run, because they would drop secrets or history.
- Writes to items name the revision they are based on (`Sealed::revision`, the nonce)
  and the box's envelope revision, and are refused when either has moved on. Changing
  a passkey replaces the envelope and all items of a box in one transaction, or nothing.
- Every write locks its box row first (`lock_items`), then does what
  `features/boxes/rules.rs` decides. Sending the same ciphertext again counts as a
  retry, not as a second write.
- The `*_checked` functions decrypt what they just encrypted before anything is sent.
- Two formats live next to v2 and are never stored: `crypto/hash_tool.rs` (exports, the
  format of hash.shubhattin.in/encrypt, pinned by `tests/hash_tool.rs` with payloads made
  by that tool's own code) and `crypto/key_file.rs` (key files). Both are promises to
  files people keep: change them like stored rows, with a new version next to the old.
- An export key comes from the box's passkey with a **fresh salt for every box**, never
  the envelope's salt (it must not be the key-encryption key) and never shared between
  boxes (the zip would show which boxes share a passkey).

## Rules that keep secrets in the browser

- **No passkey or decrypted text may reach the server**: not in requests, URLs,
  forms, logs or cookies, and not in browser storage either.
- Passkey inputs have no `name`, so a form can't submit them even if the
  WebAssembly fails to load.
- Decrypted text goes into the page as text nodes and input values, never as HTML,
  and only while it is shown. Not into attributes: `vault::filter_items` looks names
  up in `STATE`. `lock` must leave nothing readable behind, dialogs and toast
  included.
- Whatever waits for a key must not open anything once the box has been locked or left, or
  has another envelope (`State::moved_on`). A key stays with the envelope it came from
  (`Key`), and writes name that one. Writes of a tab take turns (`vault::turn`).
- Only a clear no from this app means "not saved". Errors of a gateway, timeouts and
  broken answers are `Failure::Unanswered`: the write may have been committed.
- Locking by itself keeps unsaved typing as encrypted drafts (`Draft`).
- A box opened with a key file has no passkey in memory and is **read-only**
  (`State::read_only`) until "Change passkey" wraps a fresh key: nothing vouches for
  the file's key but the items it opens. Deleting unreadable items is allowed (it
  writes nothing with that key, and a new passkey needs every item readable). Drafts
  are sealed again for the new key (`State::reseal_drafts`). File inputs have no
  `name` either.
- A key file from before the box's latest passkey can still open an item restored from
  a backup (`State::key_file_stale`). What it can't read may be newer, not damaged, so
  nothing may be deleted then. And no key file is written for a box opened with one: the
  old key next to today's revision would pass for a current file.
- The export (`vault-web/src/export.rs`) decrypts only in memory and seals each box
  before it goes into the zip; its keys and typed passkeys go on close, lock, and save.
  Locking waits for nothing it holds (`export::holds_secrets`).
- `localStorage` holds two lists of envelope revisions: those with a key file (saved or
  used here) and those whose notice was dismissed (`vault/recovery.rs`). Revisions are
  random and in the database anyway. Nothing else goes there.
- Never call `.click()` (or anything that fires a bubbling event) synchronously inside a
  handler: the document's listener would run inside itself and wasm-bindgen throws.
  Defer it (`dom::save_file`) or use native markup (`<label for>`).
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
- Argon2id runs in a worker that lives for one derivation (`vault-web/src/kdf.rs`),
  because WebAssembly memory never shrinks. It is its own file, `crates/vault-kdf`, built
  twice: `kdf*` with SIMD (into `target/wasm-kdf`) and `kdf_nosimd*` for Safari before
  16.4. The worker's script `kdf_worker.js`, in `build.rs`, picks one.
- The rules about what the open box holds (`vault-web/src/vault/state.rs`) touch neither
  the page nor the network, so they are tested with plain `cargo test`.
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
  `security`, `theme`). `GET /api/boxes/{id}/export` is the only JSON read.
- `crates/vault-web/src/export/`: what goes into the zip (`bundle.rs`, `decrypt.py`),
  the zip writer and the dialog's rules, all tested with plain `cargo test`.
- `crates/vault-core`: crypto, wire types and text rules, used on both sides.
- `crates/vault-kdf`: nothing but key derivation, for the worker.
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
