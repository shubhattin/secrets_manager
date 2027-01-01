# Secrets

Zero-knowledge deposit boxes for passwords, PINs, and private notes — encrypted entirely in your browser with Rust and WebAssembly.

**Live:** [https://secrets.shubhattin.in](https://secrets.shubhattin.in)

---

## What It Does

- **One passkey per box:** Group secrets into boxes (e.g. *Bank*, *Servers*, *Recovery codes*). Reuse a passkey across boxes and it automatically opens your other boxes as you navigate—held strictly in RAM.
- **Zero-knowledge by construction:** Encryption and decryption happen locally in WebAssembly. The server and database only ever see ciphertext and non-secret metadata.
- **Auto-lock with encrypted drafts:** Locks automatically after 5 minutes idle or when leaving the tab. Unsaved typing is kept encrypted in memory until you reopen the box.
- **Copy without showing:** Item contents stay out of the DOM until expanded. Copy a full note or just the value portion of a `label: value` line in one click.
- **Timestamps, sorting & details:** Track created and modified times with human-friendly relative labels, full local timestamps on hover/click, box & item info popovers, and sorting by name, updated, or created date.
- **Interactive landing workbench:** Try the exact vault encryption (`Argon2id` + `XChaCha20-Poly1305`) right on the landing page, including live key-derivation timing and a 1-character tamper test.

---

## Security & Cryptography

### How Secrets Are Protected

```text
passkey + 16B box_salt ──Argon2id (32 MiB, t=3, p=1)──▶ KEK (32B)
                                                            │ wraps (XChaCha20-Poly1305)
                                                            ▼
                                                     Box DEK (32B random)
                                                            │ seals (XChaCha20-Poly1305)
                                                            ▼
                                       256B-padded { name, text } + 24B nonce + 16B tag
```

- **Key derivation (`Argon2id`, RFC 9106):** Runs inside an ephemeral WebAssembly Web Worker (with automatic SIMD / non-SIMD fallback for older Safari) so the UI never freezes and the 32 MiB WASM buffer is reclaimed as soon as derivation completes. Passkeys are used exact UTF-8 as typed (no trimming or Unicode normalization).
- **Authenticated encryption (`XChaCha20-Poly1305`):** Every box gets a random 256-bit Data Encryption Key (`BoxDek`) wrapped in `categories.key_envelope`. Items are fused (`{ name, text }`), padded to 256-byte multiples to hide short secret lengths, and sealed with a fresh 192-bit random nonce and 128-bit Poly1305 authentication tag.
- **Context binding (AAD):** Envelopes and items bind to immutable random `box_uid` and `item_uid` values (never mutable database row IDs or auth user IDs), preventing silent tampering or swapping items across boxes while staying resilient across database restores or account migrations.
- **Strict browser hygiene:** Strict Content Security Policy (`default-src 'none'`, no inline scripts/styles, no third-party origins), passkey `<input>`s have no `name` attribute, keys/plaintexts are wiped with `zeroize`, and every write verifies a round-trip decrypt before leaving the browser.
- **Transactional concurrency:** Every write locks its box row (`FOR UPDATE`) and checks both item and envelope revisions; changing a passkey rotates the `BoxDek` and re-encrypts every item in one atomic transaction.

### Honest Boundaries

- **Forgotten passkeys cannot be recovered:** Nobody else holds your passkey or key. Keep offline backups of critical passkeys.
- **Weak passkeys can still be guessed:** Argon2id makes offline guessing dramatically more expensive, not impossible. New passkeys require at least 8 characters; 4+ random words hold up best.
- **Metadata is unencrypted:** Box names, item counts, and optional `created_at` / `updated_at` timestamps are stored in plaintext. Don't put sensitive values in box names.
- **No replay protection against a malicious database:** Someone with write access to the database could roll back an item or box to an earlier valid ciphertext snapshot.

---

## Architecture

One pure-Rust application (no JavaScript or TypeScript source files in the repo):

- **Server & SSR:** [Topcoat](https://github.com/tokio-rs/topcoat) + [SeaORM](https://www.sea-ql.org/SeaORM/) on PostgreSQL ([Neon](https://neon.tech/)), deployed on Vercel (`api/vercel.rs`).
- **Auth:** Shared Better Auth server (`PUBLIC_BETTER_AUTH_URL`, repo `my_auth`).
- **Workspace crates:**
  - `crates/vault-core`: `Argon2id` + `XChaCha20-Poly1305` format, wire types, and text/duration helpers shared by server and browser (`tests/v2.rs` pins the format against independently computed libsodium vectors).
  - `crates/vault-kdf`: Minimal WebAssembly key-derivation module for the ephemeral Worker (built both with and without `+simd128`).
  - `crates/vault-web`: Browser UI, encryption state machine, in-place navigation, and landing demo compiled to WebAssembly.
  - `migration/`: Idempotent SeaORM migrations (`down` and `fresh` refuse to run to protect secrets).
  - `tools/asset-bundle`: Bundles hashed Topcoat assets (CSS, fonts, WASM, Worker scripts) into `dist/assets/` for Vercel.

---

## Running Locally

```sh
cp .env.example .env                     # set PG_DATABASE_URL and PUBLIC_BETTER_AUTH_URL
cargo run -p migration -- up             # create / update schema
topcoat dev --bin main                   # http://localhost:5790 (requires topcoat CLI 0.12.1)
```

The shared auth server must be running locally (default `http://localhost:5199`).

### Useful Commands

```sh
cargo test --workspace                                # run all tests (set TEST_DATABASE_URL for Postgres tests too)
cargo clippy --workspace --all-targets -- -D warnings # lint
topcoat fmt --rustfmt                                 # format Rust + view! macros
./build.sh                                            # Vercel build: release binary + dist/assets
cargo run -p migration -- -u "$PG_DATABASE_URL1" up   # apply migrations to production
```

---

## Deploying to Vercel

1. **Back up first:** `pg_dump "$PG_DATABASE_URL1" > backup.sql`
2. **Run migrations:** `cargo run -p migration -- -u "$PG_DATABASE_URL1" up`
3. **Environment variables:** Set `PG_DATABASE_URL` and `PUBLIC_BETTER_AUTH_URL` in the Vercel project (`vercel.json` and `build.sh` handle the rest).
4. **Domain:** Serve from a subdomain of `.shubhattin.in` (e.g. `secrets.shubhattin.in`) so the shared auth session cookie is trusted.

---

## Older Version

- Earlier [SvelteKit](https://kit.svelte.dev/) + Skeleton UI + tRPC + Drizzle version: [commit `dcc06a0`](https://github.com/shubhattin/secrets_manager/tree/dcc06a0a39b06ceb10d225497337ffd31f41a120)
