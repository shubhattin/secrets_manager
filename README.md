# Secrets

Zero-knowledge deposit boxes for passwords, PINs, and notes — encrypted in the browser with Rust & WebAssembly.

**Live:** [secrets.shubhattin.in](https://secrets.shubhattin.in)

## Highlights

- **Per-box passkeys:** Each box unlocks with its own passkey. Reusing one across boxes auto-unlocks them as you navigate (RAM-only keyring, max 3).
- **Zero-knowledge:** Passkeys and plaintext never leave browser memory; the server only stores ciphertext.
- **Auto-lock & drafts:** Locks after 5 min idle or on tab close; unsaved edits stay encrypted in memory until reopened.
- **Copy without showing:** Secret bodies stay out of the DOM until expanded, with one-click copy for full notes or `label: value` lines.
- **Timestamps, sorting & details:** Relative ages (`3m ago`, `2h 15m ago`), exact local timestamps on hover/popover, box & item info popovers, and sorting by name, updated, or created date.

## Cryptography & Security

```text
passkey + 16B salt ──Argon2id (32 MiB, t=3, p=1)──▶ KEK (32B)
                                                       │ wraps (XChaCha20-Poly1305)
                                                       ▼
                                                Box DEK (32B random)
                                                       │ seals (XChaCha20-Poly1305)
                                                       ▼
                                    256B-padded { name, text } + 24B nonce + 16B tag
```

| Layer | Implementation |
|---|---|
| **KDF** | `Argon2id` (RFC 9106, `32 MiB`, 3 passes, 16B per-box salt), exact UTF-8 passkey |
| **Worker** | Ephemeral WASM Web Worker (`+simd128` + non-SIMD fallback); terminates after derivation to reclaim 32 MiB RAM |
| **AEAD** | `XChaCha20-Poly1305` (256-bit `BoxDek`, 192-bit random nonce, 128-bit Poly1305 tag) |
| **Padding & AAD** | Length-framed `{ name, text }` padded to 256B multiples; AAD bound to immutable random `box_uid` & `item_uid` |
| **Browser hygiene** | Strict CSP (`default-src 'none'`, no inline scripts/styles), `zeroize` on drop, passkey inputs without `name`, round-trip verify before POST |
| **Concurrency** | Row-locked (`FOR UPDATE`) Postgres writes checking item + envelope revisions; atomic passkey rotation (`BoxDek` + all items) |

### Boundaries

- **No recovery:** Forgotten passkeys permanently lock the box.
- **Passkey strength:** Argon2id slows offline guessing heavily, but short/common passkeys can still fall (min 8 chars; 4+ random words recommended).
- **Plaintext metadata:** Box names, item counts, and `created_at` / `updated_at` timestamps are unencrypted.
- **DB rollback:** A compromised DB could replay an older valid ciphertext snapshot of an item or box.

## Stack & Layout

Pure Rust end-to-end (no JS/TS source files): **Topcoat** (SSR) + **SeaORM** (Neon Postgres) + **Rust/WASM** client + shared Better Auth (`my_auth`), deployed on **Vercel**.

| Path | Role |
|---|---|
| `src/` | Topcoat routes, SSR views, `/api/*` handlers, SeaORM entities, CSP |
| `crates/vault-core` | `Argon2id` + `XChaCha20-Poly1305` format (libsodium-verified in `tests/v2.rs`), wire types, text helpers |
| `crates/vault-kdf` | Standalone WASM KDF module for the ephemeral Worker (SIMD + non-SIMD builds) |
| `crates/vault-web` | Browser WASM UI, vault state machine, in-place nav, landing workbench |
| `migration/` | Idempotent SeaORM migrations (`down` and `fresh` refuse to run) |
| `tools/asset-bundle` | Packs hashed CSS, fonts, WASM, and Worker scripts into `dist/assets/` |

## Local Development

```sh
cp .env.example .env                     # PG_DATABASE_URL, PUBLIC_BETTER_AUTH_URL
cargo run -p migration -- up             # apply schema
topcoat dev --bin main                   # http://localhost:5790 (needs topcoat CLI 0.12.1)
```

Requires the shared auth server running locally (default `http://localhost:5199`).

```sh
cargo test --workspace                                # unit + libsodium tests (set TEST_DATABASE_URL for Postgres tests)
cargo clippy --workspace --all-targets -- -D warnings # lint
topcoat fmt --rustfmt                                 # format Rust + view! macros
./build.sh                                            # release binary + dist/assets (Vercel build)
```

## Production Deploy (Vercel)

1. Back up DB: `pg_dump "$PG_DATABASE_URL1" > backup.sql`
2. Apply migrations: `cargo run -p migration -- -u "$PG_DATABASE_URL1" up`
3. Set `PG_DATABASE_URL` and `PUBLIC_BETTER_AUTH_URL` in Vercel (`vercel.json` + `build.sh` handle builds) and serve on a trusted `*.shubhattin.in` subdomain.

## Previous Version

- SvelteKit + Skeleton UI + tRPC + Drizzle: [`dcc06a0`](https://github.com/shubhattin/secrets_manager/tree/dcc06a0a39b06ceb10d225497337ffd31f41a120)
