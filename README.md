<div align="center">

<img src="public/favicon.svg" width="68" height="68" alt="Secrets vault door icon" />

# Secrets

**Zero-knowledge deposit boxes for passwords, PINs, and private notes — encrypted entirely in your browser with Rust & WebAssembly.**

[![Live App](https://img.shields.io/badge/Live-secrets.shubhattin.in-f97316?style=for-the-badge&logo=vercel&logoColor=white)](https://secrets.shubhattin.in)
[![CI](https://img.shields.io/github/actions/workflow/status/shubhattin/secrets_manager/checks.yml?branch=main&style=for-the-badge&label=Checks)](https://github.com/shubhattin/secrets_manager/actions)
[![Rust + WASM](https://img.shields.io/badge/Rust-WebAssembly-000000?style=for-the-badge&logo=rust&logoColor=white)](#architecture)
[![Crypto](https://img.shields.io/badge/Argon2id-XChaCha20--Poly1305-10b981?style=for-the-badge&logo=letsencrypt&logoColor=white)](#cryptography)

</div>

---

## Highlights

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>🔐 Per-Box Passkeys &amp; Keyring</strong><br/>
      Each box unlocks with its own passkey. Reusing one across boxes auto-unlocks them as you navigate via a RAM-only keyring (up to 3 recent passkeys).
    </td>
    <td width="50%" valign="top">
      <strong>⏱️ Auto-Lock &amp; Sealed Drafts</strong><br/>
      Locks automatically after 5 minutes idle or when leaving the tab. Unsaved edits stay encrypted in memory until reopened.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>📦 Encrypted Export</strong><br/>
      One zip of every box, built in the browser: each box sealed with its own passkey in the format of <a href="https://hash.shubhattin.in/encrypt">hash.shubhattin.in/encrypt</a>, the raw rows, a README and an offline <code>decrypt.py</code>.
    </td>
    <td width="50%" valign="top">
      <strong>🗝️ Key Files</strong><br/>
      Download a box's key as a file, your way back in if its passkey is forgotten. It opens the box read-only until a new passkey is set, and the app reminds you when a passkey change makes it stale.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>👁️ Copy Without Showing</strong><br/>
      Secret bodies stay out of the DOM until expanded, with one-click copy for full notes or just the value on <code>label: value</code> lines.
    </td>
    <td width="50%" valign="top">
      <strong>📅 Timestamps, Sorting &amp; Info</strong><br/>
      Relative ages (<code>3m ago</code>, <code>2h 15m ago</code>), full local timestamps on hover/popover, box &amp; item info panels, and sorting by name, updated, or created date.
    </td>
  </tr>
</table>

---

## Cryptography

Every secret is sealed in the browser before leaving the tab. The server and database never see passkeys or plaintext.

```mermaid
flowchart LR
    subgraph Browser["Browser (RAM only — zero-knowledge boundary)"]
        direction LR
        P["Passkey<br/>(exact UTF-8)"] --> W["Ephemeral WASM Worker<br/>Argon2id · 32 MiB · t=3 · p=1<br/>+ 16B per-box salt"]
        W -- "32B KEK<br/>(worker terminates → RAM freed)" --> D["Box DEK<br/>(random 256-bit)"]
        D -- "XChaCha20-Poly1305<br/>24B nonce · 16B tag · 256B pad" --> I["Sealed Item<br/>AAD: box_uid + item_uid"]
    end

    subgraph Server["Server + Neon Postgres (ciphertext only)"]
        direction LR
        E["categories.key_envelope<br/>(salt, KDF params, box_uid, wrapped DEK)"]
        R["items.payload<br/>(base64 nonce ‖ ct ‖ tag)"]
    end

    D -. "wrapped DEK" .-> E
    I -. "sealed payload" .-> R
```

| Layer | Design |
|---|---|
| **KDF** | `Argon2id` (RFC 9106, `32 MiB`, 3 passes, `p=1`, 16B random per-box salt), exact UTF-8 passkey without trimming or normalization |
| **Worker** | Ephemeral WASM module Worker (`+simd128` with automatic non-SIMD fallback for older Safari); terminates right after derivation to return 32 MiB RAM |
| **Cipher** | `XChaCha20-Poly1305` (`chacha20poly1305`, NCC Group audited) — 256-bit `BoxDek`, 192-bit random nonce, 128-bit Poly1305 tag |
| **Padding & AAD** | Length-framed `{ name, text }` padded to 256-byte multiples; AAD binds immutable random `box_uid` & `item_uid` (never mutable DB/auth IDs) |
| **Browser Hygiene** | Strict CSP (`default-src 'none'`, no inline scripts/styles), `zeroize` on drop, passkey inputs omit `name`, round-trip `*_checked` verify before POST |
| **Export** | Built in the browser (`GET /api/boxes/{id}/export` only returns ciphertext): per box, a fresh-salt Argon2id key from the box's passkey seals its text in the hash tool's `xchacha20poly1305:` format (fixtures from that tool's own code in `tests/hash_tool.rs`), plus the raw rows and `decrypt.py` (PyNaCl) |
| **Key files** | The box's random key (`BoxDek`) with its `box_uid` and envelope revision; checked by the items it opens, read-only until a new passkey wraps a fresh key |
| **Concurrency** | Row-locked (`FOR UPDATE`) Postgres transactions checking item + envelope revisions; atomic passkey rotation (`BoxDek` + all items) |

> [!IMPORTANT]
> **Security boundaries:**
> - **No recovery without a key file:** Forgotten passkeys cannot be reset. A key file saved beforehand opens the box; whoever holds one (and can sign in, or has the database or an export) can read that box.
> - **Passkey strength:** Argon2id slows offline cracking dramatically, not infinitely—new passkeys require 8+ chars (4+ random words recommended).
> - **Unencrypted metadata:** Box names, item counts, and `created_at` / `updated_at` timestamps are stored in plaintext.
> - **No DB rollback protection:** Someone with write access to Postgres could replay an older valid ciphertext snapshot of an item or box.

---

## Architecture

Pure Rust end-to-end (zero JS/TS source files): **[Topcoat](https://github.com/tokio-rs/topcoat)** SSR · **[SeaORM](https://www.sea-ql.org/SeaORM/)** on **[Neon](https://neon.tech/)** Postgres · **Rust/WASM** client · Shared Better Auth (`my_auth`) · **Vercel** serverless runtime.

| Path | Responsibility |
|---|---|
| `src/` | Topcoat module router, SSR views, `/api/*` handlers, SeaORM entities, CSP middleware |
| `crates/vault-core` | `Argon2id` + `XChaCha20-Poly1305` crypto (libsodium-verified in `tests/v2.rs`), wire types, text/duration helpers |
| `crates/vault-kdf` | Standalone WASM KDF module for the ephemeral Worker (SIMD + non-SIMD builds) |
| `crates/vault-web` | Browser WASM app: vault state machine, in-place nav, sorting, local timestamps, landing workbench |
| `migration/` | Idempotent SeaORM migrations (`down` and `fresh` refuse to run to protect secrets) |
| `tools/asset-bundle` | Bundles hashed CSS, fonts, WASM, and Worker scripts into `dist/assets/` for Vercel |

---

<details>
<summary><strong>Local Development &amp; Commands</strong></summary>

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

</details>

<details>
<summary><strong>Deploying to Vercel</strong></summary>

1. **Back up first:** `pg_dump "$PG_DATABASE_URL1" > backup.sql`
2. **Apply migrations:** `cargo run -p migration -- -u "$PG_DATABASE_URL1" up`
3. **Configure Vercel:** Set `PG_DATABASE_URL` and `PUBLIC_BETTER_AUTH_URL` (`vercel.json` + `build.sh` handle the rest) and serve from a trusted `*.shubhattin.in` subdomain.

</details>

---

<sub>Earlier SvelteKit + Skeleton UI + tRPC + Drizzle version: <a href="https://github.com/shubhattin/secrets_manager/tree/dcc06a0a39b06ceb10d225497337ffd31f41a120"><code>dcc06a0</code></a></sub>
