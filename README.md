### Secrets

Boxes for passwords and private notes. Each box opens with its own passkey, and
everything inside is encrypted in the browser: the server and the database only
ever see ciphertext.

One Rust app on [Topcoat](https://github.com/tokio-rs/topcoat) (server-rendered
pages), [SeaORM](https://www.sea-ql.org/SeaORM/) on PostgreSQL
([Neon](https://neon.tech/)), deployed on Vercel. The browser side is Rust too,
compiled to WebAssembly. No JavaScript or TypeScript in the repo.

Sign-in goes through the shared auth server (`PUBLIC_BETTER_AUTH_URL`, repo
`my_auth`). Everyone signed in has their own boxes.

#### What is and isn't protected

- Item names and contents: XChaCha20-Poly1305 with a random key per box. That key is
  stored only wrapped by one derived from the passkey with Argon2id (32 MiB, 3 passes,
  a random salt per box). The database can't be used to swap items around or change
  them unnoticed, and short contents are padded to the same length.
- What's stored can't prove that it is the latest: whoever can write to the database could
  put back an older version of an item, or of a whole box, and it would open.
- Box names are stored as plain text, and the number of items per box is visible.
- The passkey is never sent or stored. Forgotten means lost. Browsers may still
  offer to remember it like any password; decline if you don't want that.
- Argon2id makes guessing passkeys expensive for someone holding the database, not
  impossible. New passkeys need 8 characters; four or more random words hold up best.

Boxes from before this format (AES-256-CBC, key = one unsalted SHA-256 of the passkey)
stay readable. The browser converts each one, all items at once, when one passkey typed
for it opens everything in it. If it took several, or ones kept from other boxes, it asks
first: the old format can't always tell a wrong passkey. Until a box is converted the old
limits apply to it: fast guessing, and no protection against tampering. Backups from
before the conversion keep them for good.

#### Running locally

```sh
cp .env.example .env                     # PG_DATABASE_URL, PUBLIC_BETTER_AUTH_URL
cargo run -p migration -- up             # create / record the schema
topcoat dev --bin main                   # http://localhost:5790 (needs the topcoat CLI 0.12.1)
```

The auth server must be running (locally on `http://localhost:5199`).

#### Commands

```sh
cargo test --workspace                   # with TEST_DATABASE_URL (a scratch database) also through Postgres
cargo clippy --workspace --all-targets
topcoat fmt --rustfmt                    # formatter (formats view! bodies too)
./build.sh                               # what Vercel runs: release binary + dist/assets
cargo run -p migration -- -u "$PG_DATABASE_URL1" up   # migrate prod
```

#### Deploying to Vercel

1. Back up first: `pg_dump "$PG_DATABASE_URL1" > backup.sql` (restore with `psql`).
2. Run the migration on the production database **before** deploying: the app needs its
   columns, and the version before it doesn't mind them. It only adds columns and an
   index. Going back to an earlier version of the app is not possible once boxes have
   been converted: it can't read them.
3. In a Vercel project for this repo set `PG_DATABASE_URL` and
   `PUBLIC_BETTER_AUTH_URL`; `vercel.json` has the rest.
4. Serve it from a subdomain of `.shubhattin.in`: the session cookie lives there,
   and the auth server trusts only those origins.

<br/>

**_Older Version_**

- [SvelteKit](https://kit.svelte.dev/), Skeleton UI, tRPC and Drizzle :- [here](https://github.com/shubhattin/secrets_manager/tree/dcc06a0a39b06ceb10d225497337ffd31f41a120)
