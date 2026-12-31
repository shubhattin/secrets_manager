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

- Item names and contents: AES-256-CBC, key = SHA-256 of the passkey. This is the
  format of the earlier SvelteKit app, kept so that existing data stays readable.
- Box names are stored as plain text, and the number of items per box is visible.
- The passkey is never sent or stored. Forgotten means lost. Browsers may still
  offer to remember it like any password; decline if you don't want that.
- The key is one fast, unsalted hash, so someone holding the database could try
  very many passkeys per second. Short passkeys don't survive that; several
  random words do.
- CBC doesn't detect tampering: whoever can write to the database could damage an
  item without the passkey (not read it).

#### Running locally

```sh
cp .env.example .env                     # PG_DATABASE_URL, PUBLIC_BETTER_AUTH_URL
cargo run -p migration -- up             # create / record the schema
topcoat dev --bin main                   # http://localhost:5790 (needs the topcoat CLI 0.12.1)
```

The auth server must be running (locally on `http://localhost:5199`).

#### Commands

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
topcoat fmt --rustfmt                    # formatter (formats view! bodies too)
./build.sh                               # what Vercel runs: release binary + dist/assets
cargo run -p migration -- -u "$PG_DATABASE_URL1" up   # migrate prod
```

#### Deploying to Vercel

1. Back up first: `pg_dump "$PG_DATABASE_URL1" > backup.sql` (restore with `psql`).
2. Run the migration on the production database. On one the SvelteKit app created
   it changes nothing but records itself in `seaql_migrations`.
3. In a Vercel project for this repo set `PG_DATABASE_URL` and
   `PUBLIC_BETTER_AUTH_URL`; `vercel.json` has the rest.
4. Serve it from a subdomain of `.shubhattin.in`: the session cookie lives there,
   and the auth server trusts only those origins.

<br/>

**_Older Version_**

- [SvelteKit](https://kit.svelte.dev/), Skeleton UI, tRPC and Drizzle :- [here](https://github.com/shubhattin/secrets_manager/tree/dcc06a0a39b06ceb10d225497337ffd31f41a120)
