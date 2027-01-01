use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
  // Only re-run when sources or styles actually change (not on edits to README,
  // public/, workflows, etc.).
  for path in ["build.rs", "styles.css", "Cargo.lock"] {
    println!("cargo::rerun-if-changed={path}");
  }
  for dir in ["src", "crates"] {
    watch_dir(Path::new(dir));
  }

  // Scan the sources for Tailwind classes and compile `styles.css`.
  topcoat::tailwind::BuildConfig::new()
    .input("styles.css")
    .render()
    .unwrap();

  // Stage the Lucide icon set for `iconify_icon!("lucide:...")`.
  topcoat::icon::iconify::BuildConfig::new()
    .icon_set("lucide")
    .stage()
    .unwrap();

  build_browser_code();
}

/// Runs in a worker; `crates/vault-web/src/kdf.rs` is the other side, and knows the
/// steps by name. The bytes are a tiny module that uses a SIMD instruction: Safari before
/// 16.4 doesn't know those.
const KDF_WORKER: &str = r#"const SIMD = new Uint8Array([
  0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253, 15,
  253, 98, 11,
]);
self.onmessage = async ({ data }) => {
  const { passkey, salt, m, t, p } = data;
  let step = "start";
  try {
    const simd = WebAssembly.validate(SIMD);
    step = "load";
    const response = await fetch(simd ? data.wasmUrl : data.wasmUrlNoSimd);
    if (!response.ok) throw new Error(`status ${response.status}`);
    const wasm = await response.arrayBuffer();
    const kdf = await import(simd ? data.jsUrl : data.jsUrlNoSimd);
    step = "start";
    await kdf.default({ module_or_path: wasm });
    step = "derive";
    const key = kdf.derive_kek(passkey, salt, m, t, p);
    self.postMessage({ ok: true, key }, [key.buffer]);
  } catch (e) {
    self.postMessage({ ok: false, step, error: String(e?.message ?? e) });
  } finally {
    passkey.fill(0);
  }
};
"#;

/// Compile the crates that run in the browser to WebAssembly and write them, and the
/// loaders wasm-bindgen generates, to `OUT_DIR`, where `src/app.rs` picks them up as
/// assets:
///
/// - `crates/vault-web`: `vault.js`, `vault_bg.wasm`
/// - `crates/vault-kdf`: `kdf.js`, `kdf_bg.wasm`, the same without SIMD as
///   `kdf_nosimd.js`, `kdf_nosimd_bg.wasm`, and `kdf_worker.js` around them
fn build_browser_code() {
  let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());

  // Fast rather than small: the faster this is, the more work a guess can cost.
  let fast = ("CARGO_PROFILE_WASM_OPT_LEVEL", "3");
  // Not the usual target directory: the outer cargo holds the lock on that one. The SIMD
  // build has different flags and gets another one, so it can run at the same time.
  std::thread::scope(|scope| {
    scope.spawn(|| {
      build_wasm("vault-web", "vault", "target/wasm", &[], &out_dir);
      build_wasm("vault-kdf", "kdf_nosimd", "target/wasm", &[fast], &out_dir);
    });
    scope.spawn(|| {
      let env = [fast, ("RUSTFLAGS", "-C target-feature=+simd128")];
      build_wasm("vault-kdf", "kdf", "target/wasm-kdf", &env, &out_dir);
    });
  });
  std::fs::write(out_dir.join("kdf_worker.js"), KDF_WORKER).unwrap();

  // Start it right away. Assets have hashed names, so the page passes the URL of
  // the .wasm file in a <meta> tag. An inline script would need a CSP exception.
  let loader = out_dir.join("vault.js");
  let mut js = std::fs::read_to_string(&loader).unwrap();
  js.push_str(
    "\n__wbg_init({ module_or_path: document.querySelector('meta[name=\"vault-wasm\"]').content })\
     .catch((e) => { document.documentElement.dataset.wasm = 'failed'; console.error(e); });\n",
  );
  std::fs::write(&loader, js).unwrap();
}

/// Compile `package` and write `{out_name}.js` and `{out_name}_bg.wasm` to `out_dir`.
fn build_wasm(
  package: &str,
  out_name: &str,
  target_dir: &str,
  env: &[(&str, &str)],
  out_dir: &Path,
) {
  let root = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
  let target_dir = root.join(target_dir);

  let mut cargo = Command::new(std::env::var_os("CARGO").unwrap());
  cargo
    .current_dir(&root)
    .args(["build", "--package", package, "--lib", "--profile", "wasm"])
    .args(["--target", "wasm32-unknown-unknown", "--target-dir"])
    .arg(&target_dir);
  // Settings of the outer build (host flags, clippy's wrapper) don't apply here.
  for name in [
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_TARGET",
    "RUSTC_WORKSPACE_WRAPPER",
  ] {
    cargo.env_remove(name);
  }
  cargo.envs(env.iter().copied());
  let status = cargo
    .status()
    .unwrap_or_else(|e| panic!("run cargo for {package}: {e}"));
  assert!(
    status.success(),
    "{package} failed to build (is the target installed? `rustup target add wasm32-unknown-unknown`)"
  );

  let file = format!("{}.wasm", package.replace('-', "_"));
  wasm_bindgen_cli_support::Bindgen::new()
    .input_path(target_dir.join("wasm32-unknown-unknown/wasm").join(file))
    .out_name(out_name)
    .web(true)
    .unwrap()
    .typescript(false)
    .remove_name_section(true)
    .remove_producers_section(true)
    .generate(out_dir)
    .unwrap_or_else(|e| panic!("generate the WebAssembly loader of {package}: {e}"));
}

fn watch_dir(dir: &Path) {
  println!("cargo::rerun-if-changed={}", dir.display());
  let Ok(entries) = std::fs::read_dir(dir) else {
    return;
  };
  for entry in entries.flatten() {
    let path = entry.path();
    if path.is_dir() {
      watch_dir(&path);
    } else if path
      .extension()
      .is_some_and(|ext| ext == "rs" || ext == "toml")
    {
      println!("cargo::rerun-if-changed={}", path.display());
    }
  }
}
