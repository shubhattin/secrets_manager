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

/// Compile `crates/vault-web` to WebAssembly and write `vault.js` (the loader
/// wasm-bindgen generates) and `vault_bg.wasm` to `OUT_DIR`, where `src/app.rs`
/// picks them up as assets.
fn build_browser_code() {
  let root = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
  let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
  // Its own target directory: the outer cargo holds the lock on the usual one.
  let target_dir = root.join("target/wasm");

  let mut cargo = Command::new(std::env::var_os("CARGO").unwrap());
  cargo
    .current_dir(&root)
    .args([
      "build",
      "--package",
      "vault-web",
      "--lib",
      "--profile",
      "wasm",
    ])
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
  let status = cargo.status().expect("run cargo for vault-web");
  assert!(
    status.success(),
    "vault-web failed to build (is the target installed? `rustup target add wasm32-unknown-unknown`)"
  );

  wasm_bindgen_cli_support::Bindgen::new()
    .input_path(target_dir.join("wasm32-unknown-unknown/wasm/vault_web.wasm"))
    .out_name("vault")
    .web(true)
    .unwrap()
    .typescript(false)
    .remove_name_section(true)
    .remove_producers_section(true)
    .generate(&out_dir)
    .expect("generate the WebAssembly loader");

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
