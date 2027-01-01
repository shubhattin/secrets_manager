//! What goes into an export, worked out without the page or the network, so that it is
//! tested with plain `cargo test`:
//!
//! ```text
//! secrets-export-2027-01-01/
//!   README.txt         what is in it, and how to open it
//!   boxes/<name>.txt   a box's items as text, sealed with the box's own passkey in the
//!                      format of hash.shubhattin.in/encrypt (`crypto::hash_tool`)
//!   raw/vault.json     every box exactly as stored (`crypto::v2`), also encrypted
//!   raw/decrypt.py     opens either of them without any website (PyNaCl)
//! ```

use serde::Serialize;
use vault_core::api::ExportedBox;
use vault_core::text::file_name_part;
use zeroize::Zeroizing;

use super::zip::{self, DosTime};

/// Opens exports offline; README.txt explains how.
const DECRYPT_PY: &str = include_str!("decrypt.py");

/// Where a box's text can be decrypted in the browser.
pub const TOOL_URL: &str = "https://hash.shubhattin.in/encrypt";

/// An opened item, as it goes into its box's text.
pub struct Entry<'a> {
  pub name: &'a str,
  pub text: &'a str,
  pub created_at: Option<i64>,
  pub updated_at: Option<i64>,
}

/// How a box ends up in the export.
pub enum Outcome {
  /// In `boxes/`: its items as text, sealed with its passkey.
  Sealed {
    payload: String,
    items: usize,
    unreadable: usize,
  },
  /// Only in `raw/vault.json`, as the user chose.
  Skipped,
  /// Nothing in it.
  Empty,
}

pub struct Exported {
  pub stored: ExportedBox,
  pub outcome: Outcome,
}

/// A box that couldn't be read, and so isn't in the export at all: its id and name.
pub type Missing = (i32, String);

/// When and where the export was made.
pub struct Made<'a> {
  pub at_ms: i64,
  /// `2027-01-01`, local.
  pub date: &'a str,
  /// The moment in the user's words and time zone.
  pub label: &'a str,
  /// `https://secrets.shubhattin.in`.
  pub origin: &'a str,
  pub dos_time: DosTime,
}

const RULE: &str = "────────────────────────────────────────────────────────────";

fn count(n: usize, one: &str, many: &str) -> String {
  match n {
    1 => format!("1 {one}"),
    n => format!("{n} {many}"),
  }
}

/// The readable text of a box, which is what gets sealed. `time` formats a timestamp.
pub fn box_text(
  name: &str,
  entries: &[Entry],
  unreadable: usize,
  made: &Made,
  time: &dyn Fn(i64) -> String,
) -> Zeroizing<String> {
  // Room for all of it from the start: growing would leave copies of the text behind
  // in memory that was given back.
  let room = entries
    .iter()
    .map(|entry| entry.name.len() + entry.text.len() + RULE.len() + 256)
    .sum::<usize>()
    + name.len()
    + 512;
  let mut out = Zeroizing::new(String::with_capacity(room));
  let items = count(entries.len(), "item", "items");
  out.push_str(&format!("{name}\n{items} · exported {}\n", made.label));
  if unreadable > 0 {
    let what = count(unreadable, "item", "items");
    out.push_str(&format!(
      "Note: {what} couldn't be read (damaged). They are still in raw/vault.json.\n"
    ));
  }
  for entry in entries {
    out.push_str(&format!("\n{RULE}\n\n"));
    let title = match entry.name.trim() {
      "" => "(no name)",
      name => name,
    };
    out.push_str(title);
    out.push('\n');
    let dates: Vec<String> = [("Created", entry.created_at), ("Updated", entry.updated_at)]
      .into_iter()
      .filter_map(|(what, at)| Some(format!("{what} {}", time(at?))))
      .collect();
    if !dates.is_empty() {
      out.push_str(&dates.join(" · "));
      out.push('\n');
    }
    out.push('\n');
    if entry.text.trim().is_empty() {
      out.push_str("(no contents)\n");
    } else {
      out.push_str(entry.text.trim_end_matches(['\n', '\r']));
      out.push('\n');
    }
  }
  out
}

/// `secrets-export-2027-01-01`: the zip's name, and its one folder.
pub fn folder(made: &Made) -> String {
  format!("secrets-export-{}", made.date)
}

/// A file name for every box, in order: distinct even where case doesn't count.
fn box_files(boxes: &[Exported]) -> Vec<String> {
  let mut taken: Vec<String> = Vec::new();
  boxes
    .iter()
    .map(|b| {
      let stem = file_name_part(&b.stored.name, &format!("box-{}", b.stored.id));
      let mut name = format!("{stem}.txt");
      let mut n = 2;
      while taken.contains(&name.to_lowercase()) {
        name = format!("{stem} ({n}).txt");
        n += 1;
      }
      taken.push(name.to_lowercase());
      name
    })
    .collect()
}

#[derive(Serialize)]
struct Raw<'a> {
  format: &'static str,
  version: u8,
  exported_at_ms: i64,
  exported_at: &'a str,
  origin: &'a str,
  note: &'static str,
  boxes: Vec<&'a ExportedBox>,
  /// Boxes that couldn't be read when the export was made.
  missing: Vec<MissingBox<'a>>,
}

#[derive(Serialize)]
struct MissingBox<'a> {
  id: i32,
  name: &'a str,
}

fn raw_json(boxes: &[Exported], missing: &[Missing], made: &Made) -> String {
  let raw = Raw {
    format: "secrets-vault-export",
    version: 1,
    exported_at_ms: made.at_ms,
    exported_at: made.label,
    origin: made.origin,
    note: "Exactly as stored: key_envelope and every payload are still encrypted. README.txt says how to open them.",
    boxes: boxes.iter().map(|b| &b.stored).collect(),
    missing: missing
      .iter()
      .map(|(id, name)| MissingBox { id: *id, name })
      .collect(),
  };
  serde_json::to_string_pretty(&raw).expect("strings and numbers serialize") + "\n"
}

fn readme(boxes: &[Exported], files: &[String], missing: &[Missing], made: &Made) -> String {
  let sealed = boxes
    .iter()
    .filter(|b| matches!(b.outcome, Outcome::Sealed { .. }))
    .count();
  let names = boxes
    .iter()
    .map(|b| &b.stored.name)
    .chain(missing.iter().map(|(_, n)| n));
  let width = names
    .map(|name| name.chars().count())
    .max()
    .unwrap_or(0)
    .clamp(8, 32);
  let mut what: Vec<(&str, String, String)> = boxes
    .iter()
    .zip(files)
    .map(|(b, file)| match &b.outcome {
      Outcome::Sealed {
        items, unreadable, ..
      } => {
        let items = count(*items, "item", "items");
        let items = match unreadable {
          0 => items,
          n => format!("{items}, {n} damaged"),
        };
        (b.stored.name.as_str(), items, format!("boxes/{file}"))
      }
      Outcome::Skipped => (
        b.stored.name.as_str(),
        "skipped".to_owned(),
        "only in raw/vault.json".to_owned(),
      ),
      Outcome::Empty => (b.stored.name.as_str(), "empty".to_owned(), String::new()),
    })
    .collect();
  for (_, name) in missing {
    what.push((
      name,
      "MISSING".to_owned(),
      "couldn't be read, so it isn't in this export at all".to_owned(),
    ));
  }
  let what_width = what
    .iter()
    .map(|(_, w, _)| w.chars().count())
    .max()
    .unwrap_or(0);
  let mut rows = String::new();
  for (name, state, file) in &what {
    let name: String = name.chars().take(width).collect();
    let name_pad = " ".repeat(width - name.chars().count());
    let row = format!("  {name}{name_pad}   {state:what_width$}   {file}");
    rows.push_str(row.trim_end());
    rows.push('\n');
  }
  let origin = made.origin;
  let label = made.label;
  let total = count(boxes.len(), "box", "boxes");
  let in_boxes = count(sealed, "box", "boxes");
  let missing_note = match missing.len() {
    0 => String::new(),
    1 => "\n  1 box couldn't be read when this was made and is missing: see below.\n".to_owned(),
    n => format!("\n  {n} boxes couldn't be read when this was made and are missing: see below.\n"),
  };
  format!(
    "\
SECRETS: EXPORT OF YOUR VAULT
Made {label} from {origin}

Every item in this folder is encrypted. Each box opens with its own passkey,
typed exactly as you type it in the app (spaces and capitals count). Box names,
item counts and dates are not encrypted, here as on the server: they're in the
file names, this README and raw/vault.json.


WHAT IS IN HERE

  boxes/           {in_boxes} as readable text, each sealed with the box's passkey
  raw/vault.json   all {total} exactly as stored, still encrypted the app's way
  raw/decrypt.py   opens either of them on your computer, without any website
{missing_note}

YOUR BOXES

{rows}

READ A BOX IN YOUR BROWSER

  1. Open {TOOL_URL}
  2. Choose \"Decrypt\".
  3. Open a file from boxes/ in a text editor, copy all of it, and paste it
     in. It starts with \"xchacha20poly1305:\".
  4. Type that box's passkey.

  The page runs in your browser: nothing you paste or type there is sent
  anywhere. To lock changed text again, use \"Encrypt\" on the same page with
  XChaCha20-Poly1305, the default. This app can't import such text back.


WITHOUT ANY WEBSITE

  python3 -m pip install pynacl
  python3 raw/decrypt.py boxes/NAME.txt       one box file
  python3 raw/decrypt.py raw/vault.json       every box in the raw copy
  python3 raw/decrypt.py raw/vault.json --key-file KEYFILE.txt
                                              a box, with its key file instead
                                              of the passkey

  Add --out FOLDER to write text files instead of printing. With uv:
  uv run --with pynacl raw/decrypt.py ...


KEEP IT SAFE

  - Whoever gets this folder can try passkeys against it offline, as many as
    they like. A long passkey (four or more random words) is what protects it.
  - It's a snapshot: changes made after {label} aren't in it. Delete copies
    you no longer need.
  - Keep key files somewhere else. A key file and raw/vault.json together
    open that box without any passkey.


THE FORMATS, FOR THE CURIOUS

  boxes/*.txt
    \"xchacha20poly1305:\" + base64(header | nonce | ciphertext | tag)
    header:    Argon2id memory in KiB (u32, big endian), passes (u8),
               lanes (u8), salt (16 bytes)
    key:       Argon2id v1.3 of the UTF-8 passkey, 32 bytes
    cipher:    XChaCha20-Poly1305, 24-byte nonce, additional data
               \"v2:xchacha20poly1305:\" + header
    plaintext: text length (u32, big endian), UTF-8 text, zeros up to a
               multiple of 256 bytes

  raw/vault.json
    key_envelope: Argon2id of the passkey (its salt and settings are in it)
               unwraps the box's own random key (XChaCha20-Poly1305).
    payload:   base64(nonce | ciphertext | tag), sealed with the box key;
               inside, {{\"d\": name, \"t\": text}} as JSON, padded the same way.
    Additional data binds every part to its box_uid and item_uid. The source
    is crates/vault-core/src/crypto/v2.rs at
    https://github.com/shubhattin/secrets_manager, and raw/decrypt.py follows
    it step by step.
"
  )
}

/// The files of the export, under its folder.
pub fn files(boxes: &[Exported], missing: &[Missing], made: &Made) -> Vec<(String, Vec<u8>)> {
  let root = folder(made);
  let names = box_files(boxes);
  let mut files = vec![(
    format!("{root}/README.txt"),
    readme(boxes, &names, missing, made).into_bytes(),
  )];
  for (b, name) in boxes.iter().zip(&names) {
    if let Outcome::Sealed { payload, .. } = &b.outcome {
      files.push((
        format!("{root}/boxes/{name}"),
        format!("{payload}\n").into_bytes(),
      ));
    }
  }
  files.push((
    format!("{root}/raw/vault.json"),
    raw_json(boxes, missing, made).into_bytes(),
  ));
  files.push((
    format!("{root}/raw/decrypt.py"),
    DECRYPT_PY.as_bytes().to_vec(),
  ));
  files
}

/// The zip, or `None` past what a zip can hold.
pub fn archive(boxes: &[Exported], missing: &[Missing], made: &Made) -> Option<Vec<u8>> {
  let files = files(boxes, missing, made);
  let refs = files
    .iter()
    .map(|(name, data)| (name.as_str(), data.as_slice()));
  zip::write(refs, made.dos_time)
}

#[cfg(test)]
mod tests {
  use vault_core::api::{Item, Sealed};

  use super::*;

  fn made() -> Made<'static> {
    Made {
      at_ms: 1_798_761_600_000,
      date: "2027-01-01",
      label: "1 Jan 2027, 10:42 am",
      origin: "https://secrets.example",
      dos_time: DosTime::new(2027, 1, 1, 10, 42, 0),
    }
  }

  fn stored(id: i32, name: &str, items: usize) -> ExportedBox {
    ExportedBox {
      id,
      name: name.to_owned(),
      key_envelope: (items > 0).then(|| "{\"v\":2}".to_owned()),
      created_at: Some(1),
      updated_at: None,
      items: (0..items)
        .map(|i| Item {
          id: i as i32,
          sealed: Sealed {
            item_uid: "ab".repeat(16),
            payload: "AAAA".to_owned(),
          },
          created_at: None,
          updated_at: None,
        })
        .collect(),
    }
  }

  fn sealed(stored: ExportedBox, unreadable: usize) -> Exported {
    let items = stored.items.len() - unreadable;
    Exported {
      stored,
      outcome: Outcome::Sealed {
        payload: "xchacha20poly1305:AAAA".to_owned(),
        items,
        unreadable,
      },
    }
  }

  #[test]
  fn box_text_reads_well() {
    let entries = [
      Entry {
        name: "HDFC",
        text: "user: me\npass: x\n\n",
        created_at: Some(5),
        updated_at: Some(6),
      },
      Entry {
        name: " ",
        text: "",
        created_at: None,
        updated_at: None,
      },
    ];
    let text = box_text("Bank", &entries, 1, &made(), &|ms| format!("t{ms}"));
    let expected = format!(
      "Bank\n2 items · exported 1 Jan 2027, 10:42 am\nNote: 1 item couldn't be read (damaged). They are still in raw/vault.json.\n\n{RULE}\n\nHDFC\nCreated t5 · Updated t6\n\nuser: me\npass: x\n\n{RULE}\n\n(no name)\n\n(no contents)\n"
    );
    assert_eq!(*text, expected);
  }

  #[test]
  fn every_box_gets_its_own_file_name() {
    let boxes = [
      sealed(stored(1, "Bank", 1), 0),
      sealed(stored(2, "bank", 1), 0),
      sealed(stored(3, "Bank", 1), 0),
      sealed(stored(4, "...", 1), 0),
    ];
    assert_eq!(
      box_files(&boxes),
      ["Bank.txt", "bank (2).txt", "Bank (3).txt", "box-4.txt"]
    );
  }

  #[test]
  fn the_archive_holds_the_readme_the_boxes_and_the_raw_copy() {
    let boxes = [
      sealed(stored(1, "Bank", 3), 1),
      Exported {
        stored: stored(2, "Old", 2),
        outcome: Outcome::Skipped,
      },
      Exported {
        stored: stored(3, "Travel", 0),
        outcome: Outcome::Empty,
      },
    ];
    let missing = [(4, "Lost".to_owned())];
    let files = files(&boxes, &missing, &made());
    let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
      names,
      [
        "secrets-export-2027-01-01/README.txt",
        "secrets-export-2027-01-01/boxes/Bank.txt",
        "secrets-export-2027-01-01/raw/vault.json",
        "secrets-export-2027-01-01/raw/decrypt.py",
      ]
    );
    let readme = String::from_utf8(files[0].1.clone()).unwrap();
    assert!(
      readme.contains("\n  Bank       2 items, 1 damaged   boxes/Bank.txt\n"),
      "{readme}"
    );
    assert!(readme.contains("\n  Old        skipped              only in raw/vault.json\n"));
    assert!(readme.contains("\n  Travel     empty\n"));
    assert!(
      readme.contains("\n  Lost       MISSING              couldn't be read"),
      "{readme}"
    );
    assert!(readme.contains("1 box couldn't be read when this was made and is missing"));
    assert!(readme.contains(TOOL_URL));
    assert_eq!(files[1].1, b"xchacha20poly1305:AAAA\n");

    let raw: serde_json::Value = serde_json::from_slice(&files[2].1).unwrap();
    assert_eq!(raw["format"], "secrets-vault-export");
    assert_eq!(raw["boxes"].as_array().unwrap().len(), 3);
    assert_eq!(raw["boxes"][0]["items"][0]["item_uid"], "ab".repeat(16));
    assert_eq!(raw["boxes"][0]["key_envelope"], "{\"v\":2}");
    assert!(raw["boxes"][2]["key_envelope"].is_null());
    assert_eq!(raw["missing"][0]["name"], "Lost");
    assert!(archive(&boxes, &missing, &made()).is_some());
  }
}
