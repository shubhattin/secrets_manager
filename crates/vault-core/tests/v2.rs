//! The format of `crypto::v2`. `fixtures/v2_vectors.json` was computed by a separate
//! implementation on libsodium, so these tests pin the format down and not only that
//! the code agrees with itself. If one of them fails, stored secrets can no longer be
//! read.

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use vault_core::crypto::DecryptError;
use vault_core::crypto::v2::*;

#[derive(Deserialize)]
struct Vector {
  passkey: String,
  box_uid: String,
  kek: String,
  dek: String,
  key_envelope: String,
  item_uid: String,
  name: String,
  text: String,
  payload: String,
}

fn vectors() -> Vec<Vector> {
  let vectors: Vec<Vector> =
    serde_json::from_str(include_str!("fixtures/v2_vectors.json")).unwrap();
  assert_eq!(vectors.len(), 4);
  vectors
}

fn hex(bytes: &[u8]) -> String {
  bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

const UID: &str = "00112233445566778899aabbccddeeff";
const OTHER_UID: &str = "00112233445566778899aabbccddeefe";

const BOX: &str = "ffeeddccbbaa99887766554433221100";
const OTHER_BOX: &str = "ffeeddccbbaa99887766554433221101";

/// No derivation: what follows the passkey is tested with a made-up key.
fn kek() -> Kek {
  Kek::new([3; KEY_LEN])
}

fn dek() -> BoxDek {
  BoxDek::new([4; KEY_LEN])
}

fn envelope() -> KeyEnvelope {
  let params = KdfParams::default();
  wrap_dek_checked(&dek(), &kek(), BOX, params, [1; SALT_LEN], [2; NONCE_LEN]).unwrap()
}

fn item(name: &str, text: &str) -> String {
  seal_item_checked(name, text, &dek(), BOX, UID, [5; NONCE_LEN]).unwrap()
}

#[test]
fn opens_and_writes_what_libsodium_does() {
  for v in vectors() {
    let envelope = KeyEnvelope::parse(&v.key_envelope).unwrap();
    assert_eq!(envelope.box_uid(), v.box_uid);
    let kek = derive_kek(v.passkey.as_bytes(), envelope.salt(), envelope.params()).unwrap();
    assert_eq!(hex(kek.as_bytes()), v.kek);
    let dek = unwrap_dek(&envelope, &kek).unwrap();
    assert_eq!(hex(dek.as_bytes()), v.dek);
    let opened = open_item(&v.payload, &dek, &v.box_uid, &v.item_uid).unwrap();
    assert_eq!(opened, (v.name.clone(), v.text.clone()));

    // The same random bytes again give the same stored values.
    let nonce = envelope.envelope_revision();
    let nonce = nonce.split_once('.').unwrap().1;
    let nonce = STANDARD.decode(nonce).unwrap().try_into().unwrap();
    let (params, salt) = (envelope.params(), *envelope.salt());
    let again = wrap_dek_checked(&dek, &kek, &v.box_uid, params, salt, nonce).unwrap();
    assert_eq!(again.to_stored(), v.key_envelope);
    let nonce = STANDARD.decode(payload_revision(&v.payload)).unwrap();
    let nonce = nonce.try_into().unwrap();
    let again = seal_item_checked(&v.name, &v.text, &dek, &v.box_uid, &v.item_uid, nonce);
    assert_eq!(again, Some(v.payload));
  }
}

#[test]
fn passkeys_are_used_exactly_as_typed() {
  let derive = |passkey: &str| {
    let params = KdfParams {
      m_cost: 19_456,
      t_cost: 2,
      p_cost: 1,
    };
    derive_kek(passkey.as_bytes(), &[0; SALT_LEN], params).unwrap()
  };
  let typed = derive("caf\u{e9}");
  for other in ["caf\u{e9} ", " caf\u{e9}", "cafe\u{301}", "Caf\u{e9}"] {
    assert_ne!(derive(other), typed, "{other:?}");
  }
}

#[test]
fn key_derivation_refuses_dangerous_settings() {
  let good = KdfParams::default();
  assert!(good.is_acceptable());
  assert_eq!((good.m_cost, good.t_cost, good.p_cost), (32_768, 3, 1));
  for (m_cost, t_cost, p_cost) in [
    (19_455, 3, 1),
    (262_145, 3, 1),
    (0, 3, 1),
    (u32::MAX, 3, 1),
    (32_768, 1, 1),
    (32_768, 21, 1),
    (32_768, 3, 0),
    (32_768, 3, 2),
  ] {
    let bad = KdfParams {
      m_cost,
      t_cost,
      p_cost,
    };
    assert_eq!(
      derive_kek(b"x", &[0; SALT_LEN], bad),
      Err(KdfError::Refused)
    );
    let stored = envelope().to_stored();
    let stored = stored.replace("\"m\":32768", &format!("\"m\":{m_cost}"));
    let stored = stored.replace("\"t\":3", &format!("\"t\":{t_cost}"));
    let stored = stored.replace("\"p\":1", &format!("\"p\":{p_cost}"));
    assert_eq!(KeyEnvelope::parse(&stored), None, "{stored}");
  }
  for len in [0, 8, 15, 17] {
    let salt = vec![0; len];
    assert_eq!(derive_kek(b"x", &salt, good), Err(KdfError::Refused));
  }
}

#[test]
fn envelopes_survive_storing() {
  let envelope = envelope();
  let stored = envelope.to_stored();
  assert_eq!(KeyEnvelope::parse(&stored), Some(envelope.clone()));
  assert_eq!(unwrap_dek(&envelope, &kek()), Ok(dek()));
  assert_eq!(
    envelope.envelope_revision(),
    format!("{}.{}", STANDARD.encode([1; 16]), STANDARD.encode([2; 24]))
  );
}

#[test]
fn malformed_envelopes_are_refused() {
  let stored = envelope().to_stored();
  let salt = STANDARD.encode([1; 16]);
  for bad in [
    String::new(),
    "null".to_owned(),
    "{}".to_owned(),
    stored[..stored.len() - 1].to_owned(),
    format!("{stored}x"),
    stored.replace("\"v\":2", "\"v\":1"),
    stored.replace("\"v\":2", "\"v\":3"),
    stored.replace("argon2id", "argon2i"),
    stored.replace("\"v\":2", "\"v\":2,\"extra\":1"),
    stored.replace("\"v\":2", "\"v\":2,\"v\":2"),
    stored.replace("\"m\":32768", "\"m\":-1"),
    stored.replace("\"m\":32768", "\"m\":4294967296"),
    stored.replace("\"m\":32768,", ""),
    stored.replace(&format!("\"box_uid\":\"{BOX}\","), ""),
    stored.replace(BOX, ""),
    stored.replace(BOX, &BOX[1..]),
    stored.replace(BOX, &BOX.to_uppercase()),
    stored.replace(BOX, "user-1"),
    stored.replace(&salt, ""),
    stored.replace(&salt, &STANDARD.encode([1; 15])),
    stored.replace(&salt, &STANDARD.encode([1; 17])),
    stored.replace(&salt, salt.trim_end_matches('=')),
    stored.replace(&salt, "not base64"),
  ] {
    assert_eq!(KeyEnvelope::parse(&bad), None, "{bad}");
  }
}

/// Every byte of the salt, the nonce and the wrapped key, and the costs.
#[test]
fn any_change_to_an_envelope_is_noticed() {
  let stored = envelope().to_stored();
  let json: serde_json::Value = serde_json::from_str(&stored).unwrap();
  for field in ["salt", "nonce", "wrapped_dek"] {
    let bytes = STANDARD.decode(json[field].as_str().unwrap()).unwrap();
    for at in 0..bytes.len() {
      let mut bytes = bytes.clone();
      bytes[at] ^= 1;
      let mut json = json.clone();
      json[field] = STANDARD.encode(bytes).into();
      let changed = KeyEnvelope::parse(&json.to_string()).unwrap();
      let opened = unwrap_dek(&changed, &kek());
      assert_eq!(opened, Err(DecryptError::WrongKey), "{field} {at}");
    }
  }
  for (field, value) in [
    ("m", 32_769.into()),
    ("t", 4.into()),
    ("box_uid", OTHER_BOX.into()),
  ] {
    let mut json: serde_json::Value = json.clone();
    json[field] = value;
    let changed = KeyEnvelope::parse(&json.to_string()).unwrap();
    let opened = unwrap_dek(&changed, &kek());
    assert_eq!(opened, Err(DecryptError::WrongKey), "{field}");
  }
}

#[test]
fn an_envelope_only_opens_with_its_key() {
  let wrong = Kek::new([8; KEY_LEN]);
  let opened = unwrap_dek(&envelope(), &wrong);
  assert_eq!(opened, Err(DecryptError::WrongKey));
}

/// Nothing a database restore or another auth server could change is part of the
/// format: what is stored, and the passkey, are enough.
#[test]
fn stored_values_and_the_passkey_are_enough() {
  for v in vectors() {
    let envelope = KeyEnvelope::parse(&v.key_envelope).unwrap();
    let kek = derive_kek(v.passkey.as_bytes(), envelope.salt(), envelope.params()).unwrap();
    let dek = unwrap_dek(&envelope, &kek).unwrap();
    assert!(open_item(&v.payload, &dek, envelope.box_uid(), &v.item_uid).is_ok());
  }
}

/// Two boxes of one user may even have the same key: their items still don't mix.
#[test]
fn items_can_not_be_moved_to_another_box() {
  let wrap = |uid: &str| {
    let params = KdfParams::default();
    wrap_dek_checked(&dek(), &kek(), uid, params, [1; SALT_LEN], [2; NONCE_LEN]).unwrap()
  };
  let (here, there) = (wrap(BOX), wrap(OTHER_BOX));
  let stored = item("Bank", "pin: 0000");
  let open = |envelope: &KeyEnvelope| {
    let dek = unwrap_dek(envelope, &kek()).unwrap();
    open_item(&stored, &dek, envelope.box_uid(), UID)
  };
  assert!(open(&here).is_ok());
  assert_eq!(open(&there), Err(DecryptError::WrongKey));
}

#[test]
fn items_survive_sealing() {
  for (name, text) in [
    ("", ""),
    ("Bank", "user: me\npass: \"1\\2\""),
    ("नाम 🔑", "पङ्क्तिः\r\n\t\u{0}\u{1f}\u{2028}"),
    ("  spaces  ", "\n\n"),
  ] {
    let stored = item(name, text);
    assert!(is_well_formed_payload(&stored));
    assert_eq!(
      open_item(&stored, &dek(), BOX, UID),
      Ok((name.to_owned(), text.to_owned()))
    );
  }
}

/// A note of this size stays about this size: padding adds at most 256 bytes.
#[test]
fn large_items_stay_their_size() {
  let text = "पासवर्ड 0123456789 ".repeat(500_000 / 32 + 1);
  assert!(text.len() > 500_000);
  let stored = item("Big", &text);
  let opened = open_item(&stored, &dek(), BOX, UID).unwrap();
  assert!(opened.1 == text);
  let sealed = STANDARD.decode(&stored).unwrap().len();
  let json = "{\"d\":\"Big\",\"t\":\"\"}".len() + text.len();
  let overhead = sealed - json;
  assert!((44..44 + 256).contains(&overhead), "{overhead}");
}

#[test]
fn short_secrets_all_have_the_same_length() {
  let lengths: Vec<usize> = [
    "",
    "1234",
    "a much longer passphrase than that",
    &"x".repeat(200),
  ]
  .iter()
  .map(|text| item("PIN", text).len())
  .collect();
  assert!(lengths.iter().all(|len| *len == lengths[0]), "{lengths:?}");
}

#[test]
fn any_changed_byte_of_an_item_is_noticed() {
  let stored = item("Bank", "pin: 0000");
  let bytes = STANDARD.decode(&stored).unwrap();
  assert_eq!(bytes.len(), NONCE_LEN + PAD_TO + TAG_LEN);
  for at in 0..bytes.len() {
    for bit in [0x01, 0x80] {
      let mut bytes = bytes.clone();
      bytes[at] ^= bit;
      let changed = STANDARD.encode(bytes);
      let opened = open_item(&changed, &dek(), BOX, UID);
      assert_eq!(opened, Err(DecryptError::WrongKey), "byte {at}");
    }
  }
}

#[test]
fn an_item_only_opens_with_its_key_where_it_belongs() {
  let stored = item("Bank", "pin: 0000");
  let wrong = BoxDek::new([8; KEY_LEN]);
  let opened = open_item(&stored, &wrong, BOX, UID);
  assert_eq!(opened, Err(DecryptError::WrongKey));
  for (box_uid, item_uid) in [(OTHER_BOX, UID), (BOX, OTHER_UID), (UID, BOX), (BOX, "")] {
    let opened = open_item(&stored, &dek(), box_uid, item_uid);
    assert_eq!(opened, Err(DecryptError::WrongKey), "{box_uid} {item_uid}");
  }
}

#[test]
fn malformed_payloads_are_refused() {
  let good = item("a", "b");
  let of_len = |len: usize| STANDARD.encode(vec![0; len]);
  assert!(is_well_formed_payload(&of_len(24 + 256 + 16)));
  for bad in [
    String::new(),
    "not base64".to_owned(),
    // The separator of the first format, added and in place of a character.
    format!("{}-{}", &good[..32], &good[32..]),
    format!("{}-{}", &good[..32], &good[33..]),
    format!(" {good}"),
    format!("{good}\n"),
    good[..good.len() - 1].to_owned(),
    good[..good.len() - 4].to_owned(),
    format!("v2:{good}"),
    good.trim_end_matches('=').to_owned(),
    of_len(23),
    of_len(24 + 16),
    of_len(24 + 255 + 16),
    of_len(24 + 257 + 16),
  ] {
    assert!(!is_well_formed_payload(&bad), "{bad}");
    let opened = open_item(&bad, &dek(), BOX, UID);
    assert_eq!(opened, Err(DecryptError::Malformed), "{bad}");
  }
}

/// A row's format shows in its contents alone.
#[test]
fn the_two_formats_are_never_confused() {
  let old = vault_core::crypto::BoxKey::derive("k");
  let old = vault_core::crypto::encrypt("x", &old, [1; 16]);
  let new = item("a", "b");
  assert!(vault_core::crypto::is_well_formed(&old) && !is_well_formed_payload(&old));
  assert!(is_well_formed_payload(&new) && !vault_core::crypto::is_well_formed(&new));
}

#[test]
fn uids() {
  assert_eq!(uid([0xab; UID_LEN]), "ab".repeat(16));
  assert!(is_uid(UID));
  for bad in [
    "",
    &UID[1..],
    &UID.to_uppercase(),
    &format!("{UID}0"),
    &UID.replace('0', "g"),
    &"é".repeat(16),
  ] {
    assert!(!is_uid(bad), "{bad}");
    let sealed = seal_item_checked("a", "b", &dek(), BOX, bad, [0; NONCE_LEN]);
    assert_eq!(sealed, None);
    let sealed = seal_item_checked("a", "b", &dek(), bad, UID, [0; NONCE_LEN]);
    assert_eq!(sealed, None);
    let params = KdfParams::default();
    let wrapped = wrap_dek_checked(&dek(), &kek(), bad, params, [1; 16], [2; 24]);
    assert_eq!(wrapped, None);
  }
}

#[test]
fn revisions_are_the_nonces() {
  let a = item("a", "b");
  let b = seal_item_checked("a", "b", &dek(), BOX, UID, [6; NONCE_LEN]).unwrap();
  assert_eq!(payload_revision(&a), STANDARD.encode([5; NONCE_LEN]));
  assert_ne!(payload_revision(&a), payload_revision(&b));
  for short in ["", "AAAA", &"é".repeat(20)] {
    let _ = payload_revision(short);
  }
}
