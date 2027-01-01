//! [`rules`](super::rules) without a database, and the same through Postgres if
//! `TEST_DATABASE_URL` names one that may be written to (never a real one):
//!
//! ```sh
//! createdb secrets_test
//! TEST_DATABASE_URL=postgresql://localhost/secrets_test cargo test --lib boxes
//! ```

use vault_core::api::*;
use vault_core::crypto::v2::{self, BoxDek, KdfParams, Kek, KeyEnvelope};

use super::rules::*;
use super::same_name;

const BOX: &str = "000102030405060708090a0b0c0d0e0f";

fn uid(n: u8) -> String {
  v2::uid([n; 16])
}

fn sealed(uid_of: u8, nonce: u8) -> Sealed {
  let (dek, item_uid) = (BoxDek::new([1; 32]), uid(uid_of));
  let payload = v2::seal_item_checked("a", "b", &dek, BOX, &item_uid, [nonce; 24]).unwrap();
  Sealed { item_uid, payload }
}

fn envelope(n: u8) -> String {
  envelope_of(BOX, n)
}

fn envelope_of(box_uid: &str, n: u8) -> String {
  let (dek, kek) = (BoxDek::new([n; 32]), Kek::new([n; 32]));
  let params = KdfParams::default();
  let envelope = v2::wrap_dek_checked(&dek, &kek, box_uid, params, [n; 16], [n; 24]);
  envelope.unwrap().to_stored()
}

fn rev(envelope: &str) -> String {
  KeyEnvelope::parse(envelope).unwrap().envelope_revision()
}

/// Items get the ids 1, 2, …
fn boxed(key_envelope: Option<String>, items: Vec<Sealed>) -> Current {
  Current {
    key_envelope,
    items: (1..)
      .zip(items)
      .map(|(id, sealed)| Item {
        id,
        sealed,
        created_at: None,
        updated_at: None,
      })
      .collect(),
  }
}

fn add_req(sealed: Sealed, initial: Option<String>, expected: Option<String>) -> AddItem {
  AddItem {
    sealed,
    initial_envelope: initial,
    expected_envelope_rev: expected,
  }
}

fn edit(id: i32, base: &Sealed, to: Option<Sealed>, expected: String) -> Change {
  Change {
    id,
    base: base.revision(),
    expected_envelope_rev: expected,
    to,
  }
}

fn replacing(id: i32, base: &Sealed, sealed: Sealed) -> ReplaceItem {
  ReplaceItem {
    id,
    base: base.revision(),
    sealed,
  }
}

#[test]
fn names_are_confirmed_regardless_of_spacing() {
  assert!(same_name("Work mail", " Work  mail "));
  assert!(!same_name("work mail", "Work mail"));
  assert!(!same_name("", "Work mail"));
}

#[test]
fn the_first_item_brings_the_envelope() {
  let first = sealed(1, 1);
  let inserted = Ok(Add::Insert {
    sealed: first.clone(),
    envelope: Some(envelope(1)),
  });
  let request = || add_req(first.clone(), Some(envelope(1)), None);
  assert_eq!(add(&boxed(None, vec![]), request()), inserted);

  // Without an envelope an empty box refuses the item.
  assert_eq!(
    add(&boxed(None, vec![]), add_req(first.clone(), None, None)),
    Err(Refusal::Changed)
  );
  // Two tabs choosing a passkey at once: the second is refused.
  let box_with_first = boxed(Some(envelope(1)), vec![first.clone()]);
  let other = add_req(sealed(2, 2), Some(envelope(2)), None);
  assert_eq!(add(&box_with_first, other), Err(Refusal::Changed));
  // Adding a second item with the same initial envelope is allowed.
  let second = add_req(sealed(2, 2), Some(envelope(1)), None);
  assert_eq!(
    add(&box_with_first, second),
    Ok(Add::Insert {
      sealed: sealed(2, 2),
      envelope: None,
    })
  );
}

#[test]
fn later_items_name_the_current_envelope() {
  let first = sealed(1, 1);
  let second = sealed(2, 2);
  let current = boxed(Some(envelope(1)), vec![first.clone()]);

  assert_eq!(
    add(
      &current,
      add_req(second.clone(), None, Some(rev(&envelope(1))))
    ),
    Ok(Add::Insert {
      sealed: second.clone(),
      envelope: None,
    })
  );
  // Stale envelope revision is refused.
  assert_eq!(
    add(
      &current,
      add_req(second.clone(), None, Some(rev(&envelope(2))))
    ),
    Err(Refusal::Changed)
  );
  assert_eq!(
    add(&current, add_req(second, None, None)),
    Err(Refusal::Changed)
  );
  // Duplicate item_uid with different ciphertext is refused.
  let dup = sealed(1, 9);
  assert_eq!(
    add(&current, add_req(dup, None, Some(rev(&envelope(1))))),
    Err(Refusal::Changed)
  );
}

#[test]
fn adding_again_is_a_retry() {
  let first = sealed(1, 1);
  let current = boxed(Some(envelope(1)), vec![first.clone()]);
  let retry = add_req(first.clone(), Some(envelope(1)), None);
  assert_eq!(
    add(&current, retry),
    Ok(Add::Present(current.items[0].clone()))
  );
}

#[test]
fn edits_and_deletes_need_the_right_base_and_envelope() {
  let (a, b) = (sealed(1, 1), sealed(2, 2));
  let a2 = sealed(1, 11);
  let env1 = envelope(1);
  let env2 = envelope(2);
  let two = boxed(Some(env1.clone()), vec![a.clone(), b.clone()]);
  let one = boxed(Some(env1.clone()), vec![a.clone()]);

  // Good edit
  assert_eq!(
    change(&two, edit(1, &a, Some(a2.clone()), rev(&env1))),
    Ok(Action::Write(a2.clone()))
  );
  // Retry of already-applied edit
  let after_edit = boxed(Some(env1.clone()), vec![a2.clone(), b.clone()]);
  assert_eq!(
    change(&after_edit, edit(1, &a, Some(a2.clone()), rev(&env1))),
    Ok(Action::Nothing(after_edit.items[0].clone()))
  );
  // Wrong base or wrong envelope revision
  assert_eq!(
    change(&two, edit(1, &b, Some(a2.clone()), rev(&env1))),
    Err(Refusal::Changed)
  );
  assert_eq!(
    change(&two, edit(1, &a, Some(a2.clone()), rev(&env2))),
    Err(Refusal::Changed)
  );
  // Changing item_uid is refused as malformed
  assert_eq!(
    change(&two, edit(1, &a, Some(sealed(9, 11)), rev(&env1))),
    Err(Refusal::Malformed)
  );
  // Deleting one of two keeps the envelope; deleting the last clears it.
  assert_eq!(
    change(&two, edit(1, &a, None, rev(&env1))),
    Ok(Action::Delete {
      clear_envelope: false,
    })
  );
  assert_eq!(
    change(&one, edit(1, &a, None, rev(&env1))),
    Ok(Action::Delete {
      clear_envelope: true,
    })
  );
}

#[test]
fn rekeying_needs_the_current_envelope_and_exact_items() {
  let (a, b) = (sealed(1, 1), sealed(2, 2));
  let (a2, b2) = (sealed(1, 11), sealed(2, 12));
  let (env1, env2) = (envelope(1), envelope(2));
  let current = boxed(Some(env1.clone()), vec![a.clone(), b.clone()]);
  let all = vec![replacing(1, &a, a2.clone()), replacing(2, &b, b2.clone())];

  assert_eq!(
    replace_all(&current, &rev(&env1), &env2, &all),
    Ok(Replace::All {
      envelope: env2.clone(),
    })
  );
  // Retry after already committed
  let after = boxed(Some(env2.clone()), vec![a2.clone(), b2.clone()]);
  assert_eq!(
    replace_all(&after, &rev(&env1), &env2, &all),
    Ok(Replace::Nothing)
  );
  // Wrong expected envelope revision
  assert_eq!(
    replace_all(&current, &rev(&env2), &env2, &all),
    Err(Refusal::Changed)
  );
  // Missing an item
  assert_eq!(
    replace_all(&current, &rev(&env1), &env2, &all[..1]),
    Err(Refusal::Changed)
  );
  // Changing box_uid on rekey is refused
  let other_box_env = envelope_of(&uid(99), 2);
  assert_eq!(
    replace_all(&current, &rev(&env1), &other_box_env, &all),
    Err(Refusal::Malformed)
  );
  // Changing an item_uid on rekey is refused
  let bad_uid = vec![replacing(1, &a, sealed(88, 11)), replacing(2, &b, b2)];
  assert_eq!(
    replace_all(&current, &rev(&env1), &env2, &bad_uid),
    Err(Refusal::Malformed)
  );
}

#[test]
fn empty_boxes_get_no_envelope() {
  let empty = boxed(None, vec![]);
  assert_eq!(
    replace_all(&empty, "", &envelope(1), &[]),
    Err(Refusal::Changed)
  );
  let bad_empty = boxed(Some(envelope(1)), vec![]);
  assert_eq!(
    replace_all(&bad_empty, &rev(&envelope(1)), &envelope(2), &[]),
    Err(Refusal::Changed)
  );
}

#[test]
fn malformed_data_is_refused() {
  let good = sealed(1, 1);
  let env1 = envelope(1);
  let current = boxed(Some(env1.clone()), vec![good.clone()]);

  for bad in [
    Sealed {
      item_uid: "not-a-uid".to_owned(),
      payload: good.payload.clone(),
    },
    Sealed {
      item_uid: good.item_uid.clone(),
      payload: "AAAA".to_owned(),
    },
    Sealed {
      item_uid: good.item_uid.clone(),
      payload: format!("v2:{}", good.payload),
    },
    Sealed {
      item_uid: good.item_uid.clone(),
      payload: format!("{}-{}", &good.payload[..32], &good.payload[32..]),
    },
  ] {
    assert_eq!(
      add(&current, add_req(bad.clone(), None, Some(rev(&env1)))),
      Err(Refusal::Malformed)
    );
    assert_eq!(
      change(&current, edit(1, &good, Some(bad), rev(&env1))),
      Err(Refusal::Malformed)
    );
  }
  assert_eq!(
    add(
      &boxed(None, vec![]),
      add_req(good, Some("not-json".to_owned()), None)
    ),
    Err(Refusal::Malformed)
  );
}

#[cfg(test)]
mod database {
  use migration::{Migrator, MigratorTrait};
  use sea_orm::{ActiveModelTrait, ActiveValue::Set, EntityTrait};

  use super::*;
  use crate::entities::{categories, items};
  use crate::features::boxes::{apply_delete, apply_edit, export, insert, replace};
  use crate::utils::db::{DbPool, connect};

  async fn test_db() -> Option<DbPool> {
    let url = std::env::var("TEST_DATABASE_URL").ok()?;
    let db = connect(&url).await.expect("connect to TEST_DATABASE_URL");
    Migrator::up(&db, None).await.expect("migrate test db");
    Some(db)
  }

  #[tokio::test]
  async fn lifecycle_envelopes_and_timestamps_work() {
    let Some(db) = test_db().await else { return };
    // Simulate a legacy pre-timestamp box (created_at/updated_at = NULL).
    let row = categories::ActiveModel {
      user_id: Set("test-user".to_owned()),
      description: Set("Timestamps".to_owned()),
      created_at: Set(None),
      updated_at: Set(None),
      ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();
    let box_id = row.id;
    assert_eq!(row.created_at, None);
    assert_eq!(row.updated_at, None);

    // First item brings the envelope and stamps both item and box updated_at.
    let first = sealed(1, 1);
    let env1 = envelope(1);
    let item = insert(
      &db,
      "test-user",
      box_id,
      add_req(first.clone(), Some(env1.clone()), None),
    )
    .await
    .unwrap();
    assert!(item.created_at.is_some());
    assert_eq!(item.created_at, item.updated_at);
    let cat = categories::Entity::find_by_id(box_id)
      .one(&db)
      .await
      .unwrap()
      .unwrap();
    assert_eq!(cat.key_envelope.as_deref(), Some(env1.as_str()));
    assert_eq!(cat.created_at, None);
    assert!(cat.updated_at.is_some());

    // Edit updates item.updated_at and box.updated_at without changing item.created_at.
    let first_edited = sealed(1, 2);
    let edited = apply_edit(
      &db,
      "test-user",
      box_id,
      edit(item.id, &first, Some(first_edited.clone()), rev(&env1)),
    )
    .await
    .unwrap();
    assert_eq!(edited.created_at, item.created_at);
    assert!(edited.updated_at >= item.updated_at);

    // Rekey updates box.updated_at while preserving item timestamps.
    let env2 = envelope(2);
    let first_rekeyed = sealed(1, 3);
    let stamp = replace(
      &db,
      "test-user",
      box_id,
      &rev(&env1),
      &env2,
      vec![replacing(item.id, &first_edited, first_rekeyed.clone())],
    )
    .await
    .unwrap();
    assert!(stamp.updated_at >= edited.updated_at.unwrap());
    let stored = items::Entity::find_by_id(item.id)
      .one(&db)
      .await
      .unwrap()
      .unwrap();
    assert_eq!(
      stored.updated_at.map(|t| t.timestamp_millis()),
      edited.updated_at
    );

    // An export reads the box as stored, and only for its owner.
    let exported = export(&db, "test-user", box_id).await.unwrap();
    assert_eq!(exported.name, "Timestamps");
    assert_eq!(exported.key_envelope.as_deref(), Some(env2.as_str()));
    assert_eq!(exported.items.len(), 1);
    assert_eq!(exported.items[0].sealed, first_rekeyed);
    assert_eq!(
      export(&db, "someone-else", box_id).await,
      Err(Refusal::NoSuchBox)
    );

    // Deleting the last item clears the envelope.
    apply_delete(
      &db,
      "test-user",
      box_id,
      edit(item.id, &first_rekeyed, None, rev(&env2)),
    )
    .await
    .unwrap();
    let cat = categories::Entity::find_by_id(box_id)
      .one(&db)
      .await
      .unwrap()
      .unwrap();
    assert_eq!(cat.key_envelope, None);

    categories::Entity::delete_by_id(box_id)
      .exec(&db)
      .await
      .unwrap();
  }
}
