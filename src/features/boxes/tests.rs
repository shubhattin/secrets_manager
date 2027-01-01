//! [`rules`](super::rules) without a database, and the same through Postgres if
//! `TEST_DATABASE_URL` names one that may be written to (never a real one):
//!
//! ```sh
//! createdb secrets_test
//! TEST_DATABASE_URL=postgresql://localhost/secrets_test cargo test --lib boxes
//! ```

use vault_core::api::*;
use vault_core::crypto::v2::{self, BoxDek, KdfParams, Kek, KeyEnvelope};
use vault_core::crypto::{BoxKey, encrypt};

use super::rules::*;
use super::same_name;

const BOX: &str = "000102030405060708090a0b0c0d0e0f";

fn v1(text: &str, iv: u8) -> Sealed {
  let key = BoxKey::derive("old");
  Sealed::V1(SealedV1 {
    description_encrypted: encrypt(text, &key, [iv; 16]),
    text_encrypted: encrypt(text, &key, [iv + 1; 16]),
  })
}

fn uid(n: u8) -> String {
  v2::uid([n; 16])
}

fn new_v2(uid_of: u8, nonce: u8) -> SealedV2 {
  let (dek, item_uid) = (BoxDek::new([1; 32]), uid(uid_of));
  let payload = v2::seal_item_checked("a", "b", &dek, BOX, &item_uid, [nonce; 24]).unwrap();
  SealedV2 { item_uid, payload }
}

fn envelope(n: u8) -> String {
  let (dek, kek) = (BoxDek::new([n; 32]), Kek::new([n; 32]));
  let params = KdfParams::default();
  let envelope = v2::wrap_dek_checked(&dek, &kek, BOX, params, [n; 16], [n; 24]);
  envelope.unwrap().to_stored()
}

fn rev(envelope: &str) -> Option<String> {
  Some(KeyEnvelope::parse(envelope).unwrap().envelope_revision())
}

fn v1_box(items: Vec<Sealed>) -> Current {
  boxed(V1, None, items)
}

fn v2_box(envelope: Option<String>, items: Vec<SealedV2>) -> Current {
  boxed(V2, envelope, items.into_iter().map(Sealed::V2).collect())
}

/// Items get the ids 1, 2, …
fn boxed(version: i16, key_envelope: Option<String>, items: Vec<Sealed>) -> Current {
  let items = (1..).zip(items);
  Current {
    version,
    key_envelope,
    items: items.map(|(id, sealed)| Item { id, sealed }).collect(),
  }
}

fn add_v2(sealed: SealedV2, initial: Option<String>, expected: Option<String>) -> AddItem {
  AddItem {
    known: Vec::new(),
    sealed: Sealed::V2(sealed),
    initial_envelope: initial,
    expected_envelope_rev: expected,
  }
}

fn add_v1(sealed: Sealed, known: Vec<(i32, String)>) -> AddItem {
  AddItem {
    known,
    sealed,
    initial_envelope: None,
    expected_envelope_rev: None,
  }
}

fn edit(id: i32, base: &Sealed, to: Option<Sealed>, expected: Option<String>) -> Change {
  Change {
    id,
    base: base.revision(),
    expected_envelope_rev: expected,
    to,
  }
}

fn replacing(id: i32, base: &Sealed, sealed: SealedV2) -> ReplaceItem {
  ReplaceItem {
    id,
    base: base.revision(),
    sealed,
  }
}

fn rekey(expected: Option<String>) -> Why {
  Why::Rekey {
    expected_envelope_rev: expected,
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
  let first = new_v2(1, 1);
  let inserted = Ok(Add::Insert {
    sealed: Sealed::V2(first.clone()),
    envelope: Some(envelope(1)),
  });
  let request = || add_v2(first.clone(), Some(envelope(1)), None);
  assert_eq!(add(&v2_box(None, vec![]), request()), inserted);
  // An empty box from before v2 starts over as a v2 box.
  assert_eq!(add(&v1_box(vec![]), request()), inserted);

  for (initial, expected) in [(None, None), (None, rev(&envelope(1)))] {
    let refused = add(
      &v2_box(None, vec![]),
      add_v2(first.clone(), initial, expected),
    );
    assert_eq!(refused, Err(Refusal::Changed));
  }
}

#[test]
fn later_items_name_the_current_envelope() {
  let current = v2_box(Some(envelope(1)), vec![new_v2(1, 1)]);
  let second = || new_v2(2, 2);
  let inserted = Ok(Add::Insert {
    sealed: Sealed::V2(second()),
    envelope: None,
  });
  let with_rev = add(&current, add_v2(second(), None, rev(&envelope(1))));
  assert_eq!(with_rev, inserted);
  // Two saves into an empty box, where the answer to the first got lost.
  let with_same = add(&current, add_v2(second(), Some(envelope(1)), None));
  assert_eq!(with_same, inserted);
  for (initial, expected) in [
    (None, None),
    (None, rev(&envelope(2))),
    (Some(envelope(2)), None),
    (Some(envelope(2)), rev(&envelope(1))),
  ] {
    let refused = add(&current, add_v2(second(), initial, expected));
    assert_eq!(refused, Err(Refusal::Changed));
  }
}

#[test]
fn adding_again_is_a_retry() {
  let item = new_v2(1, 1);
  let current = v2_box(Some(envelope(1)), vec![item.clone()]);
  let present = Ok(Add::Present(current.items[0].clone()));
  let again = add_v2(item.clone(), Some(envelope(1)), None);
  assert_eq!(add(&current, again), present);
  // The same uid with other contents is not.
  let clash = add_v2(new_v2(1, 9), None, rev(&envelope(1)));
  assert_eq!(add(&current, clash), Err(Refusal::Changed));
}

#[test]
fn boxes_never_go_back_or_mix() {
  let old = v1("x", 1);
  let new = new_v2(1, 1);
  for current in [
    v2_box(None, vec![]),
    v2_box(Some(envelope(1)), vec![new.clone()]),
  ] {
    let refused = add(&current, add_v1(old.clone(), vec![]));
    assert_eq!(refused, Err(Refusal::Malformed));
  }
  let current = v2_box(Some(envelope(1)), vec![new.clone()]);
  let base = Sealed::V2(new.clone());
  let refused = change(
    &current,
    edit(1, &base, Some(old.clone()), rev(&envelope(1))),
  );
  assert_eq!(refused, Err(Refusal::Malformed));

  let current = v1_box(vec![old.clone()]);
  let single = edit(1, &old, Some(Sealed::V2(new.clone())), None);
  assert_eq!(change(&current, single), Err(Refusal::Malformed));
  let refused = add(&current, add_v2(new.clone(), None, None));
  assert_eq!(refused, Err(Refusal::Malformed));
  let refused = add(&current, add_v2(new, Some(envelope(1)), None));
  assert_eq!(refused, Err(Refusal::Changed));
}

#[test]
fn v1_boxes_work_as_before() {
  let (a, b) = (v1("a", 1), v1("b", 3));
  let current = v1_box(vec![a.clone()]);
  let insert = Ok(Add::Insert {
    sealed: b.clone(),
    envelope: None,
  });
  let known = vec![(1, a.revision())];
  assert_eq!(add(&current, add_v1(b.clone(), known)), insert);
  assert_eq!(
    add(&current, add_v1(b.clone(), vec![])),
    Err(Refusal::Changed)
  );
  assert_eq!(add(&v1_box(vec![]), add_v1(b.clone(), vec![])), insert);
  let present = Ok(Add::Present(current.items[0].clone()));
  assert_eq!(add(&current, add_v1(a.clone(), vec![])), present);

  let write = change(&current, edit(1, &a, Some(b.clone()), None));
  assert_eq!(write, Ok(Action::Write(b.clone())));
  let delete = Action::Delete {
    clear_envelope: false,
  };
  assert_eq!(change(&current, edit(1, &a, None, None)), Ok(delete));
  let stale = change(&current, edit(1, &b, None, None));
  assert_eq!(stale, Err(Refusal::Changed));
}

#[test]
fn edits_and_deletes_need_the_right_base_and_envelope() {
  let (old, other) = (new_v2(1, 1), new_v2(2, 2));
  let current = v2_box(Some(envelope(1)), vec![old.clone(), other.clone()]);
  let base = Sealed::V2(old.clone());
  let to = Sealed::V2(new_v2(1, 5));
  let good = rev(&envelope(1));

  let write = change(&current, edit(1, &base, Some(to.clone()), good.clone()));
  assert_eq!(write, Ok(Action::Write(to.clone())));
  // Already so, whatever the request was based on.
  let retry = change(&current, edit(1, &to, Some(base.clone()), None));
  assert_eq!(retry, Ok(Action::Nothing));

  for to in [Some(to.clone()), None] {
    for (id, base, expected) in [
      (1, &base, None),
      (1, &base, rev(&envelope(2))),
      (
        1,
        &to.clone().unwrap_or(Sealed::V2(new_v2(1, 7))),
        good.clone(),
      ),
      (2, &base, good.clone()),
      (3, &base, good.clone()),
    ] {
      let refused = change(&current, edit(id, base, to.clone(), expected));
      assert_eq!(refused, Err(Refusal::Changed), "{id}");
    }
  }
  // An item can't turn into another one.
  let swapped = Sealed::V2(new_v2(3, 5));
  let refused = change(&current, edit(1, &base, Some(swapped), good.clone()));
  assert_eq!(refused, Err(Refusal::Malformed));

  let one_of_two = Action::Delete {
    clear_envelope: false,
  };
  let deleted = change(&current, edit(1, &base, None, good.clone()));
  assert_eq!(deleted, Ok(one_of_two));
  let last = Action::Delete {
    clear_envelope: true,
  };
  let current = v2_box(Some(envelope(1)), vec![old]);
  assert_eq!(change(&current, edit(1, &base, None, good)), Ok(last));
}

#[test]
fn malformed_data_is_refused() {
  let current = v2_box(None, vec![]);
  let good = new_v2(1, 1);
  let cheap = envelope(1).replace("\"m\":32768", "\"m\":8");
  for (sealed, initial) in [
    (good.clone(), cheap.clone()),
    (good.clone(), "{}".to_owned()),
    (
      SealedV2 {
        item_uid: "A".repeat(32),
        ..good.clone()
      },
      envelope(1),
    ),
    (
      SealedV2 {
        payload: good.payload[..good.payload.len() - 4].to_owned(),
        ..good.clone()
      },
      envelope(1),
    ),
  ] {
    let refused = add(&current, add_v2(sealed, Some(initial), None));
    assert_eq!(refused, Err(Refusal::Malformed));
  }

  let (a, b) = (v1("a", 1), v1("b", 3));
  let current = v1_box(vec![a.clone(), b.clone()]);
  let Sealed::V1(old) = &a else {
    panic!("not v1")
  };
  // In the old format, under a new uid.
  let broken = SealedV2 {
    payload: old.text_encrypted.clone(),
    ..good.clone()
  };
  for (envelope, first, second) in [
    (
      cheap,
      replacing(1, &a, good.clone()),
      replacing(2, &b, new_v2(2, 2)),
    ),
    // The same uid, and the same item, twice.
    (
      envelope(1),
      replacing(1, &a, good.clone()),
      replacing(2, &b, new_v2(1, 2)),
    ),
    (
      envelope(1),
      replacing(1, &a, good.clone()),
      replacing(1, &a, new_v2(2, 2)),
    ),
    (
      envelope(1),
      replacing(1, &a, broken),
      replacing(2, &b, new_v2(2, 2)),
    ),
  ] {
    for why in [Why::Migrate, rekey(None)] {
      let refused = replace_all(&current, &why, &envelope, &[same(&first), same(&second)]);
      assert_eq!(refused, Err(Refusal::Malformed));
    }
  }
}

fn same(item: &ReplaceItem) -> ReplaceItem {
  ReplaceItem {
    id: item.id,
    base: item.base.clone(),
    sealed: item.sealed.clone(),
  }
}

#[test]
fn migrating_takes_exactly_the_items_there_are() {
  let (a, b) = (v1("a", 1), v1("b", 3));
  let current = v1_box(vec![a.clone(), b.clone()]);
  let first = || replacing(1, &a, new_v2(1, 1));
  let second = || replacing(2, &b, new_v2(2, 2));
  let migrate = |current: &Current, items: &[ReplaceItem]| {
    replace_all(current, &Why::Migrate, &envelope(1), items)
  };
  let all = Ok(Replace::All {
    envelope: envelope(1),
  });
  assert_eq!(migrate(&current, &[first(), second()]), all);
  for items in [
    vec![],
    vec![first()],
    vec![first(), replacing(3, &b, new_v2(2, 2))],
    vec![first(), replacing(2, &a, new_v2(2, 2))],
    vec![first(), second(), replacing(3, &b, new_v2(3, 3))],
  ] {
    assert_eq!(migrate(&current, &items), Err(Refusal::Changed));
  }

  let done = v2_box(Some(envelope(1)), vec![new_v2(1, 1), new_v2(2, 2)]);
  assert_eq!(migrate(&done, &[first(), second()]), Ok(Replace::Nothing));
  for other in [Some(envelope(2)), None] {
    let done = v2_box(other, vec![]);
    let refused = migrate(&done, &[first(), second()]);
    assert_eq!(refused, Err(Refusal::AlreadyMigrated));
  }
}

/// Only a first item may give a box an envelope.
#[test]
fn empty_boxes_get_no_envelope() {
  let empty = v1_box(vec![]);
  for why in [Why::Migrate, rekey(None)] {
    let refused = replace_all(&empty, &why, &envelope(1), &[]);
    assert_eq!(refused, Err(Refusal::Changed));
  }
  let refused = replace_all(&v2_box(None, vec![]), &rekey(None), &envelope(1), &[]);
  assert_eq!(refused, Err(Refusal::Changed));
  let odd = v2_box(Some(envelope(1)), vec![]);
  let refused = replace_all(&odd, &rekey(rev(&envelope(1))), &envelope(2), &[]);
  assert_eq!(refused, Err(Refusal::Changed));
}

#[test]
fn rekeying_needs_the_current_envelope() {
  let old = new_v2(1, 1);
  let current = v2_box(Some(envelope(1)), vec![old.clone()]);
  let base = Sealed::V2(old);
  let items = [replacing(1, &base, new_v2(1, 9))];
  let all = Ok(Replace::All {
    envelope: envelope(2),
  });
  let good = rekey(rev(&envelope(1)));
  assert_eq!(replace_all(&current, &good, &envelope(2), &items), all);
  for expected in [None, rev(&envelope(3))] {
    let refused = replace_all(&current, &rekey(expected), &envelope(2), &items);
    assert_eq!(refused, Err(Refusal::Changed));
  }
  let refused = replace_all(&current, &good, &envelope(2), &[]);
  assert_eq!(refused, Err(Refusal::Changed));
  let renamed = [replacing(1, &base, new_v2(5, 9))];
  let refused = replace_all(&current, &good, &envelope(2), &renamed);
  assert_eq!(refused, Err(Refusal::Malformed));

  let params = KdfParams::default();
  let (dek, kek, other) = (BoxDek::new([2; 32]), Kek::new([2; 32]), uid(9));
  let other = v2::wrap_dek_checked(&dek, &kek, &other, params, [2; 16], [2; 24]).unwrap();
  let refused = replace_all(&current, &good, &other.to_stored(), &items);
  assert_eq!(refused, Err(Refusal::Malformed));

  // A v1 box goes straight to v2, and has no envelope to name.
  let a = v1("a", 1);
  let current = v1_box(vec![a.clone()]);
  let items = [replacing(1, &a, new_v2(1, 1))];
  let upgraded = replace_all(&current, &rekey(None), &envelope(2), &items);
  assert_eq!(upgraded, all);
  let refused = replace_all(&current, &good, &envelope(2), &items);
  assert_eq!(refused, Err(Refusal::Changed));
}

/// Through Postgres. Each test has its own user, and removes their boxes at the end.
mod database {
  use migration::{Migrator, MigratorTrait};
  use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Statement};
  use tokio::sync::OnceCell;

  use super::*;
  use crate::entities::{categories, items};
  use crate::features::boxes::{apply, insert, replace};
  use crate::utils::db::{DbPool, connect};

  static MIGRATED: OnceCell<()> = OnceCell::const_new();

  async fn database() -> Option<DbPool> {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
      eprintln!("skipped: TEST_DATABASE_URL isn't set");
      return None;
    };
    let db = connect(&url).await.unwrap();
    MIGRATED
      .get_or_init(async || {
        Migrator::up(&db, None).await.unwrap();
        // Once more on top of itself: every statement is idempotent.
        db.execute_unprepared("DELETE FROM seaql_migrations WHERE version LIKE 'm20270101%'")
          .await
          .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let refused = Migrator::down(&db, None).await.unwrap_err();
        assert!(refused.to_string().contains("refusing"), "{refused}");
      })
      .await;
    Some(db)
  }

  async fn cleanup(db: &DbPool, user: &str) {
    categories::Entity::delete_many()
      .filter(categories::Column::UserId.eq(user))
      .exec(db)
      .await
      .unwrap();
  }

  /// A box as the app before v2 made it: none of the new columns are named.
  async fn old_box(db: &DbPool, user: &str, contents: &[&Sealed]) -> (i32, Vec<i32>) {
    let id = |sql: &str, values: Vec<sea_orm::Value>| {
      Statement::from_sql_and_values(sea_orm::DbBackend::Postgres, sql, values)
    };
    let new_box = id(
      "INSERT INTO categories (user_id, description) VALUES ($1, 'Old') RETURNING id",
      vec![user.into()],
    );
    let row = db.query_one_raw(new_box).await.unwrap().unwrap();
    let box_id: i32 = row.try_get("", "id").unwrap();
    let mut ids = Vec::new();
    for sealed in contents {
      let Sealed::V1(old) = sealed else {
        panic!("not v1")
      };
      let item = id(
        "INSERT INTO items (category_id, description_encrypted, text_encrypted) \
         VALUES ($1, $2, $3) RETURNING id",
        vec![
          box_id.into(),
          old.description_encrypted.clone().into(),
          old.text_encrypted.clone().into(),
        ],
      );
      let row = db.query_one_raw(item).await.unwrap().unwrap();
      ids.push(row.try_get("", "id").unwrap());
    }
    (box_id, ids)
  }

  async fn stored(db: &DbPool, box_id: i32) -> (categories::Model, Vec<items::Model>) {
    let row = categories::Entity::find_by_id(box_id).one(db).await;
    let mut items = items::Entity::find()
      .filter(items::Column::CategoryId.eq(box_id))
      .all(db)
      .await
      .unwrap();
    items.sort_by_key(|item| item.id);
    (row.unwrap().unwrap(), items)
  }

  #[tokio::test]
  async fn an_old_box_is_migrated_then_rekeyed() {
    let Some(db) = database().await else { return };
    let user = "test-migrate";
    cleanup(&db, user).await;
    let (a, b) = (v1("a", 1), v1("b", 3));
    let (id, ids) = old_box(&db, user, &[&a, &b]).await;
    let before = stored(&db, id).await;
    assert_eq!(
      (before.0.crypto_version, &before.0.key_envelope),
      (1, &None)
    );

    let items = || {
      vec![
        replacing(ids[0], &a, new_v2(1, 1)),
        replacing(ids[1], &b, new_v2(2, 2)),
      ]
    };
    // Anything wrong with one item leaves the others as they are, too.
    let mut stale = items();
    stale[1].base = a.revision();
    let run = |user: &'static str, why: Why, n: u8, items| {
      let db = db.clone();
      async move { replace(&db, user, id, why, &envelope(n), items).await }
    };
    let refused = run(user, Why::Migrate, 1, stale).await;
    assert_eq!(refused, Err(Refusal::Changed));
    let refused = run("test-someone-else", Why::Migrate, 1, items()).await;
    assert_eq!(refused, Err(Refusal::NoSuchBox));
    assert_eq!(stored(&db, id).await, before);

    assert_eq!(run(user, Why::Migrate, 1, items()).await, Ok(()));
    let (row, rows) = stored(&db, id).await;
    assert_eq!(
      (row.crypto_version, row.key_envelope),
      (2, Some(envelope(1)))
    );
    for (row, new) in rows.iter().zip(items()) {
      assert_eq!(row.crypto_version, 2);
      assert_eq!(row.description_encrypted, "");
      assert_eq!(row.text_encrypted, "");
      assert_eq!(row.item_uid.as_ref(), Some(&new.sealed.item_uid));
      assert_eq!(row.payload.as_ref(), Some(&new.sealed.payload));
    }
    // A retry is fine, a second tab's migration isn't.
    assert_eq!(run(user, Why::Migrate, 1, items()).await, Ok(()));
    let refused = run(user, Why::Migrate, 2, items()).await;
    assert_eq!(refused, Err(Refusal::AlreadyMigrated));

    // Neither is anything from a tab that still has the old items.
    let old_add = add_v1(v1("c", 5), vec![(ids[0], a.revision())]);
    let refused = insert(&db, user, id, old_add).await;
    assert_eq!(refused, Err(Refusal::Malformed));
    let old_edit = edit(ids[0], &a, Some(v1("c", 5)), None);
    let refused = apply(&db, user, id, old_edit).await;
    assert_eq!(refused, Err(Refusal::Malformed));
    let refused = apply(&db, user, id, edit(ids[0], &a, None, None)).await;
    assert_eq!(refused, Err(Refusal::Changed));

    let rekeyed = || {
      vec![
        replacing(ids[0], &Sealed::V2(new_v2(1, 1)), new_v2(1, 11)),
        replacing(ids[1], &Sealed::V2(new_v2(2, 2)), new_v2(2, 12)),
      ]
    };
    let refused = run(user, rekey(rev(&envelope(9))), 3, rekeyed()).await;
    assert_eq!(refused, Err(Refusal::Changed));
    let good = || rekey(rev(&envelope(1)));
    assert_eq!(run(user, good(), 3, rekeyed()).await, Ok(()));
    assert_eq!(run(user, good(), 3, rekeyed()).await, Ok(()));
    let (row, rows) = stored(&db, id).await;
    assert_eq!(row.key_envelope, Some(envelope(3)));
    assert_eq!(rows[0].payload, Some(new_v2(1, 11).payload));

    // A tab from before the new passkey.
    let late = add_v2(new_v2(7, 7), None, rev(&envelope(1)));
    let refused = insert(&db, user, id, late).await;
    assert_eq!(refused, Err(Refusal::Changed));
    cleanup(&db, user).await;
  }

  #[tokio::test]
  async fn a_new_box_gets_its_envelope_and_loses_it_with_its_last_item() {
    let Some(db) = database().await else { return };
    let user = "test-new";
    cleanup(&db, user).await;
    // An empty old box: same path as a new one, plus the change of version.
    let (id, _) = old_box(&db, user, &[]).await;
    let first = || add_v2(new_v2(1, 1), Some(envelope(1)), None);
    let item = insert(&db, user, id, first()).await.unwrap();
    assert_eq!(item.sealed, Sealed::V2(new_v2(1, 1)));
    assert_eq!(insert(&db, user, id, first()).await, Ok(item.clone()));
    let (row, rows) = stored(&db, id).await;
    assert_eq!(
      (row.crypto_version, row.key_envelope),
      (2, Some(envelope(1)))
    );
    assert_eq!(rows.len(), 1);

    let good = || rev(&envelope(1));
    let to = Sealed::V2(new_v2(1, 2));
    let change = || edit(item.id, &item.sealed, Some(to.clone()), good());
    assert_eq!(apply(&db, user, id, change()).await, Ok(()));
    assert_eq!(apply(&db, user, id, change()).await, Ok(()));
    let stale = edit(item.id, &item.sealed, None, good());
    assert_eq!(apply(&db, user, id, stale).await, Err(Refusal::Changed));
    let delete = edit(item.id, &to, None, good());
    assert_eq!(apply(&db, user, id, delete).await, Ok(()));
    let (row, rows) = stored(&db, id).await;
    assert_eq!((row.crypto_version, row.key_envelope), (2, None));
    assert!(rows.is_empty());
    cleanup(&db, user).await;
  }

  /// Of two tabs that upgrade a box at the same moment, one wins, whole.
  #[tokio::test]
  async fn only_one_of_two_migrations_wins() {
    let Some(db) = database().await else { return };
    let user = "test-race";
    cleanup(&db, user).await;
    for _ in 0..10 {
      let (a, b) = (v1("a", 1), v1("b", 3));
      let (id, ids) = old_box(&db, user, &[&a, &b]).await;
      let tab = |n: u8| {
        let items = vec![
          replacing(ids[0], &a, new_v2(n, n)),
          replacing(ids[1], &b, new_v2(n + 1, n + 1)),
        ];
        let db = db.clone();
        async move { replace(&db, user, id, Why::Migrate, &envelope(n), items).await }
      };
      let (one, two) = tokio::join!(tab(1), tab(5));
      let winner = match (one, two) {
        (Ok(()), Err(Refusal::AlreadyMigrated)) => 1,
        (Err(Refusal::AlreadyMigrated), Ok(())) => 5,
        other => panic!("{other:?}"),
      };
      let (row, rows) = stored(&db, id).await;
      assert_eq!(row.key_envelope, Some(envelope(winner)));
      assert_eq!(rows[0].item_uid, Some(uid(winner)));
      assert_eq!(rows[1].item_uid, Some(uid(winner + 1)));
    }
    cleanup(&db, user).await;
  }
}
