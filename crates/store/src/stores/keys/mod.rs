use async_trait::async_trait;
use pgcore::probe::describe_driver_error;
use saffui_core::keys::store::KeyStore;
use saffui_core::keys::{KeyStatus, MAX_SIGNING_KEYS, SealedSigningKey, SigningKey};
use saffui_core::ports::crypto::{KeyAlgorithm, SignatureAlgorithm, WrappedDataKey};
use saffui_core::ports::storage::StorageError;
use time::OffsetDateTime;
use tokio_postgres::Row;
use uuid::Uuid;

use crate::query::bind::{Built, col};
use crate::query::criteria::Criteria;
use crate::query::ident::Column;
use crate::query::insert::Insert;
use crate::query::list_query::ListQuery;
use crate::query::select::{Select, SortDirection};
use crate::schema::{realm_data_keys, signing_keys};
use crate::work::PgUnitOfWork;

const DATA_KEY: &[Column] = &[realm_data_keys::GENERATION, realm_data_keys::WRAPPED];

/// Constant SQL: the newest data key of the realm and, by the key of its
/// row, the sealed secret of its pairwise subjects: one statement where a
/// token of a pairwise client is signed, as the data key alone is read for
/// another.
const READ_DATA_KEY_AND_SUBJECT_SECRET: &str = "
    SELECT data_key.generation, data_key.wrapped, secret.sealed_secret
    FROM (SELECT 1) AS one
    LEFT JOIN LATERAL (
        SELECT generation, wrapped FROM realm_data_keys
        WHERE tenant_id = $1 AND realm_id = $2
        ORDER BY generation DESC LIMIT 1) AS data_key ON true
    LEFT JOIN subject_secrets AS secret
      ON secret.tenant_id = $1 AND secret.realm_id = $2";

/// Constant SQL: the data keys of the realm at the generations asked, one
/// descent of its primary key each. Planned for any values, `= ANY`, or this
/// join without its limit, may read every key of the realm.
const READ_DATA_KEYS: &str = "
    SELECT key.generation, key.wrapped
    FROM unnest($3::int4[]) AS asked(generation)
    CROSS JOIN LATERAL (
        SELECT generation, wrapped FROM realm_data_keys
        WHERE tenant_id = $1 AND realm_id = $2 AND generation = asked.generation
        LIMIT 1) AS key";

/// Constant SQL: one statement writes the secret of the realm. Of two at
/// once, the second waits for the first on the key, then writes nothing.
/// Naming no target, the conflict reads no column.
const INSERT_SUBJECT_SECRET: &str = "
    INSERT INTO subject_secrets (tenant_id, realm_id, sealed_secret, created_at)
    VALUES ($1, $2, $3, $4)
    ON CONFLICT DO NOTHING";
/// The public half of a key: what is verified, published and listed.
const PUBLIC_KEY: &[Column] = &[
    signing_keys::SIGNING_KEY_ID,
    signing_keys::KID,
    signing_keys::ALGORITHM,
    signing_keys::PUBLIC_JWK,
    signing_keys::CREATED_AT,
    signing_keys::STATUS,
];

/// Constant SQL: the data keys of the realm stay locked until the commit, in
/// the order of their generations, and the last is the latest. A rotation
/// waits for them; a read of the keys does not.
const LOCK_SIGNING_KEYS: &str = "
    SELECT generation, wrapped FROM realm_data_keys
    WHERE tenant_id = $1 AND realm_id = $2
    ORDER BY generation
    FOR NO KEY UPDATE";

/// Constant SQL: the one read that carries a private half, of an active key
/// alone, by the index that holds one active key per algorithm.
const READ_ACTIVE_KEYS: &str = "
    SELECT signing_key_id, kid, algorithm, public_jwk, created_at, status, sealed_private_key
    FROM signing_keys
    WHERE tenant_id = $1 AND realm_id = $2 AND status = 'active' AND algorithm = ANY($3)";

/// Constant SQL: the keys [`select_keys`] reads, with the public half of those
/// that sign tokens alone. The others are answered to be counted.
const LIST_TOKEN_KEYS: &str = "
    SELECT signing_key_id, kid, algorithm,
           CASE WHEN algorithm = ANY($4) THEN public_jwk END, created_at, status
    FROM signing_keys
    WHERE tenant_id = $1 AND realm_id = $2
    ORDER BY signing_key_id LIMIT $3";

const RETIRE_SIGNING_KEY: &str = "
    UPDATE signing_keys SET status = 'retired'
    WHERE tenant_id = $1 AND realm_id = $2 AND signing_key_id = $3 AND status = 'active'";

const DELETE_RETIRED_KEY: &str = "
    DELETE FROM signing_keys
    WHERE tenant_id = $1 AND realm_id = $2 AND signing_key_id = $3 AND status = 'retired'";

/// No more than `most` keys of the realm, in the order of the primary key:
/// the server reads as many rows as it answers, however many there are.
fn select_keys(most: &i64) -> Built<'_> {
    Select::from(signing_keys::TABLE, PUBLIC_KEY)
        .sorted_by(signing_keys::SIGNING_KEY_ID, SortDirection::Ascending)
        .limited_to(most)
        .build()
}

/// How many keys of a realm are read at most: one row past the bound tells a
/// realm past it.
fn count_most_read() -> Result<i64, StorageError> {
    i64::try_from(MAX_SIGNING_KEYS + 1).map_err(|_| StorageError::Failed)
}

/// Reads the keys `asked` of a list, oldest first, of a realm that holds no
/// more than it may.
fn read_public_rows(
    rows: &[Row],
    realm: Uuid,
    asked: impl Fn(&str) -> bool,
) -> Result<Vec<SigningKey<KeyAlgorithm>>, StorageError> {
    if rows.len() > MAX_SIGNING_KEYS {
        tracing::error!(%realm, "a realm holds more signing keys than it may");
        return Err(StorageError::Failed);
    }
    let rows = rows.iter().filter(|row| asked(row.get(2)));
    let mut keys = rows.map(read_public_row).collect::<Result<Vec<_>, _>>()?;
    // The identifier breaks the ties of the instant: the order is total.
    keys.sort_by_key(|key| (key.created_at, key.id));
    Ok(keys)
}

/// Reads the public half of a key from the first six columns of a row.
fn read_public_row(row: &Row) -> Result<SigningKey<KeyAlgorithm>, StorageError> {
    // The schema holds both lists: a name unknown here was not written by
    // this binary.
    let (algorithm, status): (String, String) = (row.get(2), row.get(5));
    let unreadable = |error: tokio_postgres::Error| {
        tracing::error!(cause = %describe_driver_error(&error), "a signing key cannot be read");
        StorageError::Failed
    };
    Ok(SigningKey {
        id: row.get(0),
        // Of the types of these three, the database holds values no node reads.
        key_id: row.try_get(1).map_err(unreadable)?,
        algorithm: KeyAlgorithm::parse(&algorithm).ok_or(StorageError::Failed)?,
        status: KeyStatus::parse(&status).ok_or(StorageError::Failed)?,
        public_jwk: row.try_get(3).map_err(unreadable)?,
        created_at: row.try_get(4).map_err(unreadable)?,
    })
}

fn read_data_key_row(row: &Row) -> Result<WrappedDataKey, StorageError> {
    Ok(WrappedDataKey {
        generation: u32::try_from(row.get::<_, i32>(0)).map_err(|_| StorageError::Failed)?,
        wrapped: row.get(1),
    })
}

#[async_trait]
impl KeyStore for PgUnitOfWork {
    async fn insert_data_key(&mut self, key: &WrappedDataKey) -> Result<(), StorageError> {
        let generation = i32::try_from(key.generation).map_err(|_| StorageError::Failed)?;
        let insert = Insert::into(
            realm_data_keys::TABLE,
            vec![
                col(realm_data_keys::GENERATION, &generation),
                col(realm_data_keys::WRAPPED, &key.wrapped),
            ],
        )
        .build();
        self.execute(&insert).await.map(|_| ())
    }

    async fn read_data_key(&mut self) -> Result<Option<WrappedDataKey>, StorageError> {
        // The newest generation is the one that seals.
        let select = Select::from(realm_data_keys::TABLE, DATA_KEY)
            .sorted_by(realm_data_keys::GENERATION, SortDirection::Descending)
            .first_row_only()
            .build();
        self.read_one(&select)
            .await?
            .as_ref()
            .map(read_data_key_row)
            .transpose()
    }

    async fn read_data_key_and_subject_secret(
        &mut self,
    ) -> Result<(Option<WrappedDataKey>, Option<Vec<u8>>), StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(READ_DATA_KEY_AND_SUBJECT_SECRET, &[&tenant, &realm])
            .await?;
        let row = rows.first().ok_or(StorageError::Failed)?;
        let data_key = match row.get::<_, Option<i32>>(0) {
            Some(_) => Some(read_data_key_row(row)?),
            None => None,
        };
        Ok((data_key, row.get(2)))
    }

    async fn read_data_keys(
        &mut self,
        generations: &[u32],
    ) -> Result<Vec<WrappedDataKey>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        // Unreachable from the product, which names 1000 at most: no row holds it.
        let mut generations: Vec<i32> = generations
            .iter()
            .filter_map(|generation| i32::try_from(*generation).ok())
            .collect();
        // The join answers a generation as many times as it is asked.
        generations.sort_unstable();
        generations.dedup();
        let rows = self
            .read_raw(READ_DATA_KEYS, &[&tenant, &realm, &generations])
            .await?;
        rows.iter().map(read_data_key_row).collect()
    }

    async fn insert_sealed_subject_secret(
        &mut self,
        sealed: &[u8],
        now: OffsetDateTime,
    ) -> Result<(), StorageError> {
        let (tenant, realm) = self.scope_keys();
        self.execute_raw(INSERT_SUBJECT_SECRET, &[&tenant, &realm, &sealed, &now])
            .await
            .map(drop)
    }

    async fn insert_signing_key(&mut self, sealed: &SealedSigningKey) -> Result<(), StorageError> {
        let key = &sealed.key;
        let (algorithm, status) = (key.algorithm.name(), key.status.name());
        let insert = Insert::into(
            signing_keys::TABLE,
            vec![
                col(signing_keys::SIGNING_KEY_ID, &key.id),
                col(signing_keys::KID, &key.key_id),
                col(signing_keys::ALGORITHM, &algorithm),
                col(signing_keys::PUBLIC_JWK, &key.public_jwk),
                col(signing_keys::SEALED_PRIVATE_KEY, &sealed.sealed_private_key),
                col(signing_keys::CREATED_AT, &key.created_at),
                col(signing_keys::STATUS, &status),
            ],
        )
        .build();
        self.execute(&insert).await.map(|_| ())
    }

    async fn list_signing_keys(&mut self) -> Result<Vec<SigningKey<KeyAlgorithm>>, StorageError> {
        let (_, realm) = self.scope_keys();
        let rows = self.read_all(&select_keys(&count_most_read()?)).await?;
        read_public_rows(&rows, realm, |_| true)
    }

    async fn list_token_keys(&mut self) -> Result<Vec<SigningKey>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let most = count_most_read()?;
        let names = &SignatureAlgorithm::ALL.map(SignatureAlgorithm::name)[..];
        let rows = self
            .read_raw(LIST_TOKEN_KEYS, &[&tenant, &realm, &most, &names])
            .await?;
        let keys = read_public_rows(&rows, realm, |name| names.contains(&name))?.into_iter();
        Ok(keys.filter_map(SigningKey::into_token_key).collect())
    }

    async fn read_signing_key(
        &mut self,
        key_id: &str,
    ) -> Result<Option<SigningKey<KeyAlgorithm>>, StorageError> {
        let select = Select::from(signing_keys::TABLE, PUBLIC_KEY)
            .filter(Criteria::new().where_equal(signing_keys::KID, &key_id))
            .build();
        self.read_one(&select)
            .await?
            .as_ref()
            .map(read_public_row)
            .transpose()
    }

    async fn count_signing_keys(&mut self) -> Result<usize, StorageError> {
        let total = ListQuery::count(signing_keys::TABLE);
        let counted: i64 = self
            .read_one(&total)
            .await?
            .ok_or(StorageError::Failed)?
            .get(0);
        usize::try_from(counted).map_err(|_| StorageError::Failed)
    }

    async fn read_active_keys(
        &mut self,
        algorithms: &[KeyAlgorithm],
    ) -> Result<Vec<SealedSigningKey>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let names: Vec<&str> = algorithms
            .iter()
            .map(|algorithm| algorithm.name())
            .collect();
        self.read_raw(READ_ACTIVE_KEYS, &[&tenant, &realm, &names])
            .await?
            .iter()
            .map(|row| {
                Ok(SealedSigningKey {
                    key: read_public_row(row)?,
                    sealed_private_key: row.get(6),
                })
            })
            .collect()
    }

    async fn lock_signing_keys(&mut self) -> Result<Option<WrappedDataKey>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let taken = self.read_raw(LOCK_SIGNING_KEYS, &[&tenant, &realm]).await?;
        taken.last().map(read_data_key_row).transpose()
    }

    async fn retire_signing_key(&mut self, id: Uuid) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let retired = self
            .execute_raw(RETIRE_SIGNING_KEY, &[&tenant, &realm, &id])
            .await?;
        Ok(retired == 1)
    }

    async fn delete_retired_key(&mut self, id: Uuid) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let removed = self
            .execute_raw(DELETE_RETIRED_KEY, &[&tenant, &realm, &id])
            .await?;
        Ok(removed == 1)
    }
}

#[cfg(test)]
mod tests {
    use pgcore::APP_ROLE;
    use pgcore::migrate::EMBEDDED;
    use pgcore::testkit::TestDatabase;
    use tokio_postgres::Client;
    use tokio_postgres::types::ToSql;
    use uuid::Uuid;

    use super::{
        LIST_TOKEN_KEYS, READ_ACTIVE_KEYS, READ_DATA_KEY_AND_SUBJECT_SECRET, READ_DATA_KEYS,
        select_keys,
    };

    const TENANT: Uuid = Uuid::from_u128(1);
    const REALM: Uuid = Uuid::from_u128(2);

    /// Whoever lists them counts what is read: what is not is told here.
    #[test]
    fn the_server_sends_no_more_keys_than_are_asked_for() {
        let select = select_keys(&21);

        assert!(select.sql.ends_with(" LIMIT $3"), "{}", select.sql);
        assert_eq!(select.count_values(), 1);
    }

    /// The secret is read by the whole key of its row: the policy of the
    /// table would hide a read by the tenant alone, so it is told here.
    #[test]
    fn the_secret_is_read_by_its_tenant_and_its_realm() {
        let joined = "ON secret.tenant_id = $1 AND secret.realm_id = $2";
        assert!(READ_DATA_KEY_AND_SUBJECT_SECRET.ends_with(joined));
        let scoped = "WHERE tenant_id = $1 AND realm_id = $2 AND generation = asked.generation";
        assert!(READ_DATA_KEYS.contains(scoped), "and the data keys");
    }

    /// A realm whose keys were turned over by the thousand, past any bound
    /// the product holds.
    async fn plant_thousands_of_keys(database: &TestDatabase) -> Client {
        let mut owner = database
            .plan("saffui_owner")
            .connect_directly()
            .await
            .expect("a connection");
        let (tenant, realm) = (TENANT, REALM);
        let planting = owner.transaction().await.expect("a transaction");
        planting
            .batch_execute(&format!(
                "SELECT set_config('saffui.tenant', '{tenant}', true),
                        set_config('saffui.realm', '{realm}', true);
                 INSERT INTO tenants VALUES ('{tenant}', 'acme', now());
                 INSERT INTO realms VALUES ('{tenant}', '{realm}', 'acme', true, now());
                 INSERT INTO signing_keys (tenant_id, realm_id, signing_key_id, kid, algorithm,
                                           public_jwk, sealed_private_key, created_at, status)
                     SELECT '{tenant}', '{realm}', gen_random_uuid(), gen_random_uuid()::text,
                            a.algorithm, '{{}}', '\\x00', now(),
                            CASE WHEN t.turn = 1 THEN 'active' ELSE 'retired' END
                     FROM unnest(ARRAY['ES256', 'ES384', 'RS256', 'PS256', 'EdDSA']) AS a(algorithm)
                     CROSS JOIN generate_series(1, 1000) AS t(turn);"
            ))
            .await
            .expect("the keys of a realm");
        planting.commit().await.expect("a commit");
        owner
            .batch_execute("ANALYZE signing_keys")
            .await
            .expect("statistics");
        owner
    }

    async fn explain(
        owner: &Client,
        statement: &str,
        values: &[&(dyn ToSql + Sync)],
    ) -> Vec<String> {
        owner
            .query(&format!("EXPLAIN {statement}"), values)
            .await
            .expect("the plan of the read")
            .iter()
            .map(|row| row.get(0))
            .collect()
    }

    /// The keys that sign are read by the index that holds one active key per
    /// algorithm, not from every key of the realm.
    #[tokio::test]
    async fn the_keys_that_sign_are_read_by_the_index_of_the_active_keys() {
        let database = TestDatabase::create(EMBEDDED).await;
        let owner = plant_thousands_of_keys(&database).await;
        let algorithms = vec!["ES256", "RS256"];

        let values: [&(dyn ToSql + Sync); 3] = [&TENANT, &REALM, &algorithms];
        let plan = explain(&owner, READ_ACTIVE_KEYS, &values).await;

        assert!(
            plan.iter()
                .any(|line| line.contains("signing_keys_one_active")),
            "{plan:#?}"
        );
    }

    /// Whoever holds the role that serves may write keys by the million, and
    /// a list is read for each token: it reads the rows it answers alone.
    #[tokio::test]
    async fn the_keys_of_a_realm_are_read_by_the_primary_key_and_none_is_sorted() {
        let database = TestDatabase::create(EMBEDDED).await;
        let owner = plant_thousands_of_keys(&database).await;

        let (most, of_tokens) = (21_i64, vec!["ES256", "ES384", "RS256", "PS256", "EdDSA"]);
        let values: [&(dyn ToSql + Sync); 4] = [&TENANT, &REALM, &most, &of_tokens];
        for (statement, values) in [
            (select_keys(&most).sql.as_str(), &values[..3]),
            (LIST_TOKEN_KEYS, &values[..]),
        ] {
            let plan = explain(&owner, statement, values).await;
            let shows = |word: &str| plan.iter().any(|line| line.contains(word));
            assert!(shows("signing_keys_pkey"), "{plan:#?}");
            assert!(!shows("Sort"), "{plan:#?}");
        }

        // One that signs no token is counted, and its public half is not read.
        let scope = format!("SET saffui.tenant = '{TENANT}'; SET saffui.realm = '{REALM}'");
        owner.batch_execute(&scope).await.expect("a scope");
        let read =
            format!("SELECT count(*), count(d) FROM ({LIST_TOKEN_KEYS}) AS key (a, b, c, d)");
        let others: [&(dyn ToSql + Sync); 4] = [&TENANT, &REALM, &most, &["ML-DSA-87"].as_slice()];
        let row = owner.query_one(&read, &others).await.expect("the keys");
        assert_eq!((row.get(0), row.get(1)), (most, 0_i64));
    }

    /// The realm holds the thousand generations of its data key, each written
    /// beside the one key of another realm: planned for any realm, it looks
    /// small. Two keys asked, planned for any values or for these, are read by
    /// one descent of the primary key each.
    #[tokio::test]
    async fn the_data_keys_asked_are_read_by_one_descent_of_the_primary_key_each() {
        let database = TestDatabase::create(EMBEDDED).await;
        let owner = plant_thousands_of_keys(&database).await;
        let planting = format!(
            "BEGIN;
             DO $$
             DECLARE
                 wrapped bytea := decode(repeat('ab', 1024), 'hex');
                 other uuid;
             BEGIN
                 PERFORM set_config('saffui.tenant', '{TENANT}', true);
                 FOR turn IN 1..1000 LOOP
                     PERFORM set_config('saffui.realm', '{REALM}', true);
                     INSERT INTO realm_data_keys VALUES ('{TENANT}', '{REALM}', turn, wrapped);
                     other := gen_random_uuid();
                     PERFORM set_config('saffui.realm', other::text, true);
                     INSERT INTO realms VALUES ('{TENANT}', other, 'realm-' || turn, true, now());
                     INSERT INTO realm_data_keys VALUES ('{TENANT}', other, 1, wrapped);
                 END LOOP;
             END $$;
             COMMIT;
             ANALYZE realm_data_keys;"
        );
        let planted = owner.batch_execute(&planting).await;
        planted.expect("the data keys of a thousand realms");
        let app = database.plan(APP_ROLE).connect_directly().await;
        let app = app.expect("a connection");
        for mode in ["force_generic_plan", "force_custom_plan"] {
            let preparing = format!(
                "BEGIN;
                 SELECT set_config('saffui.tenant', '{TENANT}', true),
                        set_config('saffui.realm', '{REALM}', true);
                 SET LOCAL plan_cache_mode = {mode};
                 PREPARE read_keys (uuid, uuid, int4[]) AS {READ_DATA_KEYS}"
            );
            let prepared = app.batch_execute(&preparing).await;
            prepared.expect("the read, prepared");
            let explained = "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF, SUMMARY OFF)";
            let executed = format!("EXECUTE read_keys ('{TENANT}', '{REALM}', ARRAY[1, 1000])");
            let plan = app.query(&format!("{explained} {executed}"), &[]).await;
            let plan: Vec<String> = plan.expect("a plan").iter().map(|row| row.get(0)).collect();
            let ended = app.batch_execute("ROLLBACK; DEALLOCATE read_keys").await;
            ended.expect("a rollback");

            let shows = |words: &[&str]| {
                plan.iter()
                    .any(|line| words.iter().all(|w| line.contains(w)))
            };
            assert!(!shows(&["Seq Scan"]), "{mode}: {plan:#?}");
            let descents = ["Index Scan using realm_data_keys_pkey", " loops=2)"];
            assert!(shows(&descents), "{mode}: {plan:#?}");
            let bounds = ["Index Cond", "(tenant_id", "(realm_id", "(generation"];
            assert!(shows(&bounds), "{mode}: {plan:#?}");
            let pages: u32 = plan
                .iter()
                .find_map(|line| line.trim().strip_prefix("Buffers: shared "))
                .expect("the pages the read took")
                .split([' ', ','])
                .filter_map(|count| count.split_once('='))
                .filter(|(kind, _)| ["hit", "read"].contains(kind))
                .filter_map(|(_, pages)| pages.parse::<u32>().ok())
                .sum();
            // Measured: three a key (root, leaf, row), where `= ANY` reads 286 to 300.
            assert!(pages <= 8, "{mode}: {pages} pages: {plan:#?}");
        }
    }
}
