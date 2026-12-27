use async_trait::async_trait;
use saffui_core::clients::AssertionAlgorithm;
use saffui_core::login::session::PasswordProof;
use saffui_core::oidc::code::{
    AuthorizationCode, CodeStore, FirstFactor, KeptLink, KeptRequest, LinkCounters, LinkStanding,
    NewLink, PendingAuthorization, PendingKeyProof, PushedRequest, ReplayedCode, SpentLink,
};
use saffui_core::oidc::response::{ResponseMode, ResponseType};
use saffui_core::ports::storage::StorageError;
use time::OffsetDateTime;
use tokio_postgres::Row;
use uuid::Uuid;

use crate::query::bind::col;
use crate::query::criteria::Criteria;
use crate::query::ident::Column;
use crate::query::insert::Insert;
use crate::query::select::Select;
use crate::query::update::Update;
use crate::schema::{authorization_codes, authorization_requests};
use crate::stores::claims::{read_kept_claims, write_kept_claims};
use crate::stores::login::links;
use crate::work::PgUnitOfWork;

/// Constant SQL: a push keeps its request, and first removes at most two of
/// its realm that expired, under their row locks, by where each row is: the
/// plan holds without statistics. It walks the index of its realm and stops
/// at the first request that has not expired, however many wait. A plan a
/// connection made while the table was small and analyzed reads it whole,
/// until it is analyzed again. A row another unit of work holds is passed
/// over, never waited for. A statement of a `WITH` runs whether or not
/// anything reads it.
const INSERT_PUSHED_REQUEST: &str = "
    WITH doomed AS (
        SELECT ctid FROM pushed_requests
         WHERE tenant_id = $1 AND realm_id = $2 AND expires_at < $9
         ORDER BY expires_at
         LIMIT 2
         FOR UPDATE SKIP LOCKED),
    spent AS (
        DELETE FROM pushed_requests USING doomed
         WHERE tenant_id = $1 AND realm_id = $2 AND pushed_requests.ctid = doomed.ctid)
    INSERT INTO pushed_requests (tenant_id, realm_id, reference_digest, client_id, client_row,
                                 parameters, signed_with, expires_at)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8)";

/// Constant SQL: one statement finds the request and removes it. Of two
/// presentations of one reference, the second waits for the first, then
/// finds no row.
const TAKE_PUSHED_REQUEST: &str = "
    DELETE FROM pushed_requests
     WHERE tenant_id = $1 AND realm_id = $2 AND reference_digest = $3
       AND client_id = $4 AND expires_at > $5
     RETURNING client_row, parameters, signed_with, expires_at";

/// A pushed request read in the order of [`TAKE_PUSHED_REQUEST`]. A member
/// this binary does not write is a failure: the request is not served.
fn read_pushed_row(
    reference_digest: &[u8; 32],
    client_id: &str,
    row: &Row,
) -> Result<PushedRequest, StorageError> {
    let failed = |_| StorageError::Failed;
    let parameters: serde_json::Value = row.try_get(1).map_err(failed)?;
    let signed_with: Option<String> = row.try_get(2).map_err(failed)?;
    Ok(PushedRequest {
        reference_digest: *reference_digest,
        client_id: client_id.to_owned(),
        client_row: row.try_get(0).map_err(failed)?,
        kept: KeptRequest::read_document(&parameters).ok_or(StorageError::Failed)?,
        signed_with: signed_with
            .map(|name| AssertionAlgorithm::parse(&name).ok_or(StorageError::Failed))
            .transpose()?,
        expires_at: row.try_get(3).map_err(failed)?,
    })
}

const PENDING: &[Column] = &[
    authorization_requests::BROWSER_DIGEST,
    authorization_requests::CLIENT_ID,
    authorization_requests::REDIRECT_URI,
    authorization_requests::SCOPES,
    authorization_requests::STATE,
    authorization_requests::NONCE,
    authorization_requests::CODE_CHALLENGE,
    authorization_requests::EXPIRES_AT,
    authorization_requests::EXPECTED_PERSON,
    authorization_requests::FIRST_FACTOR_PERSON_ID,
    authorization_requests::KEY_PROOF_STATE,
    authorization_requests::KEY_PROOF_OPTIONS,
    authorization_requests::CONSENT_PROMPTED,
    authorization_requests::CONSENT_SESSION_ID,
    authorization_requests::RESPONSE_TYPE,
    authorization_requests::RESPONSE_MODE,
    authorization_requests::CLAIMS,
    authorization_requests::FIRST_FACTOR_PASSWORD_CHANGED_AT,
];

/// The proof by a key a row keeps, when the two columns hold one.
fn read_key_proof(
    state: Option<Vec<u8>>,
    options: Option<serde_json::Value>,
) -> Option<PendingKeyProof> {
    Some(PendingKeyProof {
        state: state?,
        options: options?,
    })
}

/// A request read in the order of [`PENDING`]. The schema holds the same
/// names: one unknown here was not written by this binary.
pub(in crate::stores) fn read_pending_row(
    id: Uuid,
    row: &Row,
) -> Result<PendingAuthorization, StorageError> {
    let response_type: String = row.get(14);
    let response_mode: String = row.get(15);
    Ok(PendingAuthorization {
        id,
        browser_digest: row.get(0),
        client_id: row.get(1),
        redirect_uri: row.get(2),
        scopes: row.get(3),
        state: row.get(4),
        nonce: row.get(5),
        response_type: ResponseType::read(&response_type).ok_or(StorageError::Failed)?,
        response_mode: ResponseMode::parse(&response_mode).ok_or(StorageError::Failed)?,
        code_challenge: row.get(6),
        expires_at: row.get(7),
        expected_subject: row.get(8),
        first_factor: row.get::<_, Option<Uuid>>(9).map(|person| FirstFactor {
            person,
            password_changed_at: row.get(17),
        }),
        key_proof: read_key_proof(row.get(10), row.get(11)),
        consent_prompted: row.get(12),
        consent_session: row.get(13),
        claims: read_kept_claims(row.get(16))?,
    })
}

#[async_trait]
impl CodeStore for PgUnitOfWork {
    async fn read_link_standing(
        &mut self,
        id: Uuid,
        now: OffsetDateTime,
        counters: Option<&LinkCounters>,
    ) -> Result<Option<LinkStanding>, StorageError> {
        links::read_link_standing(self, id, now, counters).await
    }

    async fn keep_sign_in_link(&mut self, link: &NewLink) -> Result<KeptLink, StorageError> {
        links::keep_sign_in_link(self, link).await
    }

    async fn spend_sign_in_link(
        &mut self,
        request: Uuid,
        digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<SpentLink>, StorageError> {
        links::spend_sign_in_link(self, request, digest, now).await
    }

    async fn insert_pending_authorization(
        &mut self,
        pending: &PendingAuthorization,
    ) -> Result<(), StorageError> {
        let key_state = pending.key_proof.as_ref().map(|proof| proof.state.clone());
        let key_options = pending
            .key_proof
            .as_ref()
            .map(|proof| proof.options.clone());
        let response_type = pending.response_type.name();
        let response_mode = pending.response_mode.name();
        let claims = write_kept_claims(pending.claims.as_ref());
        let first_factor = pending.first_factor.map(|factor| factor.person);
        let password_changed_at = pending
            .first_factor
            .and_then(|factor| factor.password_changed_at);
        let insert = Insert::into(
            authorization_requests::TABLE,
            vec![
                col(authorization_requests::REQUEST_ID, &pending.id),
                col(
                    authorization_requests::BROWSER_DIGEST,
                    &pending.browser_digest,
                ),
                col(authorization_requests::CLIENT_ID, &pending.client_id),
                col(authorization_requests::REDIRECT_URI, &pending.redirect_uri),
                col(authorization_requests::SCOPES, &pending.scopes),
                col(authorization_requests::STATE, &pending.state),
                col(authorization_requests::NONCE, &pending.nonce),
                col(authorization_requests::RESPONSE_TYPE, &response_type),
                col(authorization_requests::RESPONSE_MODE, &response_mode),
                col(
                    authorization_requests::CODE_CHALLENGE,
                    &pending.code_challenge,
                ),
                col(authorization_requests::EXPIRES_AT, &pending.expires_at),
                col(
                    authorization_requests::EXPECTED_PERSON,
                    &pending.expected_subject,
                ),
                col(
                    authorization_requests::FIRST_FACTOR_PERSON_ID,
                    &first_factor,
                ),
                col(
                    authorization_requests::FIRST_FACTOR_PASSWORD_CHANGED_AT,
                    &password_changed_at,
                ),
                col(authorization_requests::KEY_PROOF_STATE, &key_state),
                col(authorization_requests::KEY_PROOF_OPTIONS, &key_options),
                col(
                    authorization_requests::CONSENT_PROMPTED,
                    &pending.consent_prompted,
                ),
                col(
                    authorization_requests::CONSENT_SESSION_ID,
                    &pending.consent_session,
                ),
                col(authorization_requests::CLAIMS, &claims),
            ],
        )
        .build();
        self.execute(&insert).await.map(|_| ())
    }

    async fn read_pending_authorization(
        &mut self,
        id: Uuid,
        now: OffsetDateTime,
    ) -> Result<Option<PendingAuthorization>, StorageError> {
        let select = Select::from(authorization_requests::TABLE, PENDING)
            .filter(
                Criteria::new()
                    .where_equal(authorization_requests::REQUEST_ID, &id)
                    .where_greater(authorization_requests::EXPIRES_AT, &now),
            )
            .build();
        self.read_one(&select)
            .await?
            .map(|row| read_pending_row(id, &row))
            .transpose()
    }

    async fn mark_first_factor(
        &mut self,
        id: Uuid,
        person: Uuid,
        password: PasswordProof,
        key_proof: Option<&PendingKeyProof>,
        now: OffsetDateTime,
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let key_state = key_proof.map(|proof| proof.state.clone());
        let key_options = key_proof.map(|proof| proof.options.clone());
        let marked = self
            .execute_raw(
                "UPDATE authorization_requests
                 SET first_factor_person_id = $4, key_proof_state = $6, key_proof_options = $7,
                     first_factor_password_changed_at = $8
                 WHERE tenant_id = $1 AND realm_id = $2 AND request_id = $3 AND expires_at > $5",
                &[
                    &tenant,
                    &realm,
                    &id,
                    &person,
                    &now,
                    &key_state,
                    &key_options,
                    &password.set_at(),
                ],
            )
            .await?;
        Ok(marked == 1)
    }

    async fn mark_consent_owed(
        &mut self,
        id: Uuid,
        session: Uuid,
        now: OffsetDateTime,
    ) -> Result<bool, StorageError> {
        // Of two marks at once, the second waits for the first, then finds a
        // session written and matches no row.
        let session = Some(session);
        let update = Update::table(
            authorization_requests::TABLE,
            vec![col(authorization_requests::CONSENT_SESSION_ID, &session)],
            Criteria::new()
                .where_equal(authorization_requests::REQUEST_ID, &id)
                .where_greater(authorization_requests::EXPIRES_AT, &now)
                .where_null(authorization_requests::CONSENT_SESSION_ID),
        )
        .build()
        .map_err(|_| StorageError::Failed)?;
        Ok(self.execute(&update).await? == 1)
    }

    async fn take_pending_authorization(
        &mut self,
        id: Uuid,
        now: OffsetDateTime,
    ) -> Result<Option<PendingAuthorization>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        // Constant SQL: one statement finds the request and removes it. Of
        // two submissions of one page, the second finds no row.
        let rows = self
            .read_raw(
                "DELETE FROM authorization_requests
                 WHERE tenant_id = $1 AND realm_id = $2 AND request_id = $3 AND expires_at > $4
                 RETURNING browser_digest, client_id, redirect_uri, scopes, state, nonce,
                           code_challenge, expires_at, expected_person, first_factor_person_id,
                           key_proof_state, key_proof_options, consent_prompted,
                           consent_session_id, response_type, response_mode, claims,
                           first_factor_password_changed_at",
                &[&tenant, &realm, &id, &now],
            )
            .await?;
        rows.first()
            .map(|row| read_pending_row(id, row))
            .transpose()
    }

    async fn insert_authorization_code(
        &mut self,
        code: &AuthorizationCode,
    ) -> Result<(), StorageError> {
        let claims = write_kept_claims(code.claims.as_ref());
        let insert = Insert::into(
            authorization_codes::TABLE,
            vec![
                col(authorization_codes::CODE_DIGEST, &code.code_digest),
                col(authorization_codes::CLIENT_ID, &code.client_id),
                col(authorization_codes::PERSON_ID, &code.person),
                col(authorization_codes::SESSION_ID, &code.session),
                col(authorization_codes::REDIRECT_URI, &code.redirect_uri),
                col(authorization_codes::SCOPES, &code.scopes),
                col(authorization_codes::NONCE, &code.nonce),
                col(authorization_codes::CODE_CHALLENGE, &code.code_challenge),
                col(
                    authorization_codes::AUTHENTICATED_AT,
                    &code.authenticated_at,
                ),
                col(authorization_codes::EXPIRES_AT, &code.expires_at),
                col(authorization_codes::CLAIMS, &claims),
            ],
        )
        .build();
        self.execute(&insert).await.map(|_| ())
    }

    async fn spend_authorization_code(
        &mut self,
        code_digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<AuthorizationCode>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        // Constant SQL: one statement finds the code and marks it. Of two
        // exchanges of one code, the second waits for the first, then finds
        // it spent.
        let rows = self
            .read_raw(
                "UPDATE authorization_codes SET spent_at = $4
                 WHERE tenant_id = $1 AND realm_id = $2 AND code_digest = $3
                   AND spent_at IS NULL AND expires_at > $4
                 RETURNING client_id, person_id, session_id, redirect_uri, scopes, nonce,
                           code_challenge, authenticated_at, expires_at, claims",
                &[&tenant, &realm, &code_digest, &now],
            )
            .await?;
        rows.first()
            .map(|row| {
                Ok(AuthorizationCode {
                    code_digest: code_digest.to_vec(),
                    client_id: row.get(0),
                    person: row.get(1),
                    session: row.get(2),
                    redirect_uri: row.get(3),
                    scopes: row.get(4),
                    nonce: row.get(5),
                    code_challenge: row.get(6),
                    authenticated_at: row.get(7),
                    expires_at: row.get(8),
                    claims: read_kept_claims(row.get(9))?,
                })
            })
            .transpose()
    }

    async fn bind_code_family(
        &mut self,
        code_digest: &[u8],
        family: Uuid,
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        // Constant SQL: the row is locked until the exchange commits. A
        // replay marked before finds no row here; one marked after waits,
        // then reads the family.
        let rows = self
            .read_raw(
                "UPDATE authorization_codes SET family = $4
                 WHERE tenant_id = $1 AND realm_id = $2 AND code_digest = $3
                   AND spent_at IS NOT NULL AND replayed_at IS NULL
                 RETURNING family",
                &[&tenant, &realm, &code_digest, &family],
            )
            .await?;
        Ok(!rows.is_empty())
    }

    async fn mark_code_replayed(
        &mut self,
        code_digest: &[u8],
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<ReplayedCode>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        // Constant SQL: of two replays at once, the second waits for the
        // first, then finds the code marked and matches no row.
        let rows = self
            .read_raw(
                "UPDATE authorization_codes SET replayed_at = $5
                 WHERE tenant_id = $1 AND realm_id = $2 AND code_digest = $3
                   AND client_id = $4 AND spent_at IS NOT NULL AND replayed_at IS NULL
                 RETURNING person_id, session_id, family",
                &[&tenant, &realm, &code_digest, &client_id, &now],
            )
            .await?;
        Ok(rows.first().map(|row| ReplayedCode {
            person: row.get(0),
            session: row.get(1),
            family: row.get(2),
        }))
    }

    async fn insert_pushed_request(
        &mut self,
        pushed: &PushedRequest,
        now: OffsetDateTime,
    ) -> Result<(), StorageError> {
        let (tenant, realm) = self.scope_keys();
        let digest = &pushed.reference_digest[..];
        let parameters = pushed.kept.write_document();
        let signed_with = pushed.signed_with.map(AssertionAlgorithm::name);
        self.execute_raw(
            INSERT_PUSHED_REQUEST,
            &[
                &tenant,
                &realm,
                &digest,
                &pushed.client_id,
                &pushed.client_row,
                &parameters,
                &signed_with,
                &pushed.expires_at,
                &now,
            ],
        )
        .await
        .map(|_| ())
    }

    async fn take_pushed_request(
        &mut self,
        reference_digest: &[u8; 32],
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<PushedRequest>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let digest = &reference_digest[..];
        let rows = self
            .read_raw(
                TAKE_PUSHED_REQUEST,
                &[&tenant, &realm, &digest, &client_id, &now],
            )
            .await?;
        rows.first()
            .map(|row| read_pushed_row(reference_digest, client_id, row))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use pgcore::migrate::EMBEDDED;
    use pgcore::testkit::TestDatabase;
    use serde_json::Value;
    use tokio_postgres::Client;

    use super::INSERT_PUSHED_REQUEST;
    use crate::retention::PURGES;

    /// The pages a statement reads: its plan, and each statement of its
    /// `WITH`, which runs apart from the plan when nothing reads it.
    fn sum_blocks(plan: &Value) -> u64 {
        let read = |node: &Value| -> u64 {
            ["Shared Hit Blocks", "Shared Read Blocks"]
                .iter()
                .filter_map(|name| node[name].as_u64())
                .sum()
        };
        let parts = plan["Plans"].as_array().into_iter().flatten();
        let named = |part: &&Value| {
            part["Subplan Name"]
                .as_str()
                .unwrap_or("")
                .starts_with("CTE")
        };
        read(plan) + parts.filter(named).map(read).sum::<u64>()
    }

    /// Whether a node of the plan read rows that a join then put aside.
    fn filters_a_join(node: &Value) -> bool {
        let mut parts = node["Plans"].as_array().into_iter().flatten();
        node["Rows Removed by Join Filter"].as_u64().unwrap_or(0) > 0 || parts.any(filters_a_join)
    }

    /// The plan of a push to realm `realm` after six others, as `mode` holds
    /// plans, all rolled back.
    async fn explain_push(app: &Client, realm: &str, mode: &str) -> Value {
        let push = |digest: &str| {
            format!(
                "push('{realm}', '{realm}', sha256('{digest}'), 'portal', '{realm}', '{{}}', NULL,
                      now() + interval '1 minute', now())"
            )
        };
        let before: Vec<String> = (0..6).map(|run| push(&run.to_string())).collect();
        let before = format!("EXECUTE {};", before.join("; EXECUTE "));
        let prepared = format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '{realm}', true),
                    set_config('saffui.realm', '{realm}', true);
             SET LOCAL plan_cache_mode = {mode};
             PREPARE push(uuid, uuid, bytea, text, uuid, jsonb, text, timestamptz,
                          timestamptz) AS {INSERT_PUSHED_REQUEST};
             {before}"
        );
        app.batch_execute(&prepared).await.expect("six pushes");
        let explain = format!(
            "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE {}",
            push("new")
        );
        let explained = app.query_one(&explain, &[]).await.expect("a plan");
        let ended = app.batch_execute("ROLLBACK; DEALLOCATE push").await;
        ended.expect("a rollback");
        explained.get(0)
    }

    /// A push removes what expired in its realm by where each row is, and
    /// reads a few pages, with statistics never taken, taken empty or taken
    /// full, and whether the plan is held to any value: when its realm and
    /// another keep each as many expired requests as a minute of pushes, the
    /// other's older, and when a few of its realm expired beside ten thousand
    /// that did not. There, the purge of retention is planned by its index.
    #[tokio::test]
    async fn a_push_removes_what_expired_in_its_realm_in_a_few_pages_whatever_its_statistics() {
        let database = TestDatabase::create(EMBEDDED).await;
        let superuser = database.plan("postgres").connect_directly().await;
        let superuser = superuser.expect("a connection");
        let (one, two) = (
            "00000000-0000-0000-0000-000000000001",
            "00000000-0000-0000-0000-000000000002",
        );
        let plant = |first: i32, last: i32| {
            format!(
                "INSERT INTO pushed_requests (tenant_id, realm_id, reference_digest, client_id,
                                          client_row, parameters, expires_at)
                 SELECT realm, realm, sha256((realm::text || n)::bytea), 'portal',
                        gen_random_uuid(), '{{}}',
                        now() - make_interval(days => (realm = '{two}')::int, mins => n)
                 FROM unnest(ARRAY['{one}', '{two}']::uuid[]) AS realm,
                      generate_series({first}, {last}) AS n;"
            )
        };
        let planted = plant(1, 1240);
        let realms = format!(
            "INSERT INTO tenants VALUES ('{one}', 'one', now()), ('{two}', 'two', now());
             INSERT INTO realms VALUES ('{one}', '{one}', 'one', true, now()),
                                       ('{two}', '{two}', 'two', true, now());
             ALTER TABLE pushed_requests SET (autovacuum_enabled = false);
             {planted}"
        );
        superuser.batch_execute(&realms).await.expect("two realms");
        let app = database.plan("saffui_app").connect_directly().await;
        let app = app.expect("a connection");

        for (state, analyzed) in [
            ("never analyzed", String::new()),
            (
                "analyzed empty",
                format!("TRUNCATE pushed_requests; ANALYZE pushed_requests; {planted}"),
            ),
            ("analyzed full", "ANALYZE pushed_requests".to_owned()),
            (
                "12400 live, 13 expired",
                format!(
                    "TRUNCATE pushed_requests; {} ANALYZE pushed_requests",
                    plant(-12_400, 12)
                ),
            ),
        ] {
            let analyzed = superuser.batch_execute(&analyzed).await;
            analyzed.expect("statistics");
            for mode in ["force_generic_plan", "auto"] {
                let plan = explain_push(&app, one, mode).await;
                let written = plan.to_string();
                assert!(written.contains("Tid Scan"), "{state}, {mode}: {written}");
                let by_realm = written.contains("pushed_requests_realm_expiry");
                assert!(by_realm, "{state}, {mode}: {written}");
                let plan = &plan[0]["Plan"];
                assert!(!filters_a_join(plan), "{state}, {mode}: {written}");
                let read = sum_blocks(plan);
                assert!(read < 40, "{state}, {mode}: {read} pages: {written}");
            }
        }
        let purge = PURGES.iter().find(|(table, _)| *table == "pushed_requests");
        let (_, purge) = purge.expect("the purge of pushed requests");
        let prepared = format!("PREPARE purge(timestamptz, bigint) AS {purge}");
        superuser.batch_execute(&prepared).await.expect("a purge");
        let explain = "EXPLAIN (FORMAT JSON) EXECUTE purge(now(), 1000)";
        let plan = superuser.query_one(explain, &[]).await.expect("a plan");
        let plan = plan.get::<_, Value>(0).to_string();
        assert!(plan.contains("pushed_requests_expiry"), "{plan}");
    }
}
