mod registrations;

use std::time::Duration;

use async_trait::async_trait;
use saffui_core::authz::capability::Capability;
use saffui_core::clients::store::{
    CapabilityHolder, ClientClosing, ClientOrder, ClientStore, ListWindow,
};
use saffui_core::clients::subject::{Sector, SubjectType};
use saffui_core::clients::{
    AssertionAlgorithm, Client, ClientAuthMethod, ClientStanding, KeptProof,
};
use saffui_core::oidc::response::ResponseType;
use saffui_core::oidc::session_management::SessionClient;
use saffui_core::ports::crypto::SignatureAlgorithm;
use saffui_core::ports::storage::StorageError;
use time::OffsetDateTime;
use tokio_postgres::Row;

use crate::query::bind::{Built, col};
use crate::query::criteria::Criteria;
use crate::query::ident::Column;
use crate::query::insert::Insert;
use crate::query::list_query::ListQuery;
use crate::query::select::Select;
use crate::query::update::Update;
use crate::schema::clients;
use crate::stores::translate_direction;
use crate::work::PgUnitOfWork;

const LIST_HOLDERS: &str = "
    SELECT client_id, capabilities FROM clients
    WHERE tenant_id = $1 AND realm_id = $2 AND enabled AND capabilities <> '{}'
    ORDER BY client_id";

const WRITE_CAPABILITIES: &str = "
    UPDATE clients SET capabilities = $4
    WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3";

/// One statement: of two uses of one assertion, one inserts and the other
/// finds the row there. The key is the one unique rule of the table: naming
/// no target, the conflict reads no column, and the role that serves needs
/// no right to read the table.
const RECORD_ASSERTION: &str = "
    INSERT INTO client_assertions (tenant_id, realm_id, client_id, token_id, kept_until)
    VALUES ($1, $2, $3, $4, $5)
    ON CONFLICT DO NOTHING";

/// Constant SQL: one statement turns a client off, and reads nothing of it
/// first. A client off already is left as it is.
const DISABLE_CLIENT: &str = "
    UPDATE clients SET enabled = false
    WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3 AND enabled";

/// Constant SQL: whether a client has been off for `$4` seconds, by the clock
/// that dated it. One without a date has not.
const READ_CLIENT_CLOSING: &str = "
    SELECT COALESCE(disabled_at <= now() - make_interval(secs => $4), false), jwks,
        replaced_keys
    FROM clients
    WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3";

/// Constant SQL: the one statement that turns a client on, judged by the
/// trigger of the table, which keeps the keys it replaces.
const ENABLE_CLIENT: &str = "
    UPDATE clients SET enabled = true, secret_digest = $4, sealed_secret = $5, jwks = $6
    WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3";

/// Constant SQL: the columns a client that registered itself writes, and
/// only while its registration lasts. Whether it is enabled is never
/// written from what was read of it.
const WRITE_CLIENT_METADATA: &str = "
    UPDATE clients SET name = $4, scopes = $5, redirect_uris = $6,
        post_logout_redirect_uris = $7, id_token_signed_response_alg = $8,
        auth_signing_alg = $9, jwks = $10, frontchannel_logout_uri = $11,
        backchannel_logout_uri = $12,
        backchannel_host_changed_at = COALESCE($13, backchannel_host_changed_at),
        jwks_uri = $14, request_uris = $15, request_object_signing_alg = $16,
        initiate_login_uri = $17, require_pkce = $18
    WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3 AND self_registered
      AND EXISTS (
          SELECT 1 FROM client_registrations AS registration
          WHERE registration.tenant_id = $1 AND registration.realm_id = $2
            AND registration.client_id = $3 AND registration.ended_at IS NULL)";

/// What is read of a client for anything but identifying it: nothing of
/// what proves it.
const CLIENT: &[Column] = &[
    clients::CLIENT_ROW_ID,
    clients::CLIENT_ID,
    clients::NAME,
    clients::ALLOWS_CLIENT_CREDENTIALS,
    clients::SCOPES,
    clients::CAPABILITIES,
    clients::ENABLED,
    clients::CREATED_AT,
    clients::ALLOWS_AUTHORIZATION_CODE,
    clients::REDIRECT_URIS,
    clients::POST_LOGOUT_REDIRECT_URIS,
    clients::REQUIRES_CONSENT,
    clients::ID_TOKEN_SIGNED_RESPONSE_ALG,
    clients::AUTH_METHOD,
    clients::AUTH_SIGNING_ALG,
    clients::SELF_REGISTERED,
    clients::RESPONSE_TYPES,
    clients::REQUEST_OBJECT_SIGNING_ALG,
    clients::REQUIRE_SIGNED_REQUEST_OBJECT,
    clients::FRONTCHANNEL_LOGOUT_URI,
    clients::REQUIRE_PKCE,
    clients::BACKCHANNEL_LOGOUT_URI,
    clients::JWKS_URI,
    clients::REQUEST_URIS,
    clients::SUBJECT_SECTOR,
    clients::SECTOR_IDENTIFIER_URI,
    clients::INITIATE_LOGIN_URI,
    clients::SESSION_ORIGINS,
    clients::REQUIRE_PUSHED_AUTHORIZATION_REQUESTS,
];

/// Constant SQL: the columns of [`CLIENT`], in its order, and the row stays
/// locked until the commit. The key of a client never changes.
const READ_CLIENT_FOR_UPDATE: &str = "
    SELECT client_row_id, client_id, name, allows_client_credentials, scopes, capabilities,
        enabled, created_at, allows_authorization_code, redirect_uris,
        post_logout_redirect_uris, requires_consent, id_token_signed_response_alg, auth_method,
        auth_signing_alg, self_registered, response_types, request_object_signing_alg,
        require_signed_request_object, frontchannel_logout_uri, require_pkce,
        backchannel_logout_uri, jwks_uri, request_uris, subject_sector, sector_identifier_uri,
        initiate_login_uri, session_origins, require_pushed_authorization_requests
    FROM clients
    WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3
    FOR NO KEY UPDATE";

/// Constant SQL: reads the bounds of a lock and of a statement, then has each
/// be `$1` milliseconds, until [`RESTORE_BOUNDS`] sets those read again.
const REPLACE_BOUNDS: &str = "
    WITH replaced AS MATERIALIZED (
        SELECT pg_catalog.current_setting('lock_timeout') AS of_a_lock,
               pg_catalog.current_setting('statement_timeout') AS of_a_statement
    )
    SELECT of_a_lock, of_a_statement, pg_catalog.set_config('lock_timeout', $1, true),
           pg_catalog.set_config('statement_timeout', $1, true)
    FROM replaced";

const RESTORE_BOUNDS: &str = "
    SELECT pg_catalog.set_config('lock_timeout', $1, true),
           pg_catalog.set_config('statement_timeout', $2, true)";

/// Constant SQL: the columns of [`CLIENT`], in its order, and the row stays
/// shared until the commit: a writer of the client waits, as the reader
/// waits for one.
const READ_CLIENT_FOR_SHARE: &str = "
    SELECT client_row_id, client_id, name, allows_client_credentials, scopes, capabilities,
        enabled, created_at, allows_authorization_code, redirect_uris,
        post_logout_redirect_uris, requires_consent, id_token_signed_response_alg, auth_method,
        auth_signing_alg, self_registered, response_types, request_object_signing_alg,
        require_signed_request_object, frontchannel_logout_uri, require_pkce,
        backchannel_logout_uri, jwks_uri, request_uris, subject_sector, sector_identifier_uri,
        initiate_login_uri, session_origins, require_pushed_authorization_requests
    FROM clients
    WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3
    FOR SHARE";

/// Constant SQL: what the session frame reads of the clients opted in, by
/// the index that holds them alone.
const READ_SESSION_CLIENTS: &str = "
    SELECT enabled, session_origins
    FROM clients
    WHERE tenant_id = $1 AND realm_id = $2 AND session_origins IS NOT NULL
    ORDER BY client_id
    LIMIT $3";

/// What a token of a client is worth now, and nothing else of it.
const STANDING: &[Column] = &[
    clients::ENABLED,
    clients::SELF_REGISTERED,
    clients::SUBJECT_SECTOR,
];

/// The same, then what proves the client: read to identify it alone.
const CLIENT_WITH_PROOF: &[Column] = &[
    clients::CLIENT_ROW_ID,
    clients::CLIENT_ID,
    clients::NAME,
    clients::ALLOWS_CLIENT_CREDENTIALS,
    clients::SCOPES,
    clients::CAPABILITIES,
    clients::ENABLED,
    clients::CREATED_AT,
    clients::ALLOWS_AUTHORIZATION_CODE,
    clients::REDIRECT_URIS,
    clients::POST_LOGOUT_REDIRECT_URIS,
    clients::REQUIRES_CONSENT,
    clients::ID_TOKEN_SIGNED_RESPONSE_ALG,
    clients::AUTH_METHOD,
    clients::AUTH_SIGNING_ALG,
    clients::SELF_REGISTERED,
    clients::RESPONSE_TYPES,
    clients::REQUEST_OBJECT_SIGNING_ALG,
    clients::REQUIRE_SIGNED_REQUEST_OBJECT,
    clients::FRONTCHANNEL_LOGOUT_URI,
    clients::REQUIRE_PKCE,
    clients::BACKCHANNEL_LOGOUT_URI,
    clients::JWKS_URI,
    clients::REQUEST_URIS,
    clients::SUBJECT_SECTOR,
    clients::SECTOR_IDENTIFIER_URI,
    clients::INITIATE_LOGIN_URI,
    clients::SESSION_ORIGINS,
    clients::REQUIRE_PUSHED_AUTHORIZATION_REQUESTS,
    clients::SECRET_DIGEST,
    clients::SEALED_SECRET,
    clients::JWKS,
];

fn read_client_row(row: &Row) -> Result<Client, StorageError> {
    let capabilities: Vec<String> = row.get(5);
    let id_token_algorithm: Option<String> = row.get(12);
    let auth_method: String = row.get(13);
    let auth_signing_alg: Option<String> = row.get(14);
    let response_types: Vec<String> = row.get(16);
    let request_object_signing_alg: Option<String> = row.get(17);
    // The schema holds the same lists: a name unknown here was not written
    // by this binary.
    Ok(Client {
        session_origins: row.get(27),
        id: row.get(0),
        client_id: row.get(1),
        name: row.get(2),
        auth_method: ClientAuthMethod::parse(&auth_method).ok_or(StorageError::Failed)?,
        auth_signing_alg: auth_signing_alg
            .map(|name| AssertionAlgorithm::parse(&name).ok_or(StorageError::Failed))
            .transpose()?,
        allows_client_credentials: row.get(3),
        allows_authorization_code: row.get(8),
        redirect_uris: row.get(9),
        response_types: response_types
            .iter()
            .map(|name| ResponseType::read(name).ok_or(StorageError::Failed))
            .collect::<Result<_, _>>()?,
        post_logout_redirect_uris: row.get(10),
        frontchannel_logout_uri: row.get(19),
        backchannel_logout_uri: row.get(21),
        jwks_uri: row.get(22),
        request_uris: row.get(23),
        initiate_login_uri: row.get(26),
        subject_type: read_subject_type(row.get(24))?,
        sector_identifier_uri: row.get(25),
        requires_consent: row.get(11),
        scopes: row.get(4),
        capabilities: capabilities
            .iter()
            .map(|name| Capability::parse(name).ok_or(StorageError::Failed))
            .collect::<Result<_, _>>()?,
        id_token_signed_response_alg: id_token_algorithm
            .map(|name| SignatureAlgorithm::parse(&name).ok_or(StorageError::Failed))
            .transpose()?,
        request_object_signing_alg: request_object_signing_alg
            .map(|name| AssertionAlgorithm::parse(&name).ok_or(StorageError::Failed))
            .transpose()?,
        require_signed_request_object: row.get(18),
        require_pkce: row.get(20),
        require_pushed_authorization_requests: row.get(28),
        enabled: row.get(6),
        self_registered: row.get(15),
        created_at: row.get(7),
    })
}

/// The schema holds the same rule: a sector unknown here was not written by
/// this binary.
fn read_subject_type(sector: Option<&str>) -> Result<SubjectType, StorageError> {
    SubjectType::read_kept(sector).ok_or(StorageError::Failed)
}

/// What proves a client, after the columns of [`CLIENT`].
fn read_proof_row(row: &Row) -> KeptProof {
    let after = CLIENT.len();
    KeptProof {
        secret_digest: row.get(after),
        sealed_secret: row.get(after + 1),
        jwks: row.get(after + 2),
    }
}

/// The clients of a realm in the order asked for. The identifier is unique
/// in the realm: the order is total, so a window neither repeats a row nor
/// skips one.
fn order_clients(window: ListWindow, order: ClientOrder) -> ListQuery {
    match order {
        ClientOrder::ClientId(direction) => {
            ListQuery::new(window).sorted_by(clients::CLIENT_ID, translate_direction(direction))
        }
    }
}

/// A page of clients, without what proves them.
fn select_client_page(ordered: &ListQuery) -> Built<'_> {
    ordered.select(clients::TABLE, CLIENT)
}

#[async_trait]
impl ClientStore for PgUnitOfWork {
    async fn read_session_clients(
        &mut self,
        most: u32,
    ) -> Result<Vec<SessionClient>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(READ_SESSION_CLIENTS, &[&tenant, &realm, &i64::from(most)])
            .await?;
        Ok(rows
            .iter()
            .map(|row| SessionClient {
                enabled: row.get(0),
                origins: row.get(1),
            })
            .collect())
    }

    async fn insert_client(
        &mut self,
        client: &Client,
        proof: &KeptProof,
    ) -> Result<(), StorageError> {
        let capabilities: Vec<&str> = client
            .capabilities
            .iter()
            .map(|granted| granted.name())
            .collect();
        let id_token_algorithm = client
            .id_token_signed_response_alg
            .map(SignatureAlgorithm::name);
        let auth_method = client.auth_method.name();
        let auth_signing_alg = client.auth_signing_alg.map(AssertionAlgorithm::name);
        let request_object_signing_alg = client
            .request_object_signing_alg
            .map(AssertionAlgorithm::name);
        let response_types: Vec<&str> = client
            .response_types
            .iter()
            .map(|kind| kind.name())
            .collect();
        let subject_sector = client.subject_type.sector().map(Sector::as_str);
        let insert = Insert::into(
            clients::TABLE,
            vec![
                col(clients::CLIENT_ROW_ID, &client.id),
                col(clients::CLIENT_ID, &client.client_id),
                col(clients::NAME, &client.name),
                col(clients::SECRET_DIGEST, &proof.secret_digest),
                col(clients::AUTH_METHOD, &auth_method),
                col(clients::SEALED_SECRET, &proof.sealed_secret),
                col(clients::JWKS, &proof.jwks),
                col(clients::AUTH_SIGNING_ALG, &auth_signing_alg),
                col(
                    clients::ALLOWS_CLIENT_CREDENTIALS,
                    &client.allows_client_credentials,
                ),
                col(
                    clients::ALLOWS_AUTHORIZATION_CODE,
                    &client.allows_authorization_code,
                ),
                col(clients::REDIRECT_URIS, &client.redirect_uris),
                col(clients::RESPONSE_TYPES, &response_types),
                col(
                    clients::POST_LOGOUT_REDIRECT_URIS,
                    &client.post_logout_redirect_uris,
                ),
                col(
                    clients::FRONTCHANNEL_LOGOUT_URI,
                    &client.frontchannel_logout_uri,
                ),
                col(
                    clients::BACKCHANNEL_LOGOUT_URI,
                    &client.backchannel_logout_uri,
                ),
                col(clients::JWKS_URI, &client.jwks_uri),
                col(clients::REQUEST_URIS, &client.request_uris),
                col(clients::INITIATE_LOGIN_URI, &client.initiate_login_uri),
                col(clients::SESSION_ORIGINS, &client.session_origins),
                col(clients::SUBJECT_SECTOR, &subject_sector),
                col(
                    clients::SECTOR_IDENTIFIER_URI,
                    &client.sector_identifier_uri,
                ),
                col(clients::REQUIRES_CONSENT, &client.requires_consent),
                col(clients::SELF_REGISTERED, &client.self_registered),
                col(clients::SCOPES, &client.scopes),
                col(clients::CAPABILITIES, &capabilities),
                col(clients::ID_TOKEN_SIGNED_RESPONSE_ALG, &id_token_algorithm),
                col(
                    clients::REQUEST_OBJECT_SIGNING_ALG,
                    &request_object_signing_alg,
                ),
                col(
                    clients::REQUIRE_SIGNED_REQUEST_OBJECT,
                    &client.require_signed_request_object,
                ),
                col(clients::REQUIRE_PKCE, &client.require_pkce),
                col(
                    clients::REQUIRE_PUSHED_AUTHORIZATION_REQUESTS,
                    &client.require_pushed_authorization_requests,
                ),
                col(clients::ENABLED, &client.enabled),
                col(clients::CREATED_AT, &client.created_at),
            ],
        )
        .build();
        self.execute(&insert).await.map(|_| ())
    }

    async fn read_client(&mut self, client_id: &str) -> Result<Option<Client>, StorageError> {
        let select = Select::from(clients::TABLE, CLIENT)
            .filter(Criteria::new().where_equal(clients::CLIENT_ID, &client_id))
            .build();
        self.read_one(&select)
            .await?
            .as_ref()
            .map(read_client_row)
            .transpose()
    }

    async fn read_client_for_update(
        &mut self,
        client_id: &str,
    ) -> Result<Option<Client>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        self.read_raw(READ_CLIENT_FOR_UPDATE, &[&tenant, &realm, &client_id])
            .await?
            .first()
            .map(read_client_row)
            .transpose()
    }

    async fn read_client_for_update_within(
        &mut self,
        client_id: &str,
        bound: Duration,
    ) -> Result<Option<Client>, StorageError> {
        let bound = bound.as_millis().to_string();
        let replaced = self.read_raw(REPLACE_BOUNDS, &[&bound]).await?;
        let replaced = replaced.first().ok_or(StorageError::Failed)?;
        let (of_a_lock, of_a_statement): (&str, &str) = (replaced.get(0), replaced.get(1));
        // One that waited in vain ends the unit, and its bounds with it.
        let taken = self.read_client_for_update(client_id).await?;
        self.read_raw(RESTORE_BOUNDS, &[&of_a_lock, &of_a_statement])
            .await?;
        Ok(taken)
    }

    async fn read_client_for_share(
        &mut self,
        client_id: &str,
    ) -> Result<Option<Client>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        self.read_raw(READ_CLIENT_FOR_SHARE, &[&tenant, &realm, &client_id])
            .await?
            .first()
            .map(read_client_row)
            .transpose()
    }

    async fn read_client_standing(
        &mut self,
        client_id: &str,
    ) -> Result<Option<ClientStanding>, StorageError> {
        let select = Select::from(clients::TABLE, STANDING)
            .filter(Criteria::new().where_equal(clients::CLIENT_ID, &client_id))
            .build();
        self.read_one(&select)
            .await?
            .map(|row| {
                Ok(ClientStanding {
                    enabled: row.get(0),
                    self_registered: row.get(1),
                    subject_type: read_subject_type(row.get(2))?,
                })
            })
            .transpose()
    }

    async fn read_client_with_proof(
        &mut self,
        client_id: &str,
    ) -> Result<Option<(Client, KeptProof)>, StorageError> {
        let select = Select::from(clients::TABLE, CLIENT_WITH_PROOF)
            .filter(Criteria::new().where_equal(clients::CLIENT_ID, &client_id))
            .build();
        self.read_one(&select)
            .await?
            .as_ref()
            .map(|row| Ok((read_client_row(row)?, read_proof_row(row))))
            .transpose()
    }

    async fn list_clients(
        &mut self,
        window: ListWindow,
        order: ClientOrder,
    ) -> Result<Vec<Client>, StorageError> {
        let ordered = order_clients(window, order);
        let page = select_client_page(&ordered);
        self.read_all(&page)
            .await?
            .iter()
            .map(read_client_row)
            .collect()
    }

    async fn count_clients_at_most(&mut self, limit: u32) -> Result<u64, StorageError> {
        const COUNT_BOUNDED: &str = "
            SELECT count(*) FROM (
                SELECT 1 FROM clients WHERE tenant_id = $1 AND realm_id = $2 LIMIT $3
            ) AS held";
        let (tenant, realm) = self.scope_keys();
        let counted: i64 = self
            .read_raw(COUNT_BOUNDED, &[&tenant, &realm, &i64::from(limit)])
            .await?
            .first()
            .ok_or(StorageError::Failed)?
            .get(0);
        u64::try_from(counted).map_err(|_| StorageError::Failed)
    }

    async fn count_clients(&mut self) -> Result<u64, StorageError> {
        let total = ListQuery::count(clients::TABLE);
        let counted: i64 = self
            .read_one(&total)
            .await?
            .ok_or(StorageError::Failed)?
            .get(0);
        u64::try_from(counted).map_err(|_| StorageError::Failed)
    }

    async fn write_client_capabilities(
        &mut self,
        client_id: &str,
        capabilities: &[Capability],
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let names: Vec<&str> = capabilities
            .iter()
            .map(|capability| capability.name())
            .collect();
        let written = self
            .execute_raw(WRITE_CAPABILITIES, &[&tenant, &realm, &client_id, &names])
            .await?;
        Ok(written == 1)
    }

    async fn write_client_secret(
        &mut self,
        client_id: &str,
        secret_digest: Option<&[u8]>,
        sealed_secret: Option<&[u8]>,
    ) -> Result<bool, StorageError> {
        let update = Update::table(
            clients::TABLE,
            vec![
                col(clients::SECRET_DIGEST, &secret_digest),
                col(clients::SEALED_SECRET, &sealed_secret),
            ],
            Criteria::new().where_equal(clients::CLIENT_ID, &client_id),
        )
        .build()
        .map_err(|_| StorageError::Failed)?;
        Ok(self.execute(&update).await? == 1)
    }

    async fn write_client_auth_method(
        &mut self,
        client_id: &str,
        method: ClientAuthMethod,
    ) -> Result<bool, StorageError> {
        let name = method.name();
        let update = Update::table(
            clients::TABLE,
            vec![col(clients::AUTH_METHOD, &name)],
            Criteria::new().where_equal(clients::CLIENT_ID, &client_id),
        )
        .build()
        .map_err(|_| StorageError::Failed)?;
        Ok(self.execute(&update).await? == 1)
    }

    async fn write_client_metadata(
        &mut self,
        client: &Client,
        jwks: Option<&serde_json::Value>,
        moved_at: Option<OffsetDateTime>,
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let id_token_algorithm = client
            .id_token_signed_response_alg
            .map(SignatureAlgorithm::name);
        let auth_signing_alg = client.auth_signing_alg.map(AssertionAlgorithm::name);
        let request_object_signing_alg = client
            .request_object_signing_alg
            .map(AssertionAlgorithm::name);
        let written = self
            .execute_raw(
                WRITE_CLIENT_METADATA,
                &[
                    &tenant,
                    &realm,
                    &client.client_id,
                    &client.name,
                    &client.scopes,
                    &client.redirect_uris,
                    &client.post_logout_redirect_uris,
                    &id_token_algorithm,
                    &auth_signing_alg,
                    &jwks,
                    &client.frontchannel_logout_uri,
                    &client.backchannel_logout_uri,
                    &moved_at,
                    &client.jwks_uri,
                    &client.request_uris,
                    &request_object_signing_alg,
                    &client.initiate_login_uri,
                    &client.require_pkce,
                ],
            )
            .await?;
        Ok(written == 1)
    }

    async fn disable_client(&mut self, client_id: &str) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let disabled = self
            .execute_raw(DISABLE_CLIENT, &[&tenant, &realm, &client_id])
            .await?;
        Ok(disabled == 1)
    }

    async fn list_capability_holders(&mut self) -> Result<Vec<CapabilityHolder>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let listed = self.read_raw(LIST_HOLDERS, &[&tenant, &realm]).await?;
        let read = |row: &Row| {
            let names: Vec<String> = row.get(1);
            Ok(CapabilityHolder {
                client_id: row.get(0),
                capabilities: names
                    .iter()
                    .map(|name| Capability::parse(name).ok_or(StorageError::Failed))
                    .collect::<Result<_, _>>()?,
            })
        };
        listed.iter().map(read).collect()
    }

    async fn read_client_closing(
        &mut self,
        client_id: &str,
        least: Duration,
    ) -> Result<Option<ClientClosing>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let least = least.as_secs_f64();
        let read = self
            .read_raw(READ_CLIENT_CLOSING, &[&tenant, &realm, &client_id, &least])
            .await?;
        Ok(read.first().map(|row| ClientClosing {
            is_over: row.get(0),
            jwks: row.get(1),
            replaced_keys: row.get(2),
        }))
    }

    async fn enable_client(
        &mut self,
        client_id: &str,
        proof: &KeptProof,
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let enabled = self
            .execute_raw(
                ENABLE_CLIENT,
                &[
                    &tenant,
                    &realm,
                    &client_id,
                    &proof.secret_digest,
                    &proof.sealed_secret,
                    &proof.jwks,
                ],
            )
            .await?;
        Ok(enabled == 1)
    }

    async fn record_client_assertion(
        &mut self,
        client_id: &str,
        token_id: &str,
        kept_until: OffsetDateTime,
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let inserted = self
            .execute_raw(
                RECORD_ASSERTION,
                &[&tenant, &realm, &client_id, &token_id, &kept_until],
            )
            .await?;
        Ok(inserted == 1)
    }
}

#[cfg(test)]
mod tests {
    use saffui_core::clients::store::{ClientOrder, ListWindow};

    use pgcore::migrate::EMBEDDED;
    use pgcore::testkit::TestDatabase;
    use tokio_postgres::Client;

    use super::{
        CLIENT, CLIENT_WITH_PROOF, READ_CLIENT_FOR_SHARE, READ_CLIENT_FOR_UPDATE,
        READ_SESSION_CLIENTS, order_clients, select_client_page,
    };

    #[test]
    fn a_page_of_clients_reads_nothing_of_what_proves_them() {
        let ordered = order_clients(ListWindow { first: 0, max: 10 }, ClientOrder::default());
        let page = select_client_page(&ordered);

        let read: Vec<&str> = page.sql.split([' ', ',']).collect();
        for proof in ["secret_digest", "sealed_secret", "jwks"] {
            assert!(!read.contains(&proof), "{proof} in {}", page.sql);
        }
        assert!(page.sql.contains("auth_method"), "{}", page.sql);
    }

    #[test]
    fn a_client_read_with_its_proof_reads_the_client_first() {
        assert_eq!(&CLIENT_WITH_PROOF[..CLIENT.len()], CLIENT);
        assert_eq!(CLIENT_WITH_PROOF.len(), CLIENT.len() + 3);
    }

    #[test]
    fn a_client_is_read_and_taken_by_one_statement_of_the_columns_of_a_client() {
        let columns: Vec<&str> = CLIENT.iter().map(|column| column.0).collect();

        for (statement, lock) in [
            (READ_CLIENT_FOR_UPDATE, "FOR NO KEY UPDATE"),
            (READ_CLIENT_FOR_SHARE, "FOR SHARE"),
        ] {
            let written = statement.split_whitespace().collect::<Vec<_>>().join(" ");
            // The whole clause: the security of rows would hide a scope left out.
            assert_eq!(
                written,
                format!(
                    "SELECT {} FROM clients \
                     WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3 {lock}",
                    columns.join(", ")
                )
            );
        }
    }

    /// Twenty thousand clients of one realm, 32 of them opted in: the frame
    /// reads these, planned for that realm or for any, by the index that holds
    /// them alone and in its order, and reads nothing of their addresses.
    #[tokio::test]
    async fn the_clients_the_frame_watches_are_read_by_their_index_alone() {
        let database = TestDatabase::create(EMBEDDED).await;
        let owner = database
            .plan("saffui_owner")
            .connect_directly()
            .await
            .expect("a connection");
        let (tenant, realm) = (
            "00000000-0000-0000-0000-000000000001",
            "00000000-0000-0000-0000-000000000002",
        );
        let scoped = format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '{tenant}', true),
                    set_config('saffui.realm', '{realm}', true);"
        );
        owner
            .batch_execute(&format!(
                "{scoped}
                 INSERT INTO tenants VALUES ('{tenant}', 'acme', now());
                 INSERT INTO realms VALUES ('{tenant}', '{realm}', 'acme', true, now());
                 INSERT INTO clients (tenant_id, realm_id, client_row_id, client_id, name,
                     allows_client_credentials, scopes, enabled, created_at,
                     allows_authorization_code, redirect_uris, post_logout_redirect_uris,
                     requires_consent, auth_method, self_registered, session_origins)
                 SELECT '{tenant}', '{realm}', gen_random_uuid(), 'client-' || n, 'Client',
                        false, '{{}}', true, now(), true, ARRAY['https://app.example.org/cb'],
                        '{{}}', false, 'none', false,
                        CASE WHEN n % 625 = 0 THEN ARRAY['https://app.example.org'] END
                 FROM generate_series(1, 20000) n;
                 COMMIT;
                 ANALYZE clients;"
            ))
            .await
            .expect("the clients of a realm");

        let named = format!("'{tenant}', '{realm}'");
        for mode in ["force_generic_plan", "force_custom_plan"] {
            assert_watched_read_by_index(&owner, &scoped, &named, mode).await;
        }
    }

    async fn assert_watched_read_by_index(owner: &Client, scoped: &str, named: &str, mode: &str) {
        owner
            .batch_execute(&format!(
                "{scoped}
                 SET LOCAL plan_cache_mode = {mode};
                 PREPARE watched (uuid, uuid, bigint) AS {READ_SESSION_CLIENTS}"
            ))
            .await
            .expect("the clients watched, prepared");
        let plan = owner
            .query(
                &format!("EXPLAIN (VERBOSE, COSTS OFF) EXECUTE watched ({named}, 33)"),
                &[],
            )
            .await
            .expect("the plan");
        let read = owner
            .query(&format!("EXECUTE watched ({named}, 33)"), &[])
            .await
            .expect("the clients watched");
        owner
            .batch_execute("ROLLBACK; DEALLOCATE watched")
            .await
            .expect("a rollback");

        assert_eq!(read.len(), 32);
        let plan: Vec<String> = plan.iter().map(|row| row.get(0)).collect();
        assert!(
            plan.iter()
                .any(|line| line.contains("using clients_session_management")),
            "{mode}: {plan:#?}"
        );
        for refused in ["Seq Scan", "redirect_uris"] {
            assert!(
                !plan.iter().any(|line| line.contains(refused)),
                "{mode}: {plan:#?}"
            );
        }
        let sorted = plan.iter().any(|line| {
            let node = line.trim_start().trim_start_matches("->  ");
            node.starts_with("Sort") && !node.starts_with("Sort Key")
        });
        assert!(!sorted, "{mode}: {plan:#?}");
    }
}
