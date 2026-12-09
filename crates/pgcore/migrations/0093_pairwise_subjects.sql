-- A client chosen pairwise when it is made is given, for each person, a
-- subject of its sector alone (OpenID Connect Core, section 8): the host it
-- sends people back to, or the host of the document that lists its
-- addresses. Both are written when the client is made, and the serving role
-- is granted no update of either: a subject that moved would lose the
-- client every account it keeps. A client made before has neither: columns
-- with no default rewrite no row. The table is held under ACCESS EXCLUSIVE
-- from the first statement to the commit, every read of a client waiting,
-- `/token` included, the trigger made again included: on 100 000 clients,
-- 27.1 ms at most in three runs.
-- A sector is a name of letters, digits, dots, hyphens and underscores,
-- never an address nor a name of this machine: a last label that is a
-- number, in decimal or in hexadecimal, makes an address of the host for a
-- browser. Only a client that signs people in and holds no capability has
-- one. The rules bind every row
-- written from now on, and a later migration checks those already there.
ALTER TABLE clients
    ADD COLUMN subject_sector text,
    ADD COLUMN sector_identifier_uri text,
    ADD CONSTRAINT clients_subject_sector_named CHECK (
        subject_sector IS NULL
        OR (pg_catalog.octet_length(subject_sector) <= 253
            AND subject_sector ~ '^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$'
            AND subject_sector !~ '(^|[.])([0-9]+|0x[0-9a-f]*)$'
            AND subject_sector !~ '(^|[.])localhost$'
            AND allows_authorization_code AND capabilities = '{}')
    ) NOT VALID,
    ADD CONSTRAINT clients_sector_identifier_uri_bounded CHECK (
        sector_identifier_uri IS NULL
        OR (subject_sector IS NOT NULL
            AND pg_catalog.octet_length(sector_identifier_uri) <= 2000)
    ) NOT VALID;

-- The trigger names the columns it guards, and a list of columns is not
-- changed in place: it is made again, under the lock the columns took. The
-- function stays as it is.
DROP TRIGGER clients_rewritten_when_registered ON clients;
CREATE TRIGGER clients_rewritten_when_registered BEFORE UPDATE OF
    name, scopes, redirect_uris, post_logout_redirect_uris, id_token_signed_response_alg,
    auth_signing_alg, jwks, frontchannel_logout_uri, backchannel_logout_uri,
    backchannel_host_changed_at, jwks_uri, request_uris, subject_sector,
    sector_identifier_uri ON clients
    FOR EACH ROW EXECUTE FUNCTION saffui_rewrite_registered_clients_only();

-- The secret a realm derives the pairwise subjects of its clients from:
-- drawn once, sealed under the data key of the realm, never replaced, since
-- each subject would change with it. One row for each realm, held by the
-- key: of two first pairwise clients made at once, the second waits for the
-- first and writes nothing. No key to the realms: it would hold a second
-- served table.
CREATE TABLE subject_secrets (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    sealed_secret bytea NOT NULL CHECK (pg_catalog.octet_length(sealed_secret) <= 256),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id)
);

ALTER TABLE subject_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE subject_secrets FORCE ROW LEVEL SECURITY;
CREATE POLICY subject_secrets_scope ON subject_secrets
    USING (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm())
    WITH CHECK (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm());

-- What an operator granted by default on the tables made from now on is
-- taken back first. The role that serves writes the secret of its realm once
-- and reads it; nothing changes nor removes it.
REVOKE ALL ON subject_secrets
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT SELECT (tenant_id, realm_id, sealed_secret, created_at),
      INSERT (tenant_id, realm_id, sealed_secret, created_at)
    ON subject_secrets TO saffui_app;
