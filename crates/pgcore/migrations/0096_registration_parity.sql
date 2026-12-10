-- A client that registered itself is judged by the rules of its realm, as
-- one an administrator made: the types it asks for, its keys and requests
-- published at addresses a node reads, and whether its codes are bound to a
-- verifier. Each is judged where the row is written, under the settings of
-- the realm: a code alone, and a verifier always, now rest on that judgment
-- alone, and no longer on a rule of the table. A client that proves nothing
-- still binds each code. The role that serves may now change whether the
-- codes of a client that registered itself are bound to a verifier; on any
-- other client, the trigger refuses an update of it to every role, the
-- owner of the table included.
-- Where another party starts a sign-in at a client is kept and said back,
-- never called: an `https` URL with no fragment, for a client that signs
-- people in. A client made before has none: a column with no default
-- rewrites no row. The table is held under ACCESS EXCLUSIVE from the first
-- statement to the commit, every read of a client waiting, `/token`
-- included, the trigger made again included: on 100 000 clients, 3.7 ms at
-- most in three runs. The rules bind every row written from now on, and the
-- next migration checks those already there.
ALTER TABLE clients
    ADD COLUMN initiate_login_uri text,
    DROP CONSTRAINT clients_registered_ask_a_code,
    DROP CONSTRAINT clients_registered_sign_no_request,
    DROP CONSTRAINT clients_registered_require_pkce,
    DROP CONSTRAINT clients_jwks_uri_bounded,
    ADD CONSTRAINT clients_jwks_uri_bounded CHECK (
        jwks_uri IS NULL OR pg_catalog.octet_length(jwks_uri) <= 2000
    ) NOT VALID,
    ADD CONSTRAINT clients_initiate_login_uri_bounded CHECK (
        initiate_login_uri IS NULL
        OR (pg_catalog.octet_length(initiate_login_uri) <= 2000
            AND initiate_login_uri ~ '^https://[^#[:space:][:cntrl:]]+$'
            AND allows_authorization_code)
    ) NOT VALID;

-- The role that serves changes them for a client that registered itself,
-- as it changes the rest: the trigger keeps every other client from it.
GRANT UPDATE (jwks_uri, request_uris, request_object_signing_alg, initiate_login_uri, require_pkce)
    ON clients TO saffui_app;

-- The trigger names the columns it guards, and a list of columns is not
-- changed in place: it is made again, under the lock the columns took. The
-- function stays as it is.
DROP TRIGGER clients_rewritten_when_registered ON clients;
CREATE TRIGGER clients_rewritten_when_registered BEFORE UPDATE OF
    name, scopes, redirect_uris, post_logout_redirect_uris, id_token_signed_response_alg,
    auth_signing_alg, jwks, frontchannel_logout_uri, backchannel_logout_uri,
    backchannel_host_changed_at, jwks_uri, request_uris, subject_sector,
    sector_identifier_uri, request_object_signing_alg, initiate_login_uri, require_pkce
    ON clients
    FOR EACH ROW EXECUTE FUNCTION saffui_rewrite_registered_clients_only();
