-- Where a client publishes what this server reads: the keys it signs with,
-- in place of keys the realm keeps, and its request objects (RFC 9101,
-- section 5.2). An administrator names them when the client is made, and
-- the serving role is granted no update of either. A client made before has
-- none: a column with no default, or a constant one, rewrites no row. The
-- table is held under ACCESS EXCLUSIVE from the first statement to the
-- commit, every read of a client waiting, `/token` included, the trigger
-- made again included: on 100 000 clients, 3.4 ms at most in three
-- runs.
-- Keys are given or published, never both, and published for no client
-- that holds a capability, which whoever serves at the address would hold,
-- nor one that registered itself. A node reads each address whole: their
-- length and their count are bounded here. The rules bind every row written
-- from now on, and the next migration checks those already there.
ALTER TABLE clients
    ADD COLUMN jwks_uri text,
    ADD COLUMN request_uris text[] NOT NULL DEFAULT '{}',
    DROP CONSTRAINT clients_proof_fits_method,
    ADD CONSTRAINT clients_proof_fits_method CHECK (
        CASE
            WHEN auth_method IN ('client_secret_basic', 'client_secret_post') THEN
                secret_digest IS NOT NULL AND sealed_secret IS NULL AND jwks IS NULL
                AND jwks_uri IS NULL
            WHEN auth_method = 'client_secret_jwt' THEN
                secret_digest IS NULL AND sealed_secret IS NOT NULL AND jwks IS NULL
                AND jwks_uri IS NULL
            WHEN auth_method = 'private_key_jwt' THEN
                secret_digest IS NULL AND sealed_secret IS NULL
                AND (jwks IS NULL) <> (jwks_uri IS NULL)
            -- A client that proves nothing gets no token as itself.
            WHEN auth_method = 'none' THEN
                secret_digest IS NULL AND sealed_secret IS NULL AND jwks IS NULL
                AND jwks_uri IS NULL AND NOT allows_client_credentials
            ELSE false
        END
    ) NOT VALID,
    ADD CONSTRAINT clients_jwks_uri_bounded CHECK (
        jwks_uri IS NULL
        OR (pg_catalog.octet_length(jwks_uri) <= 2000 AND NOT self_registered)
    ) NOT VALID,
    ADD CONSTRAINT clients_jwks_uri_without_capabilities CHECK (
        jwks_uri IS NULL OR capabilities = '{}'
    ) NOT VALID,
    -- Each address of 1 to 512 printable bytes, between single spaces: a
    -- pattern repeats 255 times at most, and the count of the pieces says
    -- that no address holds a space, nor is null.
    ADD CONSTRAINT clients_request_uris_bounded CHECK (
        pg_catalog.cardinality(request_uris) = 0
        OR (pg_catalog.array_ndims(request_uris) = 1
            AND pg_catalog.cardinality(request_uris) <= 10
            AND pg_catalog.array_to_string(request_uris, ' ')
                ~ '^[!-~]{1,255}[!-~]{0,255}[!-~]{0,2}( [!-~]{1,255}[!-~]{0,255}[!-~]{0,2})*$'
            AND pg_catalog.cardinality(pg_catalog.string_to_array(
                pg_catalog.array_to_string(request_uris, ' '), ' '))
                = pg_catalog.cardinality(request_uris))
    ) NOT VALID,
    -- Only an application that signs its requests publishes them.
    ADD CONSTRAINT clients_request_uris_signed CHECK (
        pg_catalog.cardinality(request_uris) = 0
        OR (request_object_signing_alg IS NOT NULL AND allows_authorization_code)
    ) NOT VALID;

-- The trigger names the columns it guards, and a list of columns is not
-- changed in place: it is made again, under the lock the columns took. The
-- function stays as it is.
DROP TRIGGER clients_rewritten_when_registered ON clients;
CREATE TRIGGER clients_rewritten_when_registered BEFORE UPDATE OF
    name, scopes, redirect_uris, post_logout_redirect_uris, id_token_signed_response_alg,
    auth_signing_alg, jwks, frontchannel_logout_uri, backchannel_logout_uri,
    backchannel_host_changed_at, jwks_uri, request_uris ON clients
    FOR EACH ROW EXECUTE FUNCTION saffui_rewrite_registered_clients_only();
