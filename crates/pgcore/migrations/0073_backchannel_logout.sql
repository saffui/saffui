-- Where this server posts to a client, from server to server, when a session
-- it served ends. A client made before has none: a column with no default
-- rewrites no row. The table is held under ACCESS EXCLUSIVE from the first
-- statement to the commit, every read of a client waiting, `/token`
-- included, the trigger made again included.
-- Only an application that signs people in has a session to be told of. The
-- rule binds every row written from now on, and the next migration checks
-- those already there.
-- When a client that registered itself moves its address to a host no person
-- allowed it on, the instant is kept: the sessions that served it before are
-- not told of at the new host.
ALTER TABLE clients
    ADD COLUMN backchannel_logout_uri text,
    ADD COLUMN backchannel_host_changed_at timestamptz,
    ADD CONSTRAINT clients_backchannel_for_applications
        CHECK (allows_authorization_code OR backchannel_logout_uri IS NULL) NOT VALID;

-- A client that registered itself rewrites it, as what else it says of itself.
GRANT UPDATE (backchannel_logout_uri, backchannel_host_changed_at) ON clients TO saffui_app;

-- A session that serves a client again after it moved its address takes the
-- instant of that service, which the person allowed: the instant of its line
-- is then that of the latest service that counts, no longer the first.
GRANT UPDATE (first_served_at) ON session_clients TO saffui_app;

-- The trigger names the columns it guards, and a list of columns is not
-- changed in place: it is made again, under the lock the column took.
DROP TRIGGER clients_rewritten_when_registered ON clients;
CREATE TRIGGER clients_rewritten_when_registered BEFORE UPDATE OF
    name, scopes, redirect_uris, post_logout_redirect_uris, id_token_signed_response_alg,
    auth_signing_alg, jwks, frontchannel_logout_uri, backchannel_logout_uri,
    backchannel_host_changed_at ON clients
    FOR EACH ROW EXECUTE FUNCTION saffui_rewrite_registered_clients_only();
