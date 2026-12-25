-- Retention passes over a session, a refresh token or a counter of the brake
-- another transaction holds, and removes it at a later pass; what goes with a
-- session it removes, it waits for. A lock asks the right to update one
-- column: the tenant, which can take no other value, since a realm belongs to
-- one tenant alone and each of these rows refers to its realm.
GRANT UPDATE (tenant_id) ON sessions, refresh_tokens, login_failures TO saffui_retention;

-- A session whose clients may still be told of its end is kept. Retention,
-- given nothing of the pairs by 0077, reads from here which sessions keep
-- some, and until when, and nothing else of them.
GRANT SELECT (tenant_id, realm_id, session_id, expires_at) ON backchannel_deferred
    TO saffui_retention;
