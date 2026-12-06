-- The pairs of a session and the client it is to tell that an ending finds
-- past the hundred it signs at once, or that a sign-in ends when it ends the
-- oldest session of a person: kept in its transaction, signed and written in
-- the outbox by a node soon after, then removed; removed unsigned once they
-- lived ten minutes, or once their client is not to be told. Identifiers
-- alone, no secret: what the token says is read when it is signed. Whether
-- the client registered itself is copied, so that a node takes the pairs in
-- the order an ending tells: those of clients an administrator made first.
-- The key to the sessions holds them under SHARE ROW EXCLUSIVE until the
-- commit, every write of a session waiting: the table is made empty, and no
-- other is held, so that it lasts the time of a few statements.
CREATE TABLE backchannel_deferred (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    session_id uuid NOT NULL,
    client_id text NOT NULL CHECK (octet_length(client_id) <= 64),
    person_id uuid NOT NULL,
    self_registered boolean NOT NULL,
    ended_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, session_id, client_id),
    FOREIGN KEY (tenant_id, realm_id, session_id) REFERENCES sessions ON DELETE CASCADE,
    CHECK (expires_at > ended_at AND expires_at - ended_at <= interval '1 hour')
);

ALTER TABLE backchannel_deferred ENABLE ROW LEVEL SECURITY;
ALTER TABLE backchannel_deferred FORCE ROW LEVEL SECURITY;
CREATE POLICY backchannel_deferred_scope ON backchannel_deferred
    USING (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm())
    WITH CHECK (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm());

-- The pairs of a realm in the order they are taken, and in the order they
-- expire: a round reads the pairs it takes or removes, never the whole of
-- what a realm keeps.
CREATE INDEX backchannel_deferred_turn ON backchannel_deferred
    (tenant_id, realm_id, self_registered, ended_at, session_id, client_id);
CREATE INDEX backchannel_deferred_expiry ON backchannel_deferred
    (tenant_id, realm_id, expires_at, session_id, client_id);

-- What an operator granted by default on the tables made from now on is
-- taken back first. The role that serves keeps, signs and removes the pairs
-- in the unit of its realm; the relay reads which realms keep some, and
-- nothing else of them.
REVOKE ALL ON backchannel_deferred
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT INSERT (tenant_id, realm_id, session_id, client_id, person_id, self_registered, ended_at,
              expires_at),
    SELECT (tenant_id, realm_id, session_id, client_id, person_id, self_registered, ended_at,
            expires_at),
    DELETE
    ON backchannel_deferred TO saffui_app;
GRANT SELECT (tenant_id, realm_id) ON backchannel_deferred TO saffui_relay;
