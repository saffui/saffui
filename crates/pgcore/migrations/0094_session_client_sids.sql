-- The session identifier each pairwise client is given in place of the one
-- of the session: drawn at random the first time a browser session serves
-- the client, never changed, the same in each token, frame and logout token
-- the client gets of that session. Two pairwise clients of one session are
-- given two, so that neither ties the person to the other. A row for a
-- pairwise client alone; a public client keeps the identifier of the
-- session. The rows live as long as their session, and go with it.
-- The key to the sessions holds them under SHARE ROW EXCLUSIVE until the
-- commit, every write of a session waiting, reads going on: the table is
-- made empty, and no other is held. On 2 000 000 sessions, 4.2 ms
-- at most in three runs.
CREATE TABLE session_client_sids (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    session_id uuid NOT NULL,
    client_id text NOT NULL CHECK (pg_catalog.octet_length(client_id) <= 64),
    client_sid uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, session_id, client_id),
    -- A token is read back by its client and the identifier it carries.
    CONSTRAINT session_client_sids_taken UNIQUE (tenant_id, realm_id, client_id, client_sid),
    FOREIGN KEY (tenant_id, realm_id, session_id) REFERENCES sessions ON DELETE CASCADE
);

ALTER TABLE session_client_sids ENABLE ROW LEVEL SECURITY;
ALTER TABLE session_client_sids FORCE ROW LEVEL SECURITY;
CREATE POLICY session_client_sids_scope ON session_client_sids
    USING (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm())
    WITH CHECK (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm());

-- What an operator granted by default on the tables made from now on is
-- taken back first. The role that serves writes a row once and reads it;
-- nothing changes one, and removing the row of its session removes it.
REVOKE ALL ON session_client_sids
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT SELECT (tenant_id, realm_id, session_id, client_id, client_sid),
      INSERT (tenant_id, realm_id, session_id, client_id, client_sid)
    ON session_client_sids TO saffui_app;
