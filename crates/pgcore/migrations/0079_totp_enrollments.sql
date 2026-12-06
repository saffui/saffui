-- A setting up of an application belongs to the session that began it: the
-- secret it is shown waits for its first code in a row of that session. No
-- other session of the person replaces, spends or confirms it, and it goes
-- with its session, by the key that leads to it, when retention removes the
-- session: one at most for each session. The sessions are held under SHARE
-- ROW EXCLUSIVE until the commit, and no other table served.
CREATE TABLE totp_enrollments (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    session_id uuid NOT NULL,
    person_id uuid NOT NULL,
    -- Sealed for the row of its person, as the application it becomes.
    sealed_secret bytea NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, session_id),
    FOREIGN KEY (tenant_id, realm_id, session_id) REFERENCES sessions ON DELETE CASCADE
);

ALTER TABLE totp_enrollments ENABLE ROW LEVEL SECURITY;
ALTER TABLE totp_enrollments FORCE ROW LEVEL SECURITY;
CREATE POLICY totp_enrollments_scope ON totp_enrollments
    USING (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm())
    WITH CHECK (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm());

-- What an operator granted by default on the tables made from now on is
-- taken back first. The role that serves keeps, reads, replaces and removes
-- the secret of a session; no other role reads it.
REVOKE ALL ON totp_enrollments
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT INSERT (tenant_id, realm_id, session_id, person_id, sealed_secret, created_at),
    SELECT (tenant_id, realm_id, session_id, person_id, sealed_secret, created_at),
    UPDATE (sealed_secret, created_at),
    DELETE
    ON totp_enrollments TO saffui_app;
