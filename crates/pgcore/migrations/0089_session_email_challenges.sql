-- A code sent to prove an address belongs to the session that asked for it:
-- it waits in a row of that session, which a later code asked for there
-- replaces. No other session of the person replaces, counts at or spends
-- it, and it goes with its session, by the key that leads to it, when the
-- session or its person is removed: one at most for each session. Retention
-- is granted nothing on it.
-- The table has a name of its own: a statement that names the table of the
-- version before reaches none of these rows.
-- The sessions are held under SHARE ROW EXCLUSIVE until the commit, and no
-- other table served: the key is checked against a table still empty, and on
-- 1 000 000 sessions the hold took 9 ms at most in four runs.
CREATE TABLE session_email_challenges (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    session_id uuid NOT NULL,
    person_id uuid NOT NULL,
    address_digest bytea NOT NULL,
    code_digest bytea NOT NULL,
    -- How many codes were judged against it. The bound is held here too.
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    sent_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, session_id),
    FOREIGN KEY (tenant_id, realm_id, session_id) REFERENCES sessions ON DELETE CASCADE
);

ALTER TABLE session_email_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE session_email_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY session_email_challenges_scope ON session_email_challenges
    USING (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm())
    WITH CHECK (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm());

-- What an operator granted by default on the tables made from now on is
-- taken back first. The role that serves keeps, counts at, reads and spends
-- the code of a session; no other role reads it.
REVOKE ALL ON session_email_challenges
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT INSERT (tenant_id, realm_id, session_id, person_id, address_digest, code_digest, sent_at,
              expires_at),
    SELECT (tenant_id, realm_id, session_id, person_id, address_digest, code_digest, attempts,
            sent_at, expires_at),
    UPDATE (address_digest, code_digest, attempts, sent_at, expires_at),
    DELETE
    ON session_email_challenges TO saffui_app;
