-- An end asked from another session of the person, or by an administrator,
-- writes its line first, in a transaction of its own, then
-- ends the session. Every statement that decides an answer for a session
-- reads its line in the same statement: from the commit of the line on, no
-- answer is decided for the session, and one decided before is completed.
-- The key to the sessions takes a session in FOR KEY SHARE, which neither an
-- answer nor an end waits for. A line goes with its session, by the key:
-- retention removes the session and nothing else.
-- The table is new and empty: its key to the sessions holds them under SHARE
-- ROW EXCLUSIVE until the commit, every write of a session waiting; on
-- 1 000 000 sessions the migration took 14 ms at most in three runs.
CREATE TABLE session_endings (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    session_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, session_id),
    FOREIGN KEY (tenant_id, realm_id, session_id) REFERENCES sessions ON DELETE CASCADE
);

ALTER TABLE session_endings ENABLE ROW LEVEL SECURITY;
ALTER TABLE session_endings FORCE ROW LEVEL SECURITY;
CREATE POLICY session_endings_scope ON session_endings
    USING (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm())
    WITH CHECK (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm());

-- What an operator granted by default on the tables made from now on is
-- taken back first. A line is written once and never changed.
REVOKE ALL ON session_endings
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT SELECT (tenant_id, realm_id, session_id),
      INSERT (tenant_id, realm_id, session_id)
    ON session_endings TO saffui_app;
