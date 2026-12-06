-- The sessions of a person, found by an index that leads to the open ones in
-- the order a sign-in ends the oldest of them: a sign-in past the most a
-- person keeps reads the fifty it keeps and the one it ends, however many of
-- their sessions ended or expired since. It replaces the index of the
-- sessions of a person, which it holds as its prefix: the setting up of a
-- factor, the end of the offline sessions of a client, the revocation of the
-- tokens of a person and the removal of a person read it as they read that
-- one.
-- Its price: the state of a session is indexed, so that ending a session is
-- no update in place any more: it writes each index of the table besides its
-- row.
-- Built in the transaction of the migration, where CONCURRENTLY cannot run:
-- the table is held under SHARE while it is built, every write of a session
-- waiting, then under ACCESS EXCLUSIVE from the drop of the old index to the
-- commit, every read waiting too. On 36 000 sessions the whole migration took
-- 86 ms at most in three runs, its connection included: a deployment that
-- keeps many more migrates off peak.
CREATE INDEX sessions_open_of_person ON sessions
    (tenant_id, realm_id, person_id, state, kind, authenticated_at DESC, session_id DESC);
DROP INDEX sessions_of_person;
