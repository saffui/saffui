-- An application kept is confirmed from now on: what waited for a first code
-- goes, and a setting up begun before the upgrade is begun again. The rule
-- binds every row written from the lock on, and the next migration checks
-- those kept, under a lock that blocks no write. The owner names no tenant:
-- row security is lifted for the one statement that removes, in the
-- transaction that holds the table. Until the commit, every use of an
-- application waits, and so does every read of a session, which asks
-- whether its person holds one: a sign-in, and each request that carries a
-- session, for one scan of the table.
LOCK TABLE totp_authenticators IN ACCESS EXCLUSIVE MODE;
ALTER TABLE totp_authenticators
    ADD CONSTRAINT totp_authenticators_confirmed CHECK (confirmed_at IS NOT NULL) NOT VALID;
ALTER TABLE totp_authenticators NO FORCE ROW LEVEL SECURITY;
DELETE FROM totp_authenticators WHERE confirmed_at IS NULL;
ALTER TABLE totp_authenticators FORCE ROW LEVEL SECURITY;
