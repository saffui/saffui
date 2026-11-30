-- The code sent to a person to prove their address: one at a time, and a
-- later one replaces it. The code and the address are kept by digests under
-- a key the database does not hold: whoever reads the table can try neither
-- the hundred million codes nor an address.
-- The key to the people, and the trigger on them, hold them under SHARE ROW
-- EXCLUSIVE until the commit, so that the creation of one waits: the key is
-- checked against a table still empty, and on 1 000 000 people the hold took
-- 9 ms at most in six runs.
CREATE TABLE email_challenges (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    person_id uuid NOT NULL,
    address_digest bytea NOT NULL,
    code_digest bytea NOT NULL,
    -- How many codes were judged against it. The bound is held here too.
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    sent_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, person_id),
    FOREIGN KEY (tenant_id, realm_id, person_id) REFERENCES persons ON DELETE CASCADE
);

ALTER TABLE email_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE email_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY email_challenges_scope ON email_challenges
    USING (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm())
    WITH CHECK (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm());

CREATE INDEX email_challenges_expiry ON email_challenges (expires_at);

GRANT SELECT, INSERT, UPDATE (address_digest, code_digest, attempts, sent_at, expires_at), DELETE
    ON email_challenges TO saffui_app;
-- A code nobody typed back is purged when it expires.
GRANT SELECT, DELETE ON email_challenges TO saffui_retention;

-- What proving an address changes of its person, and nothing else.
GRANT UPDATE (email_verified) ON persons TO saffui_app;

-- An address is verified, not a person: whoever changes it, whatever the
-- statement says, the next one is to be proven again. The function runs as
-- whoever updates and reads no table; its path is its own, or the operators
-- it compares with would be those of that role.
CREATE FUNCTION saffui_unverify_changed_email() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, public, pg_temp
    AS $$
BEGIN
    IF NEW.email IS DISTINCT FROM OLD.email THEN
        NEW.email_verified := false;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER persons_email_change BEFORE UPDATE OF email ON persons
    FOR EACH ROW EXECUTE FUNCTION saffui_unverify_changed_email();
REVOKE ALL ON FUNCTION saffui_unverify_changed_email() FROM PUBLIC;
