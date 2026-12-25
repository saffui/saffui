-- What a realm asks of every sign-in, one row per realm, written by an
-- administrator and read with each session. A realm has none until one is
-- written: nothing more is asked than without it. Creating the key to the
-- realms holds them under SHARE ROW EXCLUSIVE until migrate commits: reads
-- go on, the creation of a realm waits, the table is empty. On 100 000
-- realms its statements took 6 ms at most in three runs.
CREATE TABLE sign_in_policies (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    second_factor_required boolean NOT NULL,
    -- Seconds since the sign-in of a session past which it no longer answers
    -- an authorization request. None: the lifetime of the session alone.
    max_authentication_age integer
        CHECK (max_authentication_age BETWEEN 300 AND 43200),
    PRIMARY KEY (tenant_id, realm_id),
    FOREIGN KEY (tenant_id, realm_id) REFERENCES realms
);

ALTER TABLE sign_in_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE sign_in_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY sign_in_policies_scope ON sign_in_policies
    USING (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm())
    WITH CHECK (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm());

-- What an operator granted by default on the tables made from now on is
-- taken back first. The role that serves reads the row with each session
-- and writes it whole; nothing removes it.
REVOKE ALL ON sign_in_policies
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT SELECT (tenant_id, realm_id, second_factor_required, max_authentication_age),
      INSERT (tenant_id, realm_id, second_factor_required, max_authentication_age),
      UPDATE (second_factor_required, max_authentication_age)
    ON sign_in_policies TO saffui_app;
