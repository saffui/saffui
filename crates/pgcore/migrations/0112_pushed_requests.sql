-- The requests clients push before they send the browser (RFC 9126), kept
-- under the digest of their reference until they are taken or expire. A
-- reference serves once, its own client alone, the row of that client
-- alone. The key to the realms holds them under SHARE ROW EXCLUSIVE until
-- the commit, every write of a realm waiting: the table is made empty, and
-- no other is held.
CREATE TABLE pushed_requests (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    reference_digest bytea NOT NULL CHECK (pg_catalog.octet_length(reference_digest) = 32),
    client_id text NOT NULL CHECK (pg_catalog.octet_length(client_id) BETWEEN 1 AND 64),
    client_row uuid NOT NULL,
    -- The node writes an object of strings and bounds its compact form at
    -- 16384 bytes; the text of jsonb adds a space after each colon and comma.
    parameters jsonb NOT NULL CHECK (
        pg_catalog.jsonb_typeof(parameters) = 'object'
        AND pg_catalog.octet_length(parameters::pg_catalog.text) <= 24576
    ),
    -- The algorithm of the request object it came in, if it came in one.
    signed_with text CHECK (pg_catalog.octet_length(signed_with) BETWEEN 1 AND 16),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, reference_digest),
    FOREIGN KEY (tenant_id, realm_id) REFERENCES realms
);
COMMENT ON COLUMN pushed_requests.parameters IS 'every member is a string';
-- Retention finds what expired across realms; a push, what expired in its
-- own. The first index is on an expression retention alone writes: on the
-- column, a push could be planned by it, past what other realms let expire.
CREATE INDEX pushed_requests_expiry ON pushed_requests ((expires_at AT TIME ZONE 'UTC'));
CREATE INDEX pushed_requests_realm_expiry ON pushed_requests (tenant_id, realm_id, expires_at);

ALTER TABLE pushed_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE pushed_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY pushed_requests_scope ON pushed_requests
    USING (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm())
    WITH CHECK (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm());

-- What an operator granted by default on the tables made from now on is
-- taken back first. The role that serves writes a request once and takes it;
-- nothing changes one. Retention reads where a row is and when it expires,
-- never what it says.
REVOKE ALL ON pushed_requests
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT SELECT (ctid, tenant_id, realm_id, reference_digest, client_id, client_row,
              parameters, signed_with, expires_at),
      INSERT (tenant_id, realm_id, reference_digest, client_id, client_row, parameters,
              signed_with, expires_at),
      DELETE
    ON pushed_requests TO saffui_app;
GRANT DELETE, SELECT (ctid, expires_at) ON pushed_requests TO saffui_retention;
-- A push removes expired rows of its realm under their row locks, by where
-- each row is, passing over those another request holds. A row lock asks
-- for the right to update one column. A realm belongs to one tenant: the
-- key to the realm keeps that column where it is.
GRANT UPDATE (tenant_id) ON pushed_requests TO saffui_app;
