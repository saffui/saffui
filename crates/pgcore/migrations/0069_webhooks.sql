-- Where the administrators of a realm ask that its events be sent. The URL
-- and the secret that will sign them are sealed together, for their row: a
-- URL often carries a token of its own. The host alone is in clear. The role
-- that serves writes a target and reads none back, and changes nothing of a
-- row: a webhook that changes is another one. The instant is the database's.
-- No other role is granted anything: what sends is, the day it comes.
-- A node reads the rows of a realm whole: every column is bounded here, and
-- their number by the places a realm has, one for each.
-- What an operator grants on tables by default is taken back first: a role
-- holds what is written here.
-- The key to the realms holds them under SHARE ROW EXCLUSIVE until the
-- commit, so that the creation of one waits: it is checked against a table
-- still empty, and on 100 000 realms the hold took some 20 ms. A longer write
-- of a realm delays the migration, and the writes that come after it, five
-- seconds at most.

CREATE TABLE webhooks (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    webhook_id uuid NOT NULL,
    place smallint NOT NULL,
    host text NOT NULL,
    sealed_target bytea NOT NULL,
    kinds text[] NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, realm_id, webhook_id),
    CONSTRAINT webhooks_place_taken UNIQUE (tenant_id, realm_id, place),
    CONSTRAINT webhooks_place_bounded CHECK (place BETWEEN 1 AND 20),
    CONSTRAINT webhooks_host_bounded CHECK (
        octet_length(host) BETWEEN 1 AND 270 AND host ~ '^[]a-z0-9.:[-]+$'
    ),
    CONSTRAINT webhooks_target_bounded CHECK (octet_length(sealed_target) <= 4096),
    -- By the catalog alone: no role needs a right to run what checks a row. A
    -- list of lists is refused before it is searched, which is an error.
    CONSTRAINT webhooks_kinds_bounded CHECK (
        CASE WHEN pg_catalog.array_ndims(kinds) = 1 THEN
            pg_catalog.cardinality(kinds) BETWEEN 1 AND 128
            AND pg_catalog.array_position(kinds, NULL) IS NULL
            AND pg_catalog.array_position(kinds, '') IS NULL
            AND pg_catalog.octet_length(pg_catalog.array_to_string(kinds, '')) <= 8192
        ELSE false END
    ),
    CONSTRAINT webhooks_created_by_a_client CHECK (created_by ~ '^[A-Za-z0-9._-]{1,64}$'),
    FOREIGN KEY (tenant_id, realm_id) REFERENCES realms
);

ALTER TABLE webhooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks FORCE ROW LEVEL SECURITY;
CREATE POLICY webhooks_scope ON webhooks
    USING (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm())
    WITH CHECK (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm());

REVOKE ALL ON webhooks
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT INSERT (tenant_id, realm_id, webhook_id, place, host, sealed_target, kinds, created_by),
    SELECT (tenant_id, realm_id, webhook_id, place, host, kinds, created_by, created_at),
    DELETE
    ON webhooks TO saffui_app;
