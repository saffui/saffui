-- How the sending to each webhook goes, in a narrow row of its own: where it
-- is in the chain of its realm (`cursor`, the rank of the last event that was
-- settled), when it is due, the claim of the node that sends to it, and what
-- failed. A row changes at each event that is taken, and no index holds a
-- column that does: the change stays in its page, where room is left for it.
-- A webhook has one, or it is not there: a node of the version before, which
-- writes none, fails at its commit rather than open a webhook nothing is ever
-- sent to. One that is closed takes it along.
-- A webhook opened before starts after the head of its chain, as it is now:
-- nothing that happened before is ever sent. The owner names no realm. Row
-- security is lifted from the webhooks, which this transaction holds under
-- ACCESS EXCLUSIVE; the heads keep theirs, or every token would wait as long,
-- and each is read in the scope of its realm. A call that opens, lists or
-- closes a webhook waits, and nothing else does: on 100 000 realms with a
-- webhook each, 3 to 11 s in twelve runs, and on 5 000 realms with twenty, 1.7 s
-- at most. A longer use of a webhook delays the migration five seconds at most.
ALTER TABLE webhooks NO FORCE ROW LEVEL SECURITY;

CREATE TABLE webhook_deliveries (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    webhook_id uuid NOT NULL,
    cursor bigint NOT NULL,
    failures smallint NOT NULL DEFAULT 0,
    due_at timestamptz NOT NULL DEFAULT now(),
    claimed_until timestamptz,
    claim_token uuid,
    last_status smallint,
    disabled_because text,
    PRIMARY KEY (tenant_id, realm_id, webhook_id),
    CONSTRAINT webhook_deliveries_cursor_positive CHECK (cursor >= 0),
    CONSTRAINT webhook_deliveries_failures_bounded CHECK (failures BETWEEN 0 AND 10),
    CONSTRAINT webhook_deliveries_instants_finite CHECK (
        pg_catalog.isfinite(due_at)
        AND (claimed_until IS NULL OR pg_catalog.isfinite(claimed_until))
    ),
    CONSTRAINT webhook_deliveries_claim_whole CHECK (
        (claimed_until IS NULL) = (claim_token IS NULL)
    ),
    CONSTRAINT webhook_deliveries_status_bounded CHECK (last_status BETWEEN 100 AND 999),
    CONSTRAINT webhook_deliveries_reason_known CHECK (disabled_because IN ('gone', 'failures'))
) WITH (fillfactor = 80);

DO $$
DECLARE
    v_realm record;
BEGIN
    FOR v_realm IN SELECT DISTINCT tenant_id, realm_id FROM webhooks LOOP
        PERFORM set_config('saffui.tenant', v_realm.tenant_id::text, true),
                set_config('saffui.realm', v_realm.realm_id::text, true);
        INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor)
        SELECT webhook.tenant_id, webhook.realm_id, webhook.webhook_id, coalesce(head.seq, 0)
        FROM webhooks AS webhook
        LEFT JOIN audit_chain_heads AS head
            ON head.tenant_id = webhook.tenant_id AND head.realm_id = webhook.realm_id
        WHERE webhook.tenant_id = v_realm.tenant_id AND webhook.realm_id = v_realm.realm_id;
    END LOOP;
    PERFORM set_config('saffui.tenant', '', true), set_config('saffui.realm', '', true);
END
$$;

-- Both are checked here, before row security hides the rows from the owner.
ALTER TABLE webhook_deliveries
    ADD CONSTRAINT webhook_deliveries_webhook_known
        FOREIGN KEY (tenant_id, realm_id, webhook_id) REFERENCES webhooks ON DELETE CASCADE;
ALTER TABLE webhooks
    ADD CONSTRAINT webhooks_delivery_known
        FOREIGN KEY (tenant_id, realm_id, webhook_id) REFERENCES webhook_deliveries
        DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE webhooks FORCE ROW LEVEL SECURITY;
ALTER TABLE webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY webhook_deliveries_scope ON webhook_deliveries
    USING (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm())
    WITH CHECK (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm());

-- The role that serves starts a delivery, tells how it goes and has it go on.
-- It moves no cursor, and reads neither a cursor nor a claim: what was sent
-- and who sends it are the relay's.
REVOKE ALL ON webhook_deliveries
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT INSERT (tenant_id, realm_id, webhook_id, cursor),
    SELECT (tenant_id, realm_id, webhook_id, failures, due_at, last_status, disabled_because),
    UPDATE (failures, due_at, disabled_because)
    ON webhook_deliveries TO saffui_app;

-- The relay reads, of every realm, the events of the chain and whatever a
-- webhook of it is sent them with, and writes none of it: what it may do to a
-- delivery is what a claim and a settlement do.
GRANT SELECT,
    UPDATE (cursor, failures, due_at, claimed_until, claim_token, last_status, disabled_because)
    ON webhook_deliveries TO saffui_relay;
GRANT SELECT (tenant_id, realm_id, webhook_id, sealed_target, kinds) ON webhooks TO saffui_relay;
GRANT SELECT (tenant_id, realm_id, seq) ON audit_chain_heads TO saffui_relay;
GRANT SELECT (tenant_id, realm_id, seq, kind, envelope) ON audit_events TO saffui_relay;
GRANT SELECT (tenant_id, realm_id, name, enabled) ON realms TO saffui_relay;
