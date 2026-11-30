-- What a realm says to the outside waits here: a message is written in the
-- transaction of the change that decided it, sealed for its row, and the
-- relay sends it after. It carries a code and the address of a person: the
-- role that serves writes it, and can neither read it back nor change it. It
-- writes none of what the relay keeps of it: every column it is not granted
-- has its default, by the clock of the database.
-- The relay has a role of its own, which works across realms on this table.
-- To open a message it reads the data keys of every realm, wrapped under a
-- key the database does not hold: they open all a realm seals, and not its
-- messages alone. It can do nothing else.
-- A row is held by one node at a time, until `claimed_until`, and under
-- `claim_token`. One channel is known: another comes with what sends it.
-- No row is larger, longer-lived or tried more often than the rules below
-- say: whoever wrote it, the relay can read it, and it expires within an
-- hour. What is to wait longer asks for it in a migration of its own.
-- The key to the realms holds them under SHARE ROW EXCLUSIVE until the
-- commit, so that the creation of one waits: it is checked against a table
-- still empty, and on 100 000 realms the hold took 17 ms at most in six runs.
CREATE TABLE outbox_messages (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    message_id uuid NOT NULL,
    channel text NOT NULL,
    sealed_content bytea NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    claimed_until timestamptz,
    claim_token uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, realm_id, message_id),
    CONSTRAINT outbox_messages_channel_known CHECK (channel = 'email'),
    CONSTRAINT outbox_messages_content_bounded CHECK (octet_length(sealed_content) <= 16384),
    CONSTRAINT outbox_messages_attempts_bounded CHECK (attempts BETWEEN 0 AND 1000),
    CONSTRAINT outbox_messages_instants_finite CHECK (
        isfinite(next_attempt_at) AND (claimed_until IS NULL OR isfinite(claimed_until))
    ),
    CONSTRAINT outbox_messages_life_bounded CHECK (
        CASE
            WHEN isfinite(created_at) AND isfinite(expires_at) THEN
                expires_at > created_at AND expires_at - created_at <= interval '1 hour'
            ELSE false
        END
    ),
    CONSTRAINT outbox_messages_claim_whole CHECK (
        (claimed_until IS NULL) = (claim_token IS NULL)
    ),
    FOREIGN KEY (tenant_id, realm_id) REFERENCES realms
);

ALTER TABLE outbox_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE outbox_messages FORCE ROW LEVEL SECURITY;
CREATE POLICY outbox_messages_scope ON outbox_messages
    USING (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm())
    WITH CHECK (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm());

CREATE INDEX outbox_messages_due ON outbox_messages (next_attempt_at);
CREATE INDEX outbox_messages_expiry ON outbox_messages (expires_at);

GRANT INSERT (tenant_id, realm_id, message_id, channel, sealed_content, expires_at)
    ON outbox_messages TO saffui_app;
GRANT SELECT, UPDATE (attempts, next_attempt_at, claimed_until, claim_token), DELETE
    ON outbox_messages TO saffui_relay;
GRANT SELECT ON realm_data_keys TO saffui_relay;
-- Retention removes what expired and no relay removed, and reads of it what
-- that takes: neither the content nor whose it is.
GRANT DELETE, SELECT (ctid, expires_at) ON outbox_messages TO saffui_retention;
