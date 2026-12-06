-- Where the sending to each webhook started, and the replay an administrator
-- asked for that no node took yet. `start_rank` is the rank of the event that
-- opened the webhook: no replay goes before it and, by the rule of the table,
-- no cursor does. A webhook opened before starts where its cursor is now:
-- what it was sent before the upgrade is not sent again.
-- The role that serves writes `replay_after` and never reads it; it neither
-- reads nor moves a cursor or a claim. The next claim of a node moves the
-- cursor back to it, never forward, and forgets it in the same statement.
-- A relay of the version before holds a right it does not ask for, and stops
-- at its next link to the database: a replay waits for a relay of this
-- version, and nothing is lost. A node of the version before writes no start,
-- and the rule refuses each webhook it opens until it is replaced.
-- Row security is lifted from the deliveries, which this transaction holds
-- under ACCESS EXCLUSIVE: the owner names no realm. A call that opens, lists,
-- enables or closes a webhook waits, and so does the relay; nothing else does:
-- on 100 000 webhooks, of a realm each or twenty to a realm, 450 ms at most
-- in six runs, its connection included.
-- The rules bind every row written from now on, and the next migration checks
-- those already there.
ALTER TABLE webhook_deliveries NO FORCE ROW LEVEL SECURITY;
ALTER TABLE webhook_deliveries
    ADD COLUMN start_rank bigint,
    ADD COLUMN replay_after bigint;
UPDATE webhook_deliveries SET start_rank = cursor;
ALTER TABLE webhook_deliveries FORCE ROW LEVEL SECURITY;
ALTER TABLE webhook_deliveries
    ADD CONSTRAINT webhook_deliveries_start_kept
        CHECK (start_rank IS NOT NULL AND cursor >= start_rank) NOT VALID,
    ADD CONSTRAINT webhook_deliveries_replay_after_start
        CHECK (replay_after IS NULL OR replay_after >= start_rank) NOT VALID;

GRANT INSERT (start_rank), SELECT (start_rank), UPDATE (replay_after)
    ON webhook_deliveries TO saffui_app;
GRANT UPDATE (replay_after) ON webhook_deliveries TO saffui_relay;
