-- How far the sending to each webhook went, for whoever reads the audit of
-- its realm: the role that serves now reads the cursor, the replay that
-- waits, the rank a replay under way goes to, and when the cursor last moved.
-- It still reads no claim, and writes what it wrote: the cursor is no longer
-- the relay's alone to read.
-- `stepped_at` is when the relay last moved the cursor to another rank: a
-- claim alone, a put-off, a return or a request leaves it as it was.
-- `replay_until` is the head a claim read when it moved the cursor back to a
-- replay: a replay asked meanwhile waits until the cursor is there, unless it
-- moves nothing back. The relay alone writes both, and never empties the
-- second.
-- A relay of the version before holds two rights it does not ask for: a link
-- it opens from now on is refused. The link it opened before goes on, applies
-- a replay without its bound and never says when the cursor moved: the
-- relays of the version before are stopped before this runs.
-- Neither column has a default: no row is rewritten. The table is held under
-- ACCESS EXCLUSIVE for as long as the catalog changes, every claim and every
-- list waiting: on 2 000 000 deliveries, 10.5 ms at most in three
-- runs, its file the same. The rules bind every row written from now on, and
-- the next migration checks those already there.
ALTER TABLE webhook_deliveries
    ADD COLUMN stepped_at timestamptz,
    ADD COLUMN replay_until bigint,
    ADD CONSTRAINT webhook_deliveries_stepped_at_finite
        CHECK (stepped_at IS NULL OR pg_catalog.isfinite(stepped_at)) NOT VALID,
    ADD CONSTRAINT webhook_deliveries_replay_until_start
        CHECK (replay_until IS NULL OR replay_until >= start_rank) NOT VALID;

GRANT SELECT (cursor, replay_after, replay_until, stepped_at) ON webhook_deliveries TO saffui_app;
GRANT UPDATE (stepped_at, replay_until) ON webhook_deliveries TO saffui_relay;
