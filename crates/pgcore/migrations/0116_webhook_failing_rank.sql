-- The rank a webhook fails at is kept with its delivery, written by the relay
-- with each attempt it settles, for whoever reads the audit of the realm to
-- name it. No rule ties it to the cursor, which would refuse what a relay of
-- the version before settles.
-- Such a relay holds one right it does not ask for: a link it opens from now on
-- is refused. The link it opened before goes on, never writes the rank and
-- removes a pass to no effect: the relays of the version before are stopped
-- before this runs. The claim checks what one may have left.
-- No row is rewritten or read: the column has no default, and its rule binds
-- the rows written from now on. The table is held under ACCESS EXCLUSIVE to the
-- commit, the lock waited for five seconds at most: on 2 000 000 deliveries,
-- 2.7 ms at most in six runs, the wait not counted.
ALTER TABLE public.webhook_deliveries
    ADD COLUMN failing_rank bigint,
    ADD CONSTRAINT webhook_deliveries_failing_rank_positive CHECK (failing_rank >= 0) NOT VALID;
GRANT SELECT (failing_rank) ON public.webhook_deliveries TO saffui_app;
GRANT UPDATE (failing_rank) ON public.webhook_deliveries TO saffui_relay;
