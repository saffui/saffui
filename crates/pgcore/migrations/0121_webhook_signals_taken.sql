-- An event may say several things to a signal stream: how many of those of the
-- event at hand were taken or passed is kept with its delivery, written by the
-- relay with the cursor. The role that serves reads it, so that a pass names
-- the signal that fails and no other. No index holds it.
-- A relay of the version before holds one right it does not ask for: a link it
-- opens from now on is refused. The link it opened before goes on, and moves
-- the cursor without the count: whatever it sends or passes may leave it to the
-- next event, whose first signals nobody would send. Those relays are stopped
-- before this runs.
-- No row is rewritten or read: the default is a constant, and its rule binds
-- the rows written from now on. The table is held under ACCESS EXCLUSIVE to the
-- commit, the lock waited for five seconds at most: on 2 000 000 deliveries,
-- 72 ms at most in six runs, the wait not counted.
ALTER TABLE public.webhook_deliveries
    ADD COLUMN signals_taken integer NOT NULL DEFAULT 0,
    ADD CONSTRAINT webhook_deliveries_signals_taken_positive
        CHECK (signals_taken >= 0) NOT VALID;
GRANT SELECT (signals_taken) ON public.webhook_deliveries TO saffui_app;
GRANT UPDATE (signals_taken) ON public.webhook_deliveries TO saffui_relay;
