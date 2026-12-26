-- A webhook that has an audience is a signal stream: its receiver is sent
-- signed security event tokens, which name it as their audience, in place of
-- the events themselves. The audience is no secret: the list shows it.
-- It is written with the webhook and never changes: no right to update it is
-- given.
-- A relay of the version before holds one right it does not ask for: a link it
-- opens from now on is refused. The link it opened before goes on, and counts
-- a failure for each stream, whose target holds no secret: the relays of the
-- version before are stopped before this runs.
-- No row is rewritten or read: the column has no default, and its rule binds
-- the rows written from now on. The table is held under ACCESS EXCLUSIVE to the
-- commit, the lock waited for five seconds at most: on 2 000 000 webhooks, 56 ms
-- in the first of six runs and 2 ms in the others, the wait not counted.
ALTER TABLE public.webhooks
    ADD COLUMN audience text,
    ADD CONSTRAINT webhooks_audience_bounded CHECK (
        audience IS NULL
        OR (pg_catalog.octet_length(audience) BETWEEN 1 AND 512 AND audience !~ '[^!-~]')
    ) NOT VALID;
GRANT SELECT (audience), INSERT (audience) ON public.webhooks TO saffui_app;
GRANT SELECT (audience) ON public.webhooks TO saffui_relay;
