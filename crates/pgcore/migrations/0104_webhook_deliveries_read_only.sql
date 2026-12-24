-- The role that serves no longer changes a delivery: it asks for a replay or
-- an enable by a row of webhook_requests, which the next migration lets it
-- write. Each right to update, delete or truncate a delivery that the owner
-- granted to saffui_app by its name or to PUBLIC, on the table or on one of
-- its columns, is taken back, and the relay no longer writes whether a resume
-- was asked: the column keeps the replay that waits, and is the relay's alone.
-- Taken back in a migration of its own: once it commits, no transaction of
-- the role that serves starts that writes them, and the next one, which
-- holds the table whole, waits for those that started before.
-- It takes no lock on the table: 0.74 ms at most in three runs, on 2 000 000
-- deliveries.
-- A node of the version before writes them to enable or to replay a webhook:
-- it is refused, and writes nothing, in the chain or elsewhere.
-- Just before migrating, an operator has no node of the version before relay
-- any more (SAFFUI_RELAY=off). The operator also gives saffui_app a new
-- password and ends each session it holds that no node of the deployment
-- opened.
REVOKE UPDATE, DELETE, TRUNCATE ON public.webhook_deliveries FROM PUBLIC, saffui_app;
REVOKE UPDATE (resume_asked) ON public.webhook_deliveries FROM saffui_relay;
