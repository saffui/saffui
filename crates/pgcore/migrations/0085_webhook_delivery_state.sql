-- The relay puts a delivery off, stops it or forgets its failures, and
-- never further than its longest wait: the role that serves asks for a resume
-- instead, which the next migration lets it write and the relay applies.
-- Each right to change a delivery that the owner granted to saffui_app by its
-- name or to PUBLIC, on the table or on one of its columns, is taken back,
-- those to write when it is due and whether it is stopped among them, and the
-- replay it asks for is granted again.
-- Taken back in a migration of its own: once it commits, no transaction of
-- the role that serves starts that writes them, and the next one, which
-- holds the table whole, waits for those that started before.
-- A node of the version before writes them to enable or to replay a webhook:
-- it is refused, and writes nothing, in the chain or elsewhere.
-- Before migrating, an operator has no node of the version before relay any
-- more (SAFFUI_RELAY=off): one keeps the link it opened, and a resume an
-- administrator asks for meanwhile waits for a relay of this version, which
-- then lifts a stop written after it was asked. The operator also gives
-- saffui_app a new password and ends each session it holds that no node of
-- the deployment opened.
REVOKE UPDATE ON webhook_deliveries FROM PUBLIC, saffui_app;
GRANT UPDATE (replay_after) ON webhook_deliveries TO saffui_app;
