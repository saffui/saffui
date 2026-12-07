-- The longest wait the relay writes is a day: a delivery due more than two
-- days on is due now.
-- A resume an administrator asked for, that the relay did not apply yet: its
-- next claim forgets the failures and the stop and has the delivery due at
-- once; the settlement of the claim under way counts its failure as the
-- first, and only a 410 stops it; a look applies nothing. The role that
-- serves asks for it, reads it to ask once, and writes no row with it.
-- A relay of the version before holds a right it does not ask for: a link it
-- opens from now on is refused. The link it opened before goes on, and
-- neither applies a resume nor forgets it: what was asked waits for a relay
-- of this version, which lifts a stop written after it.
-- Row security is lifted from the deliveries, which this transaction holds
-- under ACCESS EXCLUSIVE: the owner names no realm. A call that opens, lists,
-- enables, replays or closes a webhook waits, and so does the relay; nothing
-- else does: on 100 000 webhooks, of a realm each or twenty to a realm,
-- 60 ms at most in six runs, its connection included, and 380 ms when every
-- one is due more than two days on.
ALTER TABLE webhook_deliveries NO FORCE ROW LEVEL SECURITY;
UPDATE webhook_deliveries SET due_at = now() WHERE due_at > now() + interval '2 days';
ALTER TABLE webhook_deliveries ADD COLUMN resume_asked boolean NOT NULL DEFAULT false;
ALTER TABLE webhook_deliveries FORCE ROW LEVEL SECURITY;

GRANT SELECT (resume_asked), UPDATE (resume_asked) ON webhook_deliveries TO saffui_app;
GRANT UPDATE (resume_asked) ON webhook_deliveries TO saffui_relay;
