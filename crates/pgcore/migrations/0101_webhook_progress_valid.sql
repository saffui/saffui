-- The deliveries written before the rules of when a cursor moved and of the
-- bound of a replay are checked under a lock that blocks no write: on
-- 2 000 000 of them, 308.1 ms at most in three runs.
ALTER TABLE webhook_deliveries VALIDATE CONSTRAINT webhook_deliveries_stepped_at_finite;
ALTER TABLE webhook_deliveries VALIDATE CONSTRAINT webhook_deliveries_replay_until_start;
