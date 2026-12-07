-- The rows written before the rule of the catch-up are checked under a lock
-- that blocks no write: none of them was written by it.
ALTER TABLE outbox_messages VALIDATE CONSTRAINT outbox_messages_deferred_notices;
