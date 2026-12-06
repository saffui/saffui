-- The messages written before the second channel are checked under a lock
-- that blocks no write: of the one channel, and naming no client.
ALTER TABLE outbox_messages VALIDATE CONSTRAINT outbox_messages_channel_known;
ALTER TABLE outbox_messages VALIDATE CONSTRAINT outbox_messages_client_of_notices;
