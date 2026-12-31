-- The messages written before their purpose was said are checked under a lock
-- that blocks no write: none of them says one, nor outlives an hour.
ALTER TABLE outbox_messages VALIDATE CONSTRAINT outbox_messages_purpose_known;
ALTER TABLE outbox_messages VALIDATE CONSTRAINT outbox_messages_life_bounded;
