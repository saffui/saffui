-- A second channel of the outbox: the notice a client is posted when a
-- session it served ends, which carries a token valid two minutes. Every row
-- there was of the one channel, which the new rule takes as well. It binds
-- every row written from now on, and the next migration checks those
-- already there.
-- A notice names its client in the clear, and whether it registered itself,
-- and a mail neither: the senders of the relay take the notices of clients an
-- administrator made first, and one of them those alone. An identifier and a
-- flag, no secret: the relay reads them as it reads the rest of the row, and
-- the role that serves writes them and reads nothing back.
-- Each relay claims, and removes once expired, the rows of its own channel:
-- the indexes that find them lead with the channel, so that the rows of one
-- are never read through, nor sorted, for those of the other. The one of the
-- rows due takes the name of the one it replaces, and finds the notice due
-- longest too, whatever its client; the one of all expired rows stays, for
-- retention, which reads no channel. The notices due are found besides in
-- the order most claims take them, those of clients an administrator made
-- first, whose claims read none of the others.
-- The table is held under ACCESS EXCLUSIVE until the commit, every write of
-- a message waiting, while the indexes are built: it holds what an hour wrote.
-- On 36 000 rows of mail the whole migration took 76 ms at most in three
-- runs, its connection included.
ALTER TABLE outbox_messages
    DROP CONSTRAINT outbox_messages_channel_known,
    ADD CONSTRAINT outbox_messages_channel_known
        CHECK (channel IN ('email', 'backchannel-logout')) NOT VALID,
    ADD COLUMN client_id text,
    ADD COLUMN self_registered boolean,
    ADD CONSTRAINT outbox_messages_client_of_notices
        CHECK ((channel = 'backchannel-logout') = (client_id IS NOT NULL)
               AND (client_id IS NULL) = (self_registered IS NULL)
               AND COALESCE(octet_length(client_id), 0) <= 64) NOT VALID;
GRANT INSERT (client_id, self_registered) ON outbox_messages TO saffui_app;
DROP INDEX outbox_messages_due;
CREATE INDEX outbox_messages_due ON outbox_messages (channel, next_attempt_at);
CREATE INDEX outbox_messages_expiry_of_channel ON outbox_messages (channel, expires_at);
CREATE INDEX outbox_notices_due ON outbox_messages (channel, self_registered, next_attempt_at)
    WHERE self_registered IS NOT NULL;
