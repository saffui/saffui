-- A second of waiting for the table at most: every write of a message queues
-- behind this migration. It fails then: run it again.
SET LOCAL lock_timeout = '1s';

-- What a mail is for. A notice, which tells a person of a change of their
-- account, is of use for a day, a code or a link for an hour at most: the
-- longer life is for the notices alone. A node of the version before does not
-- say what its mails are for: they are taken as codes. The next migration
-- checks the rows already there.
-- The codes and the notices due have an index each, so that no claim of one
-- reads through the others, however many wait. The channel is compared as the
-- claim of a code compares it: with `=`, the indexes that lead with it could
-- serve that claim, and it would read the notices.
-- The role that serves says what a mail is for, and reads nothing back.
-- The table is held under ACCESS EXCLUSIVE until the commit, every write of a
-- message waiting, while both indexes read its whole file, room left by rows
-- that are gone included.
ALTER TABLE outbox_messages
    ADD COLUMN purpose text,
    ADD CONSTRAINT outbox_messages_purpose_known CHECK (
        purpose IS NULL OR (channel = 'email' AND purpose IN (
            'verification_code', 'sign_in_link', 'password_reset_link', 'security_notice'))
    ) NOT VALID,
    DROP CONSTRAINT outbox_messages_life_bounded,
    ADD CONSTRAINT outbox_messages_life_bounded CHECK (
        CASE
            WHEN isfinite(created_at) AND isfinite(expires_at) THEN
                expires_at > created_at AND expires_at - created_at <=
                    CASE WHEN purpose = 'security_notice' THEN interval '1 day'
                         ELSE interval '1 hour' END
            ELSE false
        END
    ) NOT VALID;
GRANT INSERT (purpose) ON outbox_messages TO saffui_app;
CREATE INDEX outbox_security_notices_due ON outbox_messages (next_attempt_at)
    WHERE purpose = 'security_notice';
CREATE INDEX outbox_codes_due ON outbox_messages (next_attempt_at)
    WHERE channel IS NOT DISTINCT FROM 'email' AND purpose IS DISTINCT FROM 'security_notice';
