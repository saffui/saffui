-- Whether a notice was written by the catch-up, from a pair kept past what a
-- request signs: a round keeps no more than a hundred of those of a tenant
-- in the outbox at once, and counts them as it starts, those of clients that
-- registered themselves apart. A notice a request writes is none of them,
-- and neither is a row there before, nor one a node of the version before
-- writes: the column takes its default, which rewrites no row.
-- Only a notice is written by the catch-up: the rule binds every row written
-- from now on, and the next migration checks those already there.
-- The role that serves says it, as it says the rest of the row, and reads
-- nothing back; the relay reads the whole row already.
-- The index holds the rows of the catch-up alone, by tenant, then whether
-- their client registered itself: a round reads no more live entries of a
-- tenant than its two bounds. Each delay or give-back of such a row adds an
-- entry, and a claim its page cannot hold, which a count reads through until
-- vacuum removes it.
-- The table is held under ACCESS EXCLUSIVE from the first statement to the
-- commit, every write of a message waiting, while the index reads all of it.
-- On a million rows of some 540 bytes, with no parallel worker and a server
-- restarted before each run, its own cache empty but not that of the system,
-- the migration took under 200 ms in four runs, 159 to 188 ms of them to
-- build the index; a table read from disk is held longer. The next migration
-- took 152 ms there.
ALTER TABLE outbox_messages
    ADD COLUMN deferred boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT outbox_messages_deferred_notices
        CHECK (NOT deferred OR channel = 'backchannel-logout') NOT VALID;
GRANT INSERT (deferred) ON outbox_messages TO saffui_app;
CREATE INDEX outbox_notices_deferred ON outbox_messages (tenant_id, self_registered)
    WHERE deferred;
