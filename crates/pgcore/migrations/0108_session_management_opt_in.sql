-- The origins the frame of a realm answers for a client an administrator
-- opted in: read from its redirect URIs once, when it is made, and never
-- written again, since those of such a client never change. The frame reads
-- this column and nothing else of the addresses, so what one anonymous load
-- of it reads is bounded here: 64 origins and 3 KiB of policy a client at
-- most. A client that registered itself is never opted in. A column with no
-- default rewrites no row; the role that serves inserts it as it inserts
-- every column, and updates none of it. The rules bind every row written
-- from now on, and the last of these migrations checks those already there.
ALTER TABLE clients
    ADD COLUMN session_origins text[],
    ADD CONSTRAINT clients_session_origins_admin_only CHECK (
        session_origins IS NULL OR NOT self_registered
    ) NOT VALID,
    ADD CONSTRAINT clients_session_origins_bounded CHECK (
        session_origins IS NULL
        OR (pg_catalog.array_ndims(session_origins) = 1
            AND pg_catalog.cardinality(session_origins) BETWEEN 1 AND 64
            AND pg_catalog.array_position(session_origins, NULL) IS NULL
            AND pg_catalog.octet_length(pg_catalog.array_to_string(session_origins, ' ')) <= 3072)
    ) NOT VALID;
