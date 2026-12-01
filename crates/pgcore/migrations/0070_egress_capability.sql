-- One capability more: to open, list and close the channels that send what a
-- realm knows out of the deployment. No client made before holds it. The list
-- stays closed. The rule binds every row written from now on, and the next
-- migration checks those already there. The table is held under ACCESS
-- EXCLUSIVE, every read of a client waiting, `/token` included, for the
-- change of its definition alone: on 1 000 000 clients, some 4 ms. A longer
-- read of a client delays the migration, and the reads that come after it,
-- five seconds at most.
ALTER TABLE clients
    DROP CONSTRAINT clients_capabilities_known,
    ADD CONSTRAINT clients_capabilities_known CHECK (
        capabilities <@ ARRAY[
            'realm:read', 'client:read', 'client:write', 'audit:read', 'user:read', 'user:write',
            'role:read', 'role:write', 'policy:read', 'policy:write', 'key:read', 'key:write',
            'realm:write', 'egress:write'
        ]
    ) NOT VALID;
