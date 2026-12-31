-- A longer read of a client fails this migration in a second, before the reads
-- that queue behind it give up: run it again.
SET LOCAL lock_timeout = '1s';

-- One capability more: to give a person another password as their account
-- reopens. No client made before holds it. The list stays closed. The rule
-- binds every row written from now on, and the next migration checks those
-- already there. The table is held under ACCESS EXCLUSIVE, every read of a
-- client waiting, `/token` included, for the change of its definition alone:
-- no row is read, however many clients there are.
ALTER TABLE public.clients
    DROP CONSTRAINT clients_capabilities_known,
    ADD CONSTRAINT clients_capabilities_known CHECK (
        capabilities <@ ARRAY[
            'realm:read', 'client:read', 'client:write', 'audit:read', 'user:read', 'user:write',
            'role:read', 'role:write', 'policy:read', 'policy:write', 'key:read', 'key:write',
            'realm:write', 'egress:write', 'password:write'
        ]
    ) NOT VALID;
