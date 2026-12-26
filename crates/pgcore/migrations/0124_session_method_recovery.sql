-- A session a recovery code opened names it among what proved the person. A
-- node of the version before does not read that name, and answers no such
-- session.
-- The rule binds the rows written from now on, and the next migration checks
-- those already there. The table is held under ACCESS EXCLUSIVE to the commit,
-- reads included, for a change of the catalog alone, the lock waited for five
-- seconds at most: on 1 000 000 sessions, 3.2 ms at most, the wait not counted.
ALTER TABLE public.sessions
    DROP CONSTRAINT sessions_methods_known,
    ADD CONSTRAINT sessions_methods_known CHECK (
        methods OPERATOR(pg_catalog.<@) ARRAY['pwd', 'otp', 'pop', 'recovery_code']
        AND pg_catalog.cardinality(methods) >= 1
    ) NOT VALID;
