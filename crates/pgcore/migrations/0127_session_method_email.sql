-- A session a mailed link opened names it. A node of the version before does
-- not read that name, and answers no such session.
-- The rule binds the rows written from now on, and the next migration checks
-- those already there. The table is held under ACCESS EXCLUSIVE to the commit,
-- reads included, for a change of the catalog alone, the lock waited for five
-- seconds at most.
ALTER TABLE public.sessions
    DROP CONSTRAINT sessions_methods_known,
    ADD CONSTRAINT sessions_methods_known CHECK (
        methods OPERATOR(pg_catalog.<@)
            ARRAY['pwd', 'otp', 'pop', 'recovery_code', 'email']::pg_catalog.text[]
        AND pg_catalog.cardinality(methods) >= 1
    ) NOT VALID;
