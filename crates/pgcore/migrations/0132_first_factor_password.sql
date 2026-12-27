-- When the password that proved a first factor was last set, as it was read
-- to judge it: a request whose password was replaced since signs nobody in.
-- A nullable column without a default rewrites no row, and the rule is
-- checked by the next migration: the table is held under ACCESS EXCLUSIVE
-- for a change of the catalog alone.
ALTER TABLE public.authorization_requests
    ADD COLUMN first_factor_password_changed_at timestamptz,
    ADD CONSTRAINT authorization_requests_first_factor_password
        CHECK (first_factor_password_changed_at IS NULL OR first_factor_person_id IS NOT NULL)
        NOT VALID;
GRANT UPDATE (first_factor_password_changed_at) ON public.authorization_requests TO saffui_app;
