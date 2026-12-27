-- The links people asked for to set a new password, each kept by the digest
-- of its token until it expires. A link names the password it was sent for
-- by the date of it: once another is set, none sent before serves.
-- The table is new and empty: its key to the people holds them under SHARE
-- ROW EXCLUSIVE until the commit, the creation of one waiting.
CREATE TABLE public.password_resets (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    token_digest bytea NOT NULL CHECK (pg_catalog.octet_length(token_digest) = 32),
    person_id uuid NOT NULL,
    password_changed_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, token_digest),
    FOREIGN KEY (tenant_id, realm_id, person_id) REFERENCES public.persons ON DELETE CASCADE
);
CREATE INDEX password_resets_expiry
    ON public.password_resets ((expires_at AT TIME ZONE 'UTC'));

ALTER TABLE public.password_resets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.password_resets FORCE ROW LEVEL SECURITY;
CREATE POLICY password_resets_scope ON public.password_resets
    USING (tenant_id = public.saffui_current_tenant()
           AND realm_id = public.saffui_current_realm())
    WITH CHECK (tenant_id = public.saffui_current_tenant()
                AND realm_id = public.saffui_current_realm());

-- What an operator granted by default on the tables made from now on is
-- taken back first. The role that serves writes a link and reads it; nothing
-- changes one, and retention alone removes it, once it expired.
REVOKE ALL ON public.password_resets
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT SELECT (tenant_id, realm_id, token_digest, person_id, password_changed_at, expires_at),
      INSERT (tenant_id, realm_id, token_digest, person_id, password_changed_at, expires_at)
    ON public.password_resets TO saffui_app;
GRANT DELETE, SELECT (ctid, expires_at) ON public.password_resets TO saffui_retention;
