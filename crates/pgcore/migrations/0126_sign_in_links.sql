-- One link per pending request: who it was mailed to, its digest until it is
-- spent, and how often the request was sent one. A spent link keeps its row,
-- so that its request takes no other: the row goes with the request, by the
-- key, as retention or the end of a sign-in removes it. The digests are under
-- a key of the deployment bound to the realm: whoever reads the table can
-- neither use a link nor try addresses. An address that is nobody's has its
-- row too, without a person.
-- The table is new and empty: its key to the pending requests holds them
-- under SHARE ROW EXCLUSIVE until the commit, every write of one waiting.
CREATE TABLE public.sign_in_links (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    request_id uuid NOT NULL,
    person_id uuid,
    link_digest bytea CHECK (pg_catalog.octet_length(link_digest) = 32),
    address_digest bytea NOT NULL CHECK (pg_catalog.octet_length(address_digest) = 32),
    sends smallint NOT NULL CHECK (sends BETWEEN 1 AND 3),
    sent_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (expires_at > sent_at),
    PRIMARY KEY (tenant_id, realm_id, request_id),
    FOREIGN KEY (tenant_id, realm_id, request_id)
        REFERENCES public.authorization_requests ON DELETE CASCADE
);

ALTER TABLE public.sign_in_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sign_in_links FORCE ROW LEVEL SECURITY;
CREATE POLICY sign_in_links_scope ON public.sign_in_links
    USING (tenant_id = public.saffui_current_tenant()
           AND realm_id = public.saffui_current_realm())
    WITH CHECK (tenant_id = public.saffui_current_tenant()
                AND realm_id = public.saffui_current_realm());

-- What an operator granted by default on the tables made from now on is
-- taken back first. No role removes a line: it goes with its request.
REVOKE ALL ON public.sign_in_links
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT SELECT (tenant_id, realm_id, request_id, person_id, link_digest, address_digest, sends,
              sent_at, expires_at),
      INSERT (tenant_id, realm_id, request_id, person_id, link_digest, address_digest, sends,
              sent_at, expires_at),
      UPDATE (person_id, link_digest, address_digest, sends, sent_at, expires_at)
    ON public.sign_in_links TO saffui_app;
