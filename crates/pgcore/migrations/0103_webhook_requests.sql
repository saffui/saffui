-- A replay or an enable asked of a webhook is a row of its own, written by
-- the unit that records the event asking for it and removed by the claim
-- that applies it. A resume waits once per webhook; replays are read in the
-- order of their rank by their own index. The role that serves gets its
-- rights two migrations on, once what was asked before is carried over and
-- every row it writes is checked. A new table: nothing waits on it.
-- Its foreign key holds realms under SHARE ROW EXCLUSIVE to the commit: a
-- realm written waits, a read does not. On 100 000 realms, 18 ms at most in
-- three runs.
CREATE TABLE public.webhook_requests (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    webhook_id uuid NOT NULL,
    seq bigint NOT NULL,
    kind text NOT NULL,
    rank bigint,
    PRIMARY KEY (tenant_id, realm_id, webhook_id, seq),
    CONSTRAINT webhook_requests_kind_known CHECK (kind IN ('replay', 'resume')),
    CONSTRAINT webhook_requests_rank_of_replay CHECK (
        (kind = 'replay') = (rank IS NOT NULL) AND (rank IS NULL OR rank >= 0)
    ),
    CONSTRAINT webhook_requests_seq_of_event CHECK (seq > 0),
    FOREIGN KEY (tenant_id, realm_id) REFERENCES public.realms
);
CREATE UNIQUE INDEX webhook_requests_one_resume
    ON public.webhook_requests (tenant_id, realm_id, webhook_id)
    WHERE kind = 'resume';
CREATE INDEX webhook_requests_replays
    ON public.webhook_requests (tenant_id, realm_id, webhook_id, rank, seq)
    WHERE kind = 'replay';
ALTER TABLE public.webhook_requests ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY webhook_requests_scope ON public.webhook_requests
    USING (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm())
    WITH CHECK (tenant_id = saffui_current_tenant() AND realm_id = saffui_current_realm());
REVOKE ALL ON public.webhook_requests
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT SELECT (tenant_id, realm_id, webhook_id, seq, kind, rank), DELETE
    ON public.webhook_requests TO saffui_relay;
