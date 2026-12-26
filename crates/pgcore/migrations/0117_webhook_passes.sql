-- A webhook may pass the event its receiver always refuses: a pass is one more
-- kind of webhook_requests, written in the unit of its own event, and one waits
-- at most for each webhook.
-- The place of a pass is held by its index alone, not by the trigger: asked
-- twice at once, the second is told that the first waits, and not refused.
-- Apart from the deliveries, so that no wait for one table holds the other. The
-- index reads the requests that wait, under ACCESS EXCLUSIVE to the commit: on
-- 1 000 000 of them, 46 ms at most in six runs, the wait not counted.
ALTER TABLE public.webhook_requests
    DROP CONSTRAINT webhook_requests_kind_known,
    DROP CONSTRAINT webhook_requests_rank_of_replay,
    ADD CONSTRAINT webhook_requests_kind_known
        CHECK (kind IN ('replay', 'resume', 'pass')) NOT VALID,
    ADD CONSTRAINT webhook_requests_rank_of_kind CHECK (
        (kind IN ('replay', 'pass')) = (rank IS NOT NULL) AND (rank IS NULL OR rank >= 0)
    ) NOT VALID;
CREATE UNIQUE INDEX webhook_requests_one_pass
    ON public.webhook_requests (tenant_id, realm_id, webhook_id)
    WHERE kind = 'pass';

-- As before, and a pass names a rank its webhook may have failed at: none
-- before its start, nor its own event or a later one. Replaced, the function
-- keeps its owner, and nobody else may call it.
CREATE OR REPLACE FUNCTION public.saffui_refuse_requests_without_their_event() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE head bigint; kind text; envelope bytea; mine boolean; recent boolean;
        start bigint; payload jsonb; waiting bigint;
BEGIN
    SELECT h.seq INTO head FROM public.audit_chain_heads AS h
    WHERE h.tenant_id = NEW.tenant_id AND h.realm_id = NEW.realm_id;
    SELECT e.kind,
           CASE WHEN pg_catalog.octet_length(e.envelope) <= 4096 THEN e.envelope END,
           e.xmin = pg_catalog.xid(pg_catalog.pg_current_xact_id()),
           e.occurred_at BETWEEN pg_catalog.clock_timestamp() - interval '10 minutes'
                             AND pg_catalog.clock_timestamp() + interval '10 minutes'
      INTO kind, envelope, mine, recent
    FROM public.audit_events AS e
    WHERE e.tenant_id = NEW.tenant_id AND e.realm_id = NEW.realm_id AND e.seq = NEW.seq;
    SELECT d.start_rank INTO start FROM public.webhook_deliveries AS d
    WHERE d.tenant_id = NEW.tenant_id AND d.realm_id = NEW.realm_id
      AND d.webhook_id = NEW.webhook_id;
    IF NEW.seq IS DISTINCT FROM head OR mine IS NOT TRUE OR envelope IS NULL
       OR start IS NULL OR NEW.seq <= start
       OR kind IS DISTINCT FROM (CASE NEW.kind WHEN 'replay' THEN 'webhook.replayed'
                                               WHEN 'resume' THEN 'webhook.enabled'
                                               WHEN 'pass' THEN 'webhook.passed' END) THEN
        RAISE EXCEPTION 'a request is written in the unit of the event that asks for it'
            USING ERRCODE = 'check_violation';
    END IF;
    payload := pg_catalog.convert_from(envelope, 'UTF8')::jsonb -> 'payload';
    IF payload ->> 'webhook_id' IS DISTINCT FROM NEW.webhook_id::text
       OR (NEW.kind = 'replay'
           AND (NEW.rank < start
                OR payload -> 'after' IS DISTINCT FROM pg_catalog.to_jsonb(NEW.rank)))
       OR (NEW.kind = 'pass'
           AND (NEW.rank < start OR NEW.rank >= NEW.seq
                OR payload -> 'rank' IS DISTINCT FROM pg_catalog.to_jsonb(NEW.rank))) THEN
        RAISE EXCEPTION 'a request is written in the unit of the event that asks for it'
            USING ERRCODE = 'check_violation';
    END IF;
    IF recent IS NOT TRUE THEN
        RAISE EXCEPTION 'the event of a request is dated more than ten minutes away from the clock of the database'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.kind = 'replay' THEN
        SELECT pg_catalog.count(*) INTO waiting FROM (
            SELECT FROM public.webhook_requests AS r
            WHERE r.tenant_id = NEW.tenant_id AND r.realm_id = NEW.realm_id
              AND r.webhook_id = NEW.webhook_id AND r.kind = 'replay'
            LIMIT 64) AS kept;
        IF waiting >= 64 THEN
            RAISE EXCEPTION 'a webhook holds at most 64 replays in wait'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END $$;
