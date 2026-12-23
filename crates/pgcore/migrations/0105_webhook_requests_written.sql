-- A replay or an enable asked before is carried over to webhook_requests,
-- then the role that serves may insert and read requests, each checked
-- against the event that asks for it.
-- What is carried over is read among the last 100 000 events of each realm,
-- in the scope of that realm: a resume becomes the row of the last event that
-- asks for it there, and one asked further back is let go. A replay stays in
-- the column of the relay when it lies within the chain of its delivery.
-- Row security is lifted from the deliveries, which this transaction holds
-- under ACCESS EXCLUSIVE from the first statement on; the chain and its heads
-- keep theirs, and each is read in the scope of its realm.
-- On 100 000 realms, 20 000 of them with a resume asked, 3.8 s at most in
-- three runs, one of them after a restart; on 100 realms of 10 000 000
-- events in all, 2 000 deliveries asked to go on, 18.5 s at most in two runs
-- after a restart, the cache of the system kept; 24 to 51 ms a realm in memory.
-- A request is written in the unit of the event that asks for it, at the
-- head of its realm, near the clock of the database, and a webhook holds at
-- most 64 replays in wait. The event of a request is recorded with no
-- savepoint open in its transaction, and none opens after it.
DROP TRIGGER webhook_requests_kept_until_applied ON public.webhook_deliveries;
DROP FUNCTION public.saffui_refuse_withdrawn_requests();

ALTER TABLE public.webhook_deliveries NO FORCE ROW LEVEL SECURITY;
DO $$
DECLARE
    v_realm record;
BEGIN
    FOR v_realm IN
        SELECT DISTINCT delivery.tenant_id, delivery.realm_id
        FROM public.webhook_deliveries AS delivery
        WHERE delivery.resume_asked OR delivery.replay_after IS NOT NULL
    LOOP
        PERFORM pg_catalog.set_config('saffui.tenant', v_realm.tenant_id::text, true),
                pg_catalog.set_config('saffui.realm', v_realm.realm_id::text, true);
        -- Each resume asked becomes the row of the last event that asks it,
        -- among the last 100 000 events of its realm.
        INSERT INTO public.webhook_requests (tenant_id, realm_id, webhook_id, seq, kind, rank)
        SELECT DISTINCT ON (judged.webhook_id)
               judged.tenant_id, judged.realm_id, judged.webhook_id, judged.seq,
               judged.request, judged.rank
        FROM (
            SELECT delivery.tenant_id, delivery.realm_id, delivery.webhook_id, recent.seq,
                   CASE recent.kind WHEN 'webhook.enabled' THEN 'resume' ELSE 'replay' END
                       AS request,
                   CASE WHEN recent.kind = 'webhook.replayed' THEN
                       CASE WHEN pg_catalog.jsonb_typeof(recent.payload -> 'after') = 'number' THEN
                           CASE WHEN (recent.payload ->> 'after')::numeric
                                     BETWEEN GREATEST(delivery.start_rank, 0) AND recent.seq
                                THEN (recent.payload ->> 'after')::numeric::bigint END
                       END
                   END AS rank
            FROM (
                SELECT event.seq, event.kind,
                       CASE WHEN event.kind IN ('webhook.enabled', 'webhook.replayed')
                             AND pg_catalog.octet_length(event.envelope) <= 4096
                            THEN pg_catalog.convert_from(event.envelope, 'UTF8')::jsonb -> 'payload'
                       END AS payload
                FROM public.audit_events AS event
                WHERE event.tenant_id = v_realm.tenant_id AND event.realm_id = v_realm.realm_id
                ORDER BY event.seq DESC
                LIMIT 100000
            ) AS recent
            JOIN public.webhook_deliveries AS delivery
              ON delivery.tenant_id = v_realm.tenant_id AND delivery.realm_id = v_realm.realm_id
             AND delivery.webhook_id::text = recent.payload ->> 'webhook_id'
            WHERE recent.payload IS NOT NULL
              AND delivery.resume_asked AND recent.seq > GREATEST(delivery.start_rank, 0)
        ) AS judged
        WHERE judged.request = 'resume' OR judged.rank IS NOT NULL
        ORDER BY judged.webhook_id, judged.seq DESC;
        -- The column keeps a replay that lies within the chain of its
        -- delivery, and no delivery keeps a resume asked.
        UPDATE public.webhook_deliveries AS delivery
        SET resume_asked = false,
            replay_after = CASE WHEN delivery.replay_after
                BETWEEN GREATEST(delivery.start_rank, 0) AND coalesce((
                    SELECT head.seq FROM public.audit_chain_heads AS head
                    WHERE head.tenant_id = v_realm.tenant_id
                      AND head.realm_id = v_realm.realm_id), 0)
                THEN delivery.replay_after END
        WHERE delivery.tenant_id = v_realm.tenant_id AND delivery.realm_id = v_realm.realm_id
          AND (delivery.resume_asked OR delivery.replay_after IS NOT NULL);
    END LOOP;
    PERFORM pg_catalog.set_config('saffui.tenant', '', true),
            pg_catalog.set_config('saffui.realm', '', true);
END
$$;
ALTER TABLE public.webhook_deliveries FORCE ROW LEVEL SECURITY;

-- The function runs as whoever inserts, under the scope of its realm, and
-- reads the head, the event at its rank and where the delivery starts.
CREATE FUNCTION public.saffui_refuse_requests_without_their_event() RETURNS trigger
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
                                               WHEN 'resume' THEN 'webhook.enabled' END) THEN
        RAISE EXCEPTION 'a request is written in the unit of the event that asks for it'
            USING ERRCODE = 'check_violation';
    END IF;
    payload := pg_catalog.convert_from(envelope, 'UTF8')::jsonb -> 'payload';
    IF payload ->> 'webhook_id' IS DISTINCT FROM NEW.webhook_id::text
       OR (NEW.kind = 'replay'
           AND (NEW.rank < start
                OR payload -> 'after' IS DISTINCT FROM pg_catalog.to_jsonb(NEW.rank))) THEN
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
CREATE TRIGGER webhook_requests_written_with_their_event
    BEFORE INSERT ON public.webhook_requests
    FOR EACH ROW EXECUTE FUNCTION public.saffui_refuse_requests_without_their_event();
REVOKE ALL ON FUNCTION public.saffui_refuse_requests_without_their_event() FROM PUBLIC;

-- The requests of a delivery go with it, in the scope of the unit that removes it.
CREATE FUNCTION public.saffui_remove_requests_of_a_delivery() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM public.webhook_requests AS request
    WHERE request.tenant_id = OLD.tenant_id AND request.realm_id = OLD.realm_id
      AND request.webhook_id = OLD.webhook_id;
    RETURN NULL;
END $$;
CREATE TRIGGER webhook_deliveries_removed_with_their_requests
    AFTER DELETE ON public.webhook_deliveries
    FOR EACH ROW EXECUTE FUNCTION public.saffui_remove_requests_of_a_delivery();
REVOKE ALL ON FUNCTION public.saffui_remove_requests_of_a_delivery()
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;

GRANT INSERT (tenant_id, realm_id, webhook_id, seq, kind, rank),
      SELECT (tenant_id, realm_id, webhook_id, seq, kind, rank)
    ON public.webhook_requests TO saffui_app;
