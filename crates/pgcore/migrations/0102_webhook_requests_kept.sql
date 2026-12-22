-- A replay or a resume, once asked, stays until a relay applies it: an
-- update that changes neither the claim nor the cursor may not take a replay
-- away, move it forward, or forget a resume. Each statement of the relay that
-- applies one changes either: a claim takes a token of its own, a taking
-- moves the cursor, and every other settlement lets the claim go. A replay
-- moved back, or asked where none was, passes.
-- The whole rule is in the condition of the trigger, read without a call for
-- every update that passes: the function only refuses. It runs as whoever
-- writes, reads no table, and finds nothing by a path of its own.
-- The trigger is made under SHARE ROW EXCLUSIVE, every claim and every
-- request waiting: on 2 000 000 deliveries, 5.0 ms at most in three
-- runs.
CREATE FUNCTION public.saffui_refuse_withdrawn_requests() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    RAISE EXCEPTION 'a replay or a resume that was asked stays until it is applied'
        USING ERRCODE = 'check_violation';
END
$$;
CREATE TRIGGER webhook_requests_kept_until_applied
    BEFORE UPDATE OF replay_after, resume_asked ON public.webhook_deliveries
    FOR EACH ROW
    WHEN (OLD.claim_token IS NOT DISTINCT FROM NEW.claim_token
          AND OLD.claimed_until IS NOT DISTINCT FROM NEW.claimed_until
          AND OLD.cursor = NEW.cursor
          AND ((OLD.replay_after IS NOT NULL
                AND (NEW.replay_after IS NULL OR NEW.replay_after > OLD.replay_after))
               OR (OLD.resume_asked AND NOT NEW.resume_asked)))
    EXECUTE FUNCTION public.saffui_refuse_withdrawn_requests();
REVOKE ALL ON FUNCTION public.saffui_refuse_withdrawn_requests() FROM PUBLIC;
