-- The rows written before the rules of the rank that fails and of a pass are
-- checked under a lock that blocks no write: on 2 000 000 deliveries, 1.04 s
-- at most in six runs, the first of them cold.
ALTER TABLE public.webhook_deliveries
    VALIDATE CONSTRAINT webhook_deliveries_failing_rank_positive;
ALTER TABLE public.webhook_requests VALIDATE CONSTRAINT webhook_requests_kind_known;
ALTER TABLE public.webhook_requests VALIDATE CONSTRAINT webhook_requests_rank_of_kind;
