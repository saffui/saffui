-- The requests written before that rule are checked under a lock that blocks
-- no write.
ALTER TABLE public.authorization_requests
    VALIDATE CONSTRAINT authorization_requests_first_factor_password;
