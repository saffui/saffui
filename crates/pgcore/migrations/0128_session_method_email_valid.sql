-- The rows written before the rule of the methods of a session was widened are
-- checked under a lock that blocks no read and no write.
ALTER TABLE public.sessions VALIDATE CONSTRAINT sessions_methods_known;
