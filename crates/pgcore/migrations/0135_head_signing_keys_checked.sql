-- Checked under a lock that blocks no write.
ALTER TABLE public.signing_keys VALIDATE CONSTRAINT signing_keys_algorithm_check;
