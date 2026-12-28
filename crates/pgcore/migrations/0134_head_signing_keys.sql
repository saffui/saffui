-- A key of a realm may sign the heads of its audit chain, in ML-DSA-87. The next
-- migration checks the rows already there: here the catalog alone is changed.
ALTER TABLE public.signing_keys
    DROP CONSTRAINT signing_keys_algorithm_check,
    ADD CONSTRAINT signing_keys_algorithm_check
        CHECK (algorithm IN ('ES256', 'ES384', 'RS256', 'PS256', 'EdDSA', 'ML-DSA-87')) NOT VALID;
