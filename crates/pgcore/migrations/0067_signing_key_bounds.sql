-- The data keys written before their bounds are checked first, under a lock
-- that blocks no write, before the signing keys are locked: on 100 000 keys,
-- the scans took 13 ms at most in six runs. The product writes none past
-- them. One that is stops the migration here, and no node is ready, until
-- the owner of the tables removes it in the scope of its realm: row security
-- binds the owner too, who sees no row outside a scope.
ALTER TABLE realm_data_keys VALIDATE CONSTRAINT realm_data_keys_wrapped_bounded;
ALTER TABLE realm_data_keys VALIDATE CONSTRAINT realm_data_keys_generation_bounded;

-- A node reads the signing keys of a realm for each token it signs or
-- verifies. A kid is 43 bytes. The longest halves are those of RSA 3072: 1878
-- bytes of private half, sealed, and 632 of public half, written as text. The
-- bounds are over five times the first, and eight times the second. The
-- table is held under ACCESS EXCLUSIVE, every read of a key waiting, for the
-- change of its definition alone: on 500 000 keys, 8 ms at most in six runs.
ALTER TABLE signing_keys
    ADD CONSTRAINT signing_keys_kid_bounded
        CHECK (octet_length(kid) <= 255) NOT VALID,
    ADD CONSTRAINT signing_keys_private_bounded
        CHECK (octet_length(sealed_private_key) <= 16384) NOT VALID,
    ADD CONSTRAINT signing_keys_public_bounded
        CHECK (octet_length(public_jwk::text) <= 16384) NOT VALID;
