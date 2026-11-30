-- A node reads the data key of a realm for each value it seals or opens, and
-- every generation of it for each signing key it turns over. The role that
-- serves writes them: without a bound, one row, or a million, would weigh on
-- the requests of a realm. A wrapped key is 68 bytes, and its bound fifteen
-- times that. No two keys of a realm are of one generation: its bound is one
-- on their number. They bind every row written from now on, and the next
-- migration checks those already there. The table is held under ACCESS
-- EXCLUSIVE, every read of a data key waiting, for the change of its
-- definition alone: on 100 000 keys, 5 ms at most in six runs.
ALTER TABLE realm_data_keys
    ADD CONSTRAINT realm_data_keys_wrapped_bounded
        CHECK (octet_length(wrapped) <= 1024) NOT VALID,
    ADD CONSTRAINT realm_data_keys_generation_bounded
        CHECK (generation <= 1000) NOT VALID;
