-- The signing keys written before their bounds are checked under a lock that
-- blocks no write: on 500 000 keys, the scans took 878 ms at most in six
-- runs. The product writes none past them. One that is stops the migration
-- here, and no node is ready, until the owner of the tables removes it in
-- the scope of its realm.
ALTER TABLE signing_keys VALIDATE CONSTRAINT signing_keys_kid_bounded;
ALTER TABLE signing_keys VALIDATE CONSTRAINT signing_keys_private_bounded;
ALTER TABLE signing_keys VALIDATE CONSTRAINT signing_keys_public_bounded;
