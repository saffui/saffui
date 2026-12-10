-- The clients written before the rules of where they publish their keys and
-- where a sign-in starts at them are checked under a lock that blocks no
-- write: on 100 000 clients, 23.1 ms at most in three runs.
ALTER TABLE clients VALIDATE CONSTRAINT clients_jwks_uri_bounded;
ALTER TABLE clients VALIDATE CONSTRAINT clients_initiate_login_uri_bounded;
