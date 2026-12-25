-- The clients written before the rules of the origins are checked under a
-- lock that blocks no write. None holds any yet.
ALTER TABLE clients VALIDATE CONSTRAINT clients_session_origins_admin_only;
ALTER TABLE clients VALIDATE CONSTRAINT clients_session_origins_bounded;
