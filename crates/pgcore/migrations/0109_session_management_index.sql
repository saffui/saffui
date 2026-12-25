-- The clients of a realm the frame answers for, read by an index that holds
-- them alone: a load of the frame never walks the clients of its realm. Its
-- own migration, so that the exclusive lock of the column is not held while
-- it is built; writes of clients wait for it, reads do not.
CREATE INDEX clients_session_management ON clients (tenant_id, realm_id, client_id)
    WHERE session_origins IS NOT NULL;
