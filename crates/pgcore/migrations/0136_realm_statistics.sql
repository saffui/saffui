-- A realm belongs to one tenant. Unless it is told, the planner takes the two
-- columns for independent, and expects a realm to hold far fewer rows than it
-- does. The next ANALYZE of a table fills its statistics. Declared under a lock
-- that blocks no read and no write.
CREATE STATISTICS public.persons_tenant_realm (dependencies)
    ON tenant_id, realm_id FROM public.persons;
CREATE STATISTICS public.sessions_tenant_realm (dependencies)
    ON tenant_id, realm_id FROM public.sessions;
CREATE STATISTICS public.session_clients_tenant_realm (dependencies)
    ON tenant_id, realm_id FROM public.session_clients;
CREATE STATISTICS public.refresh_tokens_tenant_realm (dependencies)
    ON tenant_id, realm_id FROM public.refresh_tokens;
CREATE STATISTICS public.person_roles_tenant_realm (dependencies)
    ON tenant_id, realm_id FROM public.person_roles;
CREATE STATISTICS public.consents_tenant_realm (dependencies)
    ON tenant_id, realm_id FROM public.consents;
CREATE STATISTICS public.clients_tenant_realm (dependencies)
    ON tenant_id, realm_id FROM public.clients;
CREATE STATISTICS public.roles_tenant_realm (dependencies)
    ON tenant_id, realm_id FROM public.roles;
