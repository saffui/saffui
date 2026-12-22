-- Every function of the schema looks names up in the catalog alone, and in
-- the temporary schema last, whoever runs it.
ALTER FUNCTION saffui_make_definitions_row() SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION saffui_admit_relation(uuid, uuid, text, text, text, text, text, text)
    SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION saffui_bound_auth_method_change() SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION saffui_keep_client_disabled() SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION saffui_rewrite_registered_clients_only() SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION saffui_remove_ended_clients_only() SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION saffui_remove_ended_registrations_only() SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION saffui_unverify_changed_email() SET search_path = pg_catalog, pg_temp;
