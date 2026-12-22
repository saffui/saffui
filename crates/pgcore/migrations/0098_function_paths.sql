-- A function of the schema finds what the catalog holds in the catalog
-- alone. It takes one of two forms: it looks names up in the catalog, then
-- in the temporary schema last, and names `public` wherever it means it; or
-- its body is bound when it is made, and looks nothing up when it runs.
-- The role that migrates owns these functions, or may become their owner.
ALTER FUNCTION saffui_append_audit_event(bytea) SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION saffui_mirror_realm() SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION saffui_locate_realm(text) SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION saffui_read_envelope(bytea) SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION saffui_read_instant(text) SET search_path = pg_catalog, pg_temp;

-- The two that every policy calls are bound: a path of their own would keep
-- them from being inlined, and the policies from using an index. So would
-- leaving out STABLE, which a function made again does not keep.
CREATE OR REPLACE FUNCTION saffui_current_tenant() RETURNS uuid
    LANGUAGE sql STABLE
    RETURN NULLIF(pg_catalog.current_setting('saffui.tenant', true), '')::uuid;

CREATE OR REPLACE FUNCTION saffui_current_realm() RETURNS uuid
    LANGUAGE sql STABLE
    RETURN NULLIF(pg_catalog.current_setting('saffui.realm', true), '')::uuid;
