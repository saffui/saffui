-- Behind a long read of the clients this migration gives up in a second, to be
-- run again: every other read of a client would wait behind it.
SET LOCAL lock_timeout = '1s';

-- When a client was turned off, by the clock of the database, and the number
-- that makes each key it was proved by before those it has: `n` of an RSA
-- key, `x` of another. The trigger below writes both, and no role that serves
-- may change either.
ALTER TABLE public.clients
    ADD COLUMN disabled_at timestamptz,
    ADD COLUMN replaced_keys text[] NOT NULL DEFAULT '{}'
        CHECK (pg_catalog.cardinality(replaced_keys) <= 100);

-- A client that is off already may come back a quarter of an hour from now.
-- The owner names no tenant: row security is lifted for this one statement.
-- Every read of a client waits for this migration: for 100 000 of them, under
-- a second when few are off and a few seconds when all are.
ALTER TABLE public.clients NO FORCE ROW LEVEL SECURITY;
UPDATE public.clients SET disabled_at = now() WHERE NOT enabled;
ALTER TABLE public.clients FORCE ROW LEVEL SECURITY;

-- A client turned off comes back a quarter of an hour later, with another
-- proof if it had one, none of the keys it ever had, and nothing else changed.
-- Keys are compared here as written, and decoded by the core. One that
-- registered itself stays off, and so does one with its keys at an address.
CREATE OR REPLACE FUNCTION public.saffui_keep_client_disabled() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
DECLARE
    proof text[] := ARRAY['enabled', 'secret_digest', 'sealed_secret', 'jwks'];
    served text[];
BEGIN
    IF NEW.enabled = OLD.enabled THEN
        RETURN NEW;
    END IF;
    IF OLD.enabled THEN
        NEW.disabled_at := clock_timestamp();
        RETURN NEW;
    END IF;
    served := OLD.replaced_keys || ARRAY(
        SELECT CASE key ->> 'kty' WHEN 'RSA' THEN key ->> 'n' ELSE key ->> 'x' END
        FROM jsonb_array_elements(OLD.jwks -> 'keys') AS kept(key));
    IF NOT OLD.self_registered
       AND OLD.jwks_uri IS NULL
       AND OLD.disabled_at <= now() - interval '15 minutes'
       AND (OLD.auth_method = 'none'
            OR (NEW.secret_digest, NEW.sealed_secret, NEW.jwks)
               IS DISTINCT FROM (OLD.secret_digest, OLD.sealed_secret, OLD.jwks))
       AND NOT EXISTS (
            SELECT FROM jsonb_array_elements(NEW.jwks -> 'keys') AS given(key)
            WHERE CASE key ->> 'kty' WHEN 'RSA' THEN key ->> 'n' ELSE key ->> 'x' END
                  = ANY (served))
       AND to_jsonb(NEW) - proof = to_jsonb(OLD) - proof THEN
        NEW.disabled_at := NULL;
        NEW.replaced_keys := served;
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'a client turned off stays off' USING ERRCODE = 'check_violation';
END
$$;

-- The keys of a client an administrator made are replaced by the statement
-- that turns it on again, which the function above judges, and by no other.
CREATE OR REPLACE FUNCTION public.saffui_rewrite_registered_clients_only() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    IF OLD.self_registered OR (NEW.enabled AND NOT OLD.enabled) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'a client an administrator made keeps what it says of itself'
        USING ERRCODE = 'check_violation';
END
$$;
