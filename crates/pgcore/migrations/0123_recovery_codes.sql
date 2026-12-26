-- The recovery codes of a person, one row: since when they hold a set, when
-- the set was drawn, and a digest for each code left, under a key of the
-- deployment bound to the realm: whoever reads the table cannot try codes. A
-- code is spent by the removal of its digest, in the unit that opens the
-- session it proves: of two sign-ins with one code, one finds it. A new draw
-- takes the place of every code left, and the set is held since the first.
-- The row outlives its last code: it goes once the codes are voided, or with
-- the last factor of the person, in the unit that removes it.
-- The table is new and empty: its key to the persons holds them under SHARE
-- ROW EXCLUSIVE until the commit.
CREATE TABLE public.recovery_codes (
    tenant_id uuid NOT NULL,
    realm_id uuid NOT NULL,
    person_id uuid NOT NULL,
    held_since timestamptz NOT NULL,
    drawn_at timestamptz NOT NULL,
    digests bytea[] NOT NULL CHECK (pg_catalog.cardinality(digests) <= 10),
    PRIMARY KEY (tenant_id, realm_id, person_id),
    FOREIGN KEY (tenant_id, realm_id, person_id)
        REFERENCES public.persons ON DELETE CASCADE
);

ALTER TABLE public.recovery_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_codes FORCE ROW LEVEL SECURITY;
CREATE POLICY recovery_codes_scope ON public.recovery_codes
    USING (tenant_id = public.saffui_current_tenant()
           AND realm_id = public.saffui_current_realm())
    WITH CHECK (tenant_id = public.saffui_current_tenant()
                AND realm_id = public.saffui_current_realm());

-- What an operator granted by default on the tables made from now on is
-- taken back first. Since when a set is held and whose it is never change.
REVOKE ALL ON public.recovery_codes
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
GRANT SELECT (tenant_id, realm_id, person_id, held_since, drawn_at, digests),
      INSERT (tenant_id, realm_id, person_id, held_since, drawn_at, digests),
      UPDATE (drawn_at, digests),
      DELETE
    ON public.recovery_codes TO saffui_app;
