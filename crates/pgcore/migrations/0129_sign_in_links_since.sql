-- Since when a mailed link signs in to a realm; null while it does not. A
-- session a link opened before that instant answers nothing, and a link sent
-- before it opens none. A nullable column without a default rewrites no row:
-- the table is held under ACCESS EXCLUSIVE for a change of the catalog alone.
ALTER TABLE public.sign_in_policies ADD COLUMN sign_in_links_since timestamptz;
GRANT SELECT (sign_in_links_since),
      INSERT (sign_in_links_since),
      UPDATE (sign_in_links_since)
    ON public.sign_in_policies TO saffui_app;
