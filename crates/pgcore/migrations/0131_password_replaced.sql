-- A password is replaced from here on, by a link its person was mailed: its
-- hash and its date change together. The row stays as long as its person: a
-- session opened before that date answers nothing.
GRANT UPDATE (phc, changed_at) ON public.password_credentials TO saffui_app;
