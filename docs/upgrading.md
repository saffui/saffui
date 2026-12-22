# Upgrading

## Who may create objects

`migrate`, and every node when it starts, look at who may create objects where
saffui looks names up: in the schema `public`, in the catalog, and, for the
roles saffui connects as, anywhere in the database. They trust superusers, the
owners of the database and of `public`, the role that migrates, and whoever
may become one of them; never a role saffui connects as. They refuse anyone
else who may create there, or owns a place or an object there out of the catalog.

Databases made before PostgreSQL 15, or restored from one, often let every
role create in `public`. Migrate under the role you have always migrated under.

1. Stop the nodes. A node of the version before is not ready once the first
   migration is applied.
2. As a superuser, run the command of a refusal that says `granted by`: `SET
   ROLE`, `REVOKE CREATE ON ... FROM ...`, `RESET ROLE`, nothing else, whatever
   its names hold. First revoke what the role named passed on, never by `CASCADE`.
   If the role that migrates relied on PUBLIC, grant it `CREATE ON SCHEMA public`.
   Give a schema or the database back by `ALTER ... OWNER TO`, never drop it.
3. End the open sessions of the roles that lost the right: a transaction
   opened before may still create something.
4. Run `migrate`. It names one role at a time: go back to step 2 as long as it
   refuses, then start the nodes.

## If another role could create in `public` or in the catalog

No refusal names an object of the catalog, and nothing can prove that the right
was not used. Treat the database as one a third party has written to:

- if the role named is the one you have migrated under until now, run `migrate`
  under it, and drop nothing. Never migrate under a role only because it owns
  the tables of saffui, one or all of them: another role could have made them
  before your first run;
- keep the definition of every object a refusal names before you drop it; never
  give it to the role that migrates instead. The same for a trigger, a rule, a
  policy, row security or partitioning of `schema_migrations`: saffui sets none;
- never drop anything with `CASCADE`: if a rule of the product depends on it,
  restore the database or build it again;
- compare the schema and the rights with those of a new database migrated to
  the same version (`pg_dump --schema-only`), and explain each difference;
- when in doubt, restore a copy from before the right was given, or build the
  database again;
- change the passwords of the roles saffui connects as and end their sessions.

The PostgreSQL documentation, on the usage patterns of schemas, says the same of
`public`: take the right away, then look for objects named like those of the
catalog. It also says no schema is safe from a role that holds `CREATEROLE`.

## Poolers

Point `SAFFUI_MIGRATION_DATABASE_URL`, `SAFFUI_RETENTION_DATABASE_URL` and
`SAFFUI_RELAY_DATABASE_URL` at PostgreSQL directly, or at a pooler in session
mode, never in transaction or statement mode: each keeps a lock or its settings
for the whole session. saffui checks its own link to the pooler, never the
pooler's link to PostgreSQL: protect that one as you would saffui's own.
