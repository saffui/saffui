# Upgrading

## What a variable that names a file must name

No command starts when a variable that names a file names one it cannot
trust: an ordinary file, or a folder where one is named, owned by root or by
the user the command runs as, that neither its group nor others may write,
and within a size.

- `SAFFUI_ROOT_KEY`, `SAFFUI_CLIENT_SECRET` and `SAFFUI_SMTP_PASSWORD`, when
  they name a file (`file://`): its owner alone may read it, 64 KiB at most.
- `SAFFUI_TRUST_ROOTS` and `SAFFUI_DATABASE_CA_FILE`: certificates and
  nothing else, 1 MiB and 100 certificates at most.
- `SAFFUI_DATABASE_CA_FILE`: among its certificates is the root the server's
  chain ends at: a file that holds no root, a certificate issued by itself, is
  refused. The link to the database trusts the CA file it names, and it alone.
- `SSL_CERT_FILE`: 1 MiB at most. `OPENSSL_CONF` and `CTLOG_FILE`: 256 KiB. What
  a `fips-strict` build reads there is said in [the cryptography of a
  node](cryptography.md#installing-the-module).
- `SSL_CERT_DIR`: folders separated by `:`, and no empty name among them.
  `OPENSSL_CONF_INCLUDE`, `OPENSSL_MODULES` and `OPENSSL_ENGINES`: a folder.
  Each entry of these folders, or what it leads to when it is a link, is a
  file or a folder held to the same owner and mode.

The commands that read a variable of saffui judge it: its name is resolved
once, links included, and the file it leads to is judged on what is open,
then read from it. Every command judges those of the cryptographic library
before it reads any setting, and the library reads them by name when it needs
them: `OPENSSL_CONF`, and what that file includes or loads, when the library
starts; `SSL_CERT_FILE` when a command prepares its links, as it starts; the
entries of `SSL_CERT_DIR` whenever a link that trusts them checks a
certificate.

No command starts while `SSLKEYLOGFILE` is set.

When `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, a node says so when it starts,
with the links that trust what it names: outgoing calls, and a verified link
to the database that names no CA file.

Before you upgrade, check each of these variables wherever a node or a
command runs.

## What the cryptographic library must serve

No command starts on a library that does not serve each algorithm its build
signs tokens in, `ES256`, `ES384`, `RS256`, `PS256` and `EdDSA`, whether or not
a realm has a key of it: it names the first one missing and exits with code 1.
Before you upgrade, try the new binary on each machine, as the account a node
runs as there and with its variables:

```sh
saffui chronicle verify --key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA -- /dev/null
```

It reads no setting of saffui and writes no file. Code 2 and `is not a copy of
an audit chain` say that OpenSSL serves. A command told to [use
AWS-LC](cryptography.md#a-binary-that-carries-aws-lc) tries that one itself, as
it starts. Where the FIPS provider of OpenSSL does not serve `EdDSA`, a
`fips-strict` build does not ask for it. That build [serves no token in `EdDSA`
and no security key](cryptography.md#what-it-does-without): a person who holds
only a key cannot sign in. Elsewhere, run saffui on an OpenSSL that serves
`EdDSA`.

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

A node opens each connection to `SAFFUI_DATABASE_URL` with four settings:
`idle_in_transaction_session_timeout`, `lock_timeout`, `search_path` and
`plan_cache_mode`. A pooler may refuse a setting it is not told about: have it
accept `plan_cache_mode` before you upgrade. One that accepts a setting may
still drop it: set that one on the role the nodes connect as, for example
`ALTER ROLE saffui_app SET plan_cache_mode = force_custom_plan`.

## Pushed requests

Stop the nodes, run `migrate`, then start the nodes of this version: a node of
the version before does not start, and is not ready, once the first migration
is applied. Require a client to push only once none of them runs: an older
node refuses a pushed reference, does not read the requirement and serves a
request that was not pushed. `SAFFUI_PUSHES_PER_CLIENT` (1200 per 10 minutes)
and `SAFFUI_PUSHES_PER_REALM` (10 a second) bound pushes, as [the
administration API](admin-api.md#requests-a-client-pushes) says.

A later version that undoes this change keeps the rights it gives the
retention role: unless it checks them, or takes them back in a migration of
its own, its nodes refuse to start while their retention is on.

## Realm creation quotas

Upgrade every node, whatever routes it serves, before you set
`max_persons` or `max_clients`. A node of an earlier version does not
count: it creates people and clients past a quota. It reads a realm that
holds a quota as closed to registration: its discovery document no longer
names the registration endpoint, and it refuses registrations and changes
to them. A registration settings write it serves replaces the whole
document: the quotas and every member it does not know are lost, and the
chain records an ordinary change. The new writers replace only the members
of their section and preserve other members in the stored document.

Before rolling back below the version that understands quotas, remove
the quotas with the new quotas endpoint. Remove any other new settings
using a version that understands them before bringing old writers back.

## The database, the clocks and the relay

saffui needs PostgreSQL 15 or later: a node refuses to start on an earlier one.
Upgrade the server before you migrate. Keep the clocks of the nodes and of the
database within ten minutes of each other: beyond that, the administration of
webhooks refuses to record a request. Turn the relay off just before you run
the migrations, not long before, and start the new nodes as soon as they end.
A webhook still stopped after the upgrade is enabled by asking once more. Ask
for no pass until every node runs this version: a relay of the version before
drops it to no effect. A webhook made before is made again to be sent
`webhook.passed`. The migrations run with no statement timeout, whatever
the database or the role sets.

While the migration that carries over the enables and replays asked before runs,
the administration of webhooks waits for it: listing, creating, removing,
enabling or replaying one. A call that waits longer than its node waits for a
connection to the database is told that the node is busy (503), and can be asked
again of a node of this version. An enable or a replay asked of a node of the
version before fails, and writes nothing, once the first migrations are applied.
Create no webhook meanwhile: on a node of the version before, a creation waits
while it holds the chain of its realm, and every event of that realm waits
behind it, each on a connection of its node: once they hold every one of a node,
the calls of every realm on that node are told 503 as well. Stop the nodes of
the version before just before you migrate: none of them is ready once the first
migration is applied. The migration reads, in each realm where a webhook waits
for an enable or a replay, its last 100 000 events at most: 24 to 51 ms for a
realm of 100 000 events once they are in memory. It took 3.8 s at most for
100 000 realms with 20 000 webhooks to carry over, and 18.5 s for 100 realms of
10 000 000 events in all with 2 000 webhooks to carry over, after a restart of
PostgreSQL that left the cache of the system as it was; read from a disk, it
takes longer.

## Before you open a signal stream

Have no node relay while you migrate (`SAFFUI_RELAY=off`), then start the nodes
of this version, and open the first stream once no node of the version before
relays. A link such a node opens after the migration is refused. One it opened
before goes on: it sends to the webhooks as before, and counts a failure for
each stream it takes, to which it sends nothing. No webhook opened before
becomes a stream, and nothing changes in what it is sent.

## Before you open a signal stream that tells of factors

Have no node of the version before run from the time you migrate. A link its
relay opened before goes on, and whatever it sends to a stream may leave signals
of the next event unsaid. A pass of a stream asked of its API answers 204 and
names no signal: the next claim drops it, and the signal is tried again. A
stream opened before keeps the kinds it asked for: open another one, then delete
the first. Until then, each says the end of a session.

## A migration that keeps writes of policies waiting

0106 builds one index on authorization policies, read when a schema of
relations is written. It runs in a transaction. Reads go on. Writes of policies
wait for it to commit. Each lock a write of a policy waits for is waited for
five seconds at most, then the write is refused with 503 and can be tried
again. While a creation of a policy waits, writes of relations in its realm
wait a second at most for each lock, and writes of its schema of relations and
removals of its roles and groups five seconds at most, then all are refused the
same way. The purge of clients whose registration ended waits for the commit
too, ten seconds at most. The migration waits five seconds at most for its
lock, then builds the index: on a test machine, about 50 to 150 ms for each
100,000 policies, more when the table is not in memory. A binary before it is
not ready on this schema.

To know how many policies a database keeps without reading them, ask PostgreSQL
for its estimate:
`SELECT reltuples FROM pg_class WHERE oid = 'public.authz_policies'::regclass`.
If it answers -1, the table has not been analyzed yet: run
`ANALYZE public.authz_policies` first.

## Retention passes over held sessions, refresh tokens and counters

From this version, retention passes over a session, a refresh token or a
counter of the brake another transaction holds, and removes it at a later
pass; what goes with a session it removes, it waits for. To lock what it may
remove, the retention role may update the tenant of the sessions, the refresh
tokens and the counters of the brake, a column that can take no other value,
and it reads which sessions keep notices for their clients, and until when.

A node of the version before is not ready once the schema is migrated, and its
retention passes fail until it stops. Stop those nodes as you migrate, then
start the nodes of the new version.

No node of the version before serves on the migrated schema. To go back to it,
restore a copy of the database taken with the nodes stopped, just before the
migration: the copy loses nothing only as long as no node of the new version
has served. Once one has, it brings back what was ended or changed since,
sessions, refresh tokens, passwords, client secrets and keys among them, and
drops the events written since: go forward instead. A later version that
undoes this change keeps the migration, and so these rights: unless it checks
them as rights of its own, or takes them back in a migration of its own, its
nodes refuse to start while their retention is on, and run with
`SAFFUI_RETENTION=off` until then.

## Browser session management

Three migrations prepare `clients` for the session frame. The first adds a
nullable column and two NOT VALID checks under a brief exclusive lock. The
second builds a partial index: writes of clients wait for it, reads do not.
The third validates the checks under a lock that blocks no write. A node of
the version before is not ready once the first migration is applied.

## Before you ask for a second factor or end a session from elsewhere

A node of the version before does not read the sign-in policy of a realm,
nor that a session was asked to end. Once `migrate` has applied this
version, such a node is no longer ready, yet it answers what still reaches
it until it stops. There a session opened by the password alone still
answers, and so may one ended from another session or by an administrator.
Stop every such node just before you migrate, and set
`SAFFUI_SIGN_IN_POLICY` to `open` once none serves. A node of the version
before refuses to start on this schema: going back means restoring the
database from before the migration, and everything written since, sign-in
policies included, is lost. It also brings back the sessions ended since,
with their refresh tokens: they answer again until they expire.

A client that holds `user:read` or `user:write` lists or ends the browser
sessions of people from this version on.

`authenticator.removed`, `authenticator.enrolled`, `session.opened` and the
`session.ended` of an end asked from elsewhere no longer carry
`refresh_tokens_revoked`: a webhook receiver that reads it must do without.

## What `audit:read` opens

A client that holds `audit:read` alone can now read every event of its realm,
from the first. Before, it gave the verdict on the chain and, beside
`egress:write`, webhooks to create and how far each was sent. It now also
gives, whichever capability guards it elsewhere:

- what each person did and when, under their identifier: sign-ins and their
  methods, sessions, clients reached, tokens issued and revoked, consents,
  second factors;
- who holds which role or is in which group, and the reasons written with it;
- the settings of the realm, in the parts `registration`, `quotas`, `mail`,
  `sign_in` and `sign_in_link`, the host of each webhook and the audience of
  each signal stream;
- the source of every schema of relations written, and the relations;
- the conditions of every policy created;
- the definition of every mapper created;
- the names of the attributes of a person that were written, those under
  `policy.` included, which are otherwise kept from whoever does not hold
  `policy:read`: their values are in no event;
- which roles, groups, clients and keys were made, changed or removed, and by
  which client, with the scopes, the capabilities and the hosts of each client.

A client that manages webhooks needs `audit:read`: it now reads what happened
before them too.

Before you upgrade, look for `audit:read` in the capabilities of the clients
of each realm, as `GET .../clients` lists them. Once `migrate` has applied this
version, and before a node of it starts, take it back from each one that should
not read all this:
`saffui operator revoke --realm acme --client billing --capability audit:read`.
A token it holds reads the chain no more. The webhooks it made are still sent
to: the command names them, delete the ones you do not want. Have the chain
copied by a client of its own that holds `audit:read` and nothing else.

A node of the version before answers 404 on the two routes that read the chain.

## Turning a client off

Turn a client off, by the route or by the command, only once every node runs
this version. A node of the version before answers 404 to the route, and is no
longer ready once you migrate: stop them all just before, and start the new ones
after. A client that is off already may be turned on again a quarter of an hour
after `migrate`.

`client:write` turns off any client that holds no capability its holder lacks,
applications included, unless the client registered itself. Before you upgrade,
look for it as for `audit:read` above, and take it back the same way from each
client that should not.

## Closing an account

Close an account only once every node runs this version. A node of the version
before is no longer ready once the migration is applied, and answers 404 to both
routes. The migration changes one right and rewrites no row.

`user:write` closes any account of its realm, and reopens it. Before you
upgrade, look for it as for `audit:read` above, and take it back the same way
from each client that should not.

No client holds `password:write` once you upgraded. Give it, by
[`saffui operator grant`](admin-api.md#closing-an-account) alone, only once every
node runs this version: a node of the version before cannot read a client that
holds it. The first of its two migrations waits a second at most for the table of
clients: run `migrate` again when it gives up. The second holds no request back.

A webhook or a signal stream made before keeps the kinds it asked for: make
another that also asks for `person.disabled` and `person.enabled`, then delete
the first. Until then its receiver learns neither of an account closed nor of
the sessions that end with it.

## How many offline grants a person keeps

A person keeps a hundred offline grants (`offline_access`) at most, across all
clients. One more ends the oldest, or the oldest with that client when it
already holds ten: the client of the grant that ends is told `invalid_grant` at
its next refresh, and signs the person in again. A person who holds more as you
upgrade keeps them until their next offline grant, which leaves a hundred at
most, itself among them. A node of the version before does not count them: the
next offline grant given by one of this version does.

The role that serves executes `pg_advisory_xact_lock(bigint)` and
`hashtextextended(text, bigint)` as it opens an offline grant. PostgreSQL allows
both to every role. Where you took one from `PUBLIC`, grant it to the role that
serves before you upgrade: without both, no code granted `offline_access` is
exchanged.

## Recovery codes

Stop every node of the version before just before you migrate, and start the
new nodes once none of them serves. Such a node is no longer ready once the
first migration is applied, yet it answers what still reaches it until it
stops: it takes the last factor of a person away without the recovery codes
that stand beside it, and reads no session a recovery code opened. Three
migrations: the first creates a table, and writes of people wait until it
commits; the second changes a check on `sessions` under a brief exclusive lock;
the third validates it under a lock that blocks no read and no write.

Before you migrate, see that the receiver of each signal stream answers 2xx to a
`credential_type` it does not know: a draw sends it `recovery-code`.

## The capabilities a node serves

`SAFFUI_FEATURES` now reads `-name` beside `+name`, and the capabilities it
names are no longer the experimental ones alone: `authorization`, `par`,
`webhooks` and `hybrid-links` are there too, all on by default. A node that is
told nothing serves what it served before, and offers more on
[the links it opens](#the-links-a-node-opens). The whole list is on its own page,
[the capabilities a node serves](features.md).

Going forward, put this release on every node first, then write the list. A
node of the release before refuses to start, with exit code 2, on a name it
does not know and on any `-name` at all.

Going back, take each `-name` and each name this release added out of the list
first, otherwise the release before will not start.

Before you write `-par`, read the list of clients of each realm for those with
`require_pushed_authorization_requests`: no route lifts that requirement from a
client once it is made, and while `par` is off a node refuses to create one,
with 403 and `platform.feature_off`.

Before you write `-webhooks`, read the host of each webhook of each realm, as
`GET .../webhooks` lists them: a node without the capability sends nothing to
them, and once no node that relays has it, their events wait in the audit
chain. Nothing is lost, and nothing of a signal stream stops.

Before you take `-webhooks` out again, read those hosts once more. Turning
the capability back on sends what waited, in the order of the chain, and a name
that expired meanwhile, taken by somebody else since, would be sent the whole
backlog. A webhook that a 410 or too many failures stopped is sent nothing
until it is asked to start again, which a node without the capability refuses.
To have one webhook start from the head of the chain instead, in this order:
delete it while the capability is off, take `-webhooks` out, then make it
again, since a node refuses to make one while it is off.

The `features` member of `GET /admin/v1/realms/{realm}/settings` lists what
the node answering serves, so it grows with this release: it held the
experimental capabilities alone, and it now names `authorization`, `par`,
`webhooks` and `hybrid-links` too. Whoever reads it must take a name it does
not know as one more capability of a newer node, never as one turned on for its
realm.

Nothing of this is written to an audit chain. It is a setting of a node, and
only its journal says so: right after the line that says where it listens, a
node writes the whole list, and one warning for each stable capability it was
told to turn off.

## The links a node opens

A node now offers a hybrid key exchange first on the TLS links it opens to
webhooks, signal streams, clients and the mail relay. Nothing is to be set. Its
first message on each grows to some 1500 bytes and may take two TCP segments,
which something on the way may drop. Before you upgrade, play the two commands
of [the page of the capabilities](features.md#what-the-links-of-a-node-without-hybrid-links-offer),
which says what to do where the longer message does not go through. Once
upgraded, look in the journal for failed calls that name `hybrid-links`: a
logout token lives two minutes, and one that did not go by then is not kept. To
keep the links of the release before, all of them at once, start each node of
this release with `SAFFUI_FEATURES=-hybrid-links`. A TLS library that knows no
hybrid group, or is told to admit none, keeps them with a warning. The link to
PostgreSQL and the proxy in front of a node are set apart, as that page says.

## Sign-in by a link

With `email-sign-in` on, the mail service named by `SAFFUI_SMTP_URL` carries, in
clear, a link that signs in each person without a second factor, in every realm
that opens [sign-in by link](sign-in-link.md), in every tenant. Send through a
service you trust with those accounts, keep no copy of message content there or
restrict who may read it, and treat `SAFFUI_SMTP_PASSWORD`, and any credential
that reads what that service keeps, as secrets that sign people in.

Four migrations: the first creates a table, and writes of the sign-ins that wait
hold until it commits; the second changes a check on `sessions` and the fourth
adds a column to `sign_in_policies`, each under a brief exclusive lock; the third
validates the check under a lock that blocks no read and no write.

### Turning it on and off

Turn it on only once every server runs this version: an earlier one does not
know these sessions. No settings document changes.

If that mail service, or what it keeps, is no longer to be trusted, turn
`email-sign-in` off on every server: links stop working, and the sessions links
alone opened get nothing more, in every realm. They are not ended: turned on
again, the feature lets them answer again, for as long as they last, twelve hours
for a browser and ninety days offline. Closing sign-in by link in a realm
silences those of that realm for good. Only its administrators can close it: no
`saffui operator` command does.

To silence them for good in every realm at once, and leave the open realms open,
run this as a superuser while no server has the feature on:

```sql
UPDATE public.sign_in_policies
SET sign_in_links_since = now() + interval '1 minute'
WHERE sign_in_links_since IS NOT NULL;
```

Every session a link alone opened until then, and every link already sent, is
refused from then on; other sessions are not touched. The minute covers clocks
that differ. The answer counts the realms open to sign-in by link: `UPDATE 0`
with one open means the wrong role, since row security hides the rows, without
an error, from the role that migrates and from those saffui connects as. Nothing
is written to the audit chain: keep your own record. No session is ended, no
client told, no consent withdrawn.

## A forgotten password

Four migrations: the first holds the writes of people until it commits, the
third locks `authorization_requests` briefly, and none rewrites a table. A
sign-in waiting for its second factor meanwhile asks for the password again.
Leave `SAFFUI_PASSWORD_RESETS` closed until every node runs this version (see [a
forgotten password](password-reset.md)). Before going back to an earlier
version, close it: a session that a new password silenced without ending it
could answer again there.

## Notices that wait for a day

Just before you migrate, set `SAFFUI_RELAY=off` on every node of the version
before, and restart it. Its relay sends a notice as it sends a code, in the
order they were written, and gives it up after four attempts. The switch stops
the logout tokens and the webhooks too. The webhooks wait; a code, a link or a
logout token past its life is not sent. Go on at once: run
`VACUUM outbox_messages` as the role that migrates, then `migrate`, then start
the nodes of this version without that switch.

The first of the two migrations holds the outbox while it builds two indexes. A
node that serves meanwhile waits to write a message for five seconds at most,
then answers 503. The migration reads the whole file of the table, the room of
rows that are gone included: for 1.1 GB of them it took up to 15 s, and 0.03 s
after the `VACUUM`, unless a message waits at the end of the file. It gives up
after a second when another transaction holds the table: run it again.

## Notices of a change of factor

Finish the upgrade of every node before you count on these notices: a node of
the version before changes a factor and writes to nobody, and its event has no
`notice_queued`.

Give every node the same mail settings: one without `SAFFUI_SMTP_URL` writes to
nobody either, and its event says `mail_off`.

## Removing a signing key

Only a retired key is removed: `DELETE .../keys/{kid}` refuses an active one
with 409 and `realm.key_still_active`. A script that removes keys rotates first
or, in `ES384`, `PS256` or `EdDSA`, calls `POST .../keys/{kid}/retire`. Put this
version on every node before it runs: a node of the version before answers 404
to that call. It takes `key:write` and may stop a client from being served:
review who holds that capability. [The signing keys of a
realm](admin-api.md#the-signing-keys-of-a-realm) says more. There is no
migration.

## Before a head of the audit chain is signed twice

Two migrations let a realm hold an `ML-DSA-87` key, for [the second signature of
a head](admin-api.md#the-audit-chain). The first locks `signing_keys` against
reads and writes, briefly: it checks no row there. The second checks the rows
under a lock that blocks no read and no write. Stop the nodes, run `migrate`, then
start the nodes of this version. `double-signed-heads` is off until you name it:
turn it on once every node runs this version, and so does every machine that
runs `saffui chronicle verify`: the version before does not read [a copy that
keeps both signatures](audit-export.md#keeping-both-signatures).

No earlier version serves on the migrated schema: going back means restoring the
copy of the database taken with the nodes stopped, just before the migration. It
loses all that was written since, the events of the chain and the `ML-DSA-87`
key among them: once a node of this version has served, go forward instead. If
you do go back, keep each `pq_head` you hold with its `pq_key`; once you go
forward again, make another key and note its `kid`.

## The statistics PostgreSQL plans with

Stop the nodes, run `migrate`, run `ANALYZE` as the role that migrates, then
start the nodes of this version. The migration has PostgreSQL keep, for eight
tables, statistics on a tenant and its realm together, empty until a table is
analyzed. It gives up after five seconds behind a VACUUM or an ANALYZE of one of
these tables, and leaves nothing of itself: run it again.

Keep autovacuum on, and run `ANALYZE` again after you restore a copy of the
database or move it to another major version of PostgreSQL, and after you bring
many people into a realm at once: without it, PostgreSQL may read a whole realm
to find one person.
