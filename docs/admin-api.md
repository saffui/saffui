# The administration API

The administration plane of a saffui node serves every route under
`/admin/v1/realms/{realm}`. Its description, in OpenAPI 3.1, is
[`crates/api/openapi.json`](../crates/api/openapi.json). It is written by
`cargo run -p gen-openapi` from the types of the `api` crate, the ones the
server answers with, and two tests hold it: one fails while the committed
file differs from what the tool writes, the other while a route it finds in
the plane, the capability that route requires, the body or the query string
it reads, or what it succeeds with, is not what the description says. The
refusals of a route were read in its code, and no test compares them.

This page says what a client of the plane can count on, what counts as a
breaking change, and how one is made.

## Who may call it

A route asks for an access token the realm issued to one of its clients
for the client itself, never in a person's name, with the scope `admin`
and the realm as its only audience, in the `Authorization` header
(`Bearer`). Each route requires one capability of that client, such as
`client:read`, but for five that require two: to create, enable, replay or
pass a webhook, or to create a signal stream, takes `audit:read` beside
`egress:write`. The description writes
them as the roles of the route's security requirement. An administrator who
creates a client with a [back-channel logout address](#back-channel-logout),
or with [addresses of keys or requests](#keys-and-requests-a-client-publishes),
takes `egress:write` beside `client:write`, which the route requires. An
administrator who reopens an account with [another password](#closing-an-account)
takes `password:write` beside `user:write`, which the route requires. A test reads each
verb macro it finds in the server, fails while one of the plane declares no
capability, and refuses the other ways of mounting a route that it knows.

## What every route does alike

A JSON body refuses a member this version does not know at its top level,
and a list a query parameter it does not declare. What `conditions`,
`definition`, `jwks` and `attributes` hold is read apart. Any other route
does not read its query string.

An answer may gain members in a later version, and a client ignores a
member it does not know.

A refusal is a problem (RFC 9457), sent as `application/problem+json`:

```json
{
  "type": "https://saffui.github.io/problems/client.not_found",
  "title": "No such client.",
  "status": 404,
  "code": "client.not_found",
  "error_code": 308
}
```

`type` is `https://saffui.github.io/problems/` followed by `code`;
`error_code` is the number of the same code, never given to another.
`title` is a sentence for people, which may one day be translated: a client
matches on `type` or `code`. No refusal carries `detail` or `instance`. A
schema of relations refused for its faults adds `faults`, each with its
`line` and `message`, and `faults_not_shown` when there were more than it
tells.

The statuses:

- 400 for any request that is wrong: a member or a parameter unknown, a
  value refused, a list asked past its window or in an order it does not
  declare, the 201st policy of a client;
- 401 for no token, a token the realm does not accept, or no such realm,
  all told alike, with `WWW-Authenticate: Bearer`;
- 403 when the client does not hold the capability the route requires, or
  another that what it asks takes, such as one it would give away;
- 404 when what the request names does not exist in the realm, and for a
  path or a method the node does not serve;
- 409 when the request contradicts what is kept: a name taken, a thing in
  use, a bound of the realm reached other than the policies of a client;
  and for [an audit chain that does not hold](#the-audit-chain);
- 413 for a body larger than the route reads, 64 KiB but for the schema of
  relations;
- 415 for a body not sent in a JSON media type: one whose subtype is `json`
  or ends in `+json`, such as `application/json`;
- 429 when calls come too often from the address of the caller, or for its
  realm: [how often it may be called](#how-often-it-may-be-called);
- 500 when the node fails: its journal says how;
- 503 when the node cannot answer now, its database unreachable or every
  call it serves at once taken: never a refusal that blames the client.

The description lists for each route the refusals its use case gives, and a
`default` for any other: a failure of the node, or a refusal added later.

## How often it may be called

Each node brakes the plane on its own, in this order, before it reads
anything for a call it does not let through:

- an address calls at most 5 times a second and 4 at once, never more than
  the places of its network nor, by default, than those of a network under
  the defaults of its pool: 3 with the pool of 20; an IPv4 address is
  counted as itself, written in IPv6 or carried under the well-known prefix
  `64:ff9b::/96`, an IPv6 address by its /64, and calls whose address is
  unknown share one pace;
- a token that cannot be one of the realm, longer than 8 KiB, not three
  parts in base64url, issued by another or expired, is refused with 401 as
  any the realm does not accept, before anything is read;
- a call holds one of a few places, a quarter of the connections of the
  node, from the read of its realm to the end of the check of its token,
  and one network, an IPv6 /48 or an IPv4 address, half of them at most,
  rounded up;
- an authenticated call holds, until it is answered, a place of its tenant,
  a quarter of the connections, and one of the plane, half of them;
- a realm is called at most 10 times a second, 10 at once.

Past a pace a call is refused with 429, and with every place taken with
503: both say with `Retry-After` in how many whole seconds to try again,
one at least. A place is taken at once or refused at once, never waited
for. A place before the check holds one connection at a time, given back
to the pool, or thrown away when its link is dead, before the place is,
even when the call is cut. A place of the plane holds the connection its
operation borrows, one at a time; an operation that keeps nothing, because
it only reads, is refused or is cut, may give it back a moment after its
place. With a pool of 20 and the default bounds, the calls of two tenants
can keep every place of the plane taken: the plane then answers 503 to the
administrators of every other tenant of the node, while the other
connections of the pool still serve the rest.

Callers from two IPv6 /48 networks can keep every place before the check
taken, and so can two IPv4 addresses while checks wait for the database;
while checks are quick, IPv4 callers need a few hundred addresses, each
held to its pace. Below 8 connections, by default, there is one such
place, and the callers of one network keep it. The plane then answers 503
to every administrator of the node, while the other connections of the
pool still serve the rest. Behind a NAT64 translator of a prefix of its
own, its IPv4 callers are counted as the IPv6 addresses it gives them:
under a /96 or a /64 prefix, they all share one pace and one network.

An authenticated call has 10 seconds to send its body, its places held
meanwhile, and is refused past them with 400: a schema of relations at its
bound needs about 40 KiB a second, and a proxy in front of the node is
expected to read the whole body before it forwards the call. A token of
the realm longer than 8 KiB is refused with 401: a client of many scopes
asks for the scope `admin` alone.

A deployment of N nodes admits N times as much: each counts only the
calls that reach it. Each node must see the address of every caller.
Behind a proxy the node does not trust, every call comes from the address
of the proxy and shares its pace: name the proxy in
`SAFFUI_TRUSTED_PROXIES` and have it send `X-Forwarded-For`; the node
reads neither `Forwarded` nor the PROXY protocol. A trusted range wider
than the proxies lets each of its peers choose the address counted. On
Kubernetes, a Service that balances the calls keeps their addresses with
`externalTrafficPolicy: Local`. The node keeps the paces of addresses in
a table of 65 536 places, drawn anew as it starts, and two addresses that
fall on one place share its pace. Its journal tells, once a minute at
most, what each brake refused, with up to three examples.

The node reads its bounds as it starts, from the size of its pool,
`SAFFUI_DATABASE_POOL_SIZE`, unless one is set:

- `SAFFUI_ADMIN_CALLS`, the authenticated calls of the plane at once: half
  the pool and one at least, and at most that;
- `SAFFUI_ADMIN_UNAUTHENTICATED`, the calls between the read of their realm
  and the end of their check: a quarter of the pool, and at most
  `SAFFUI_ADMIN_CALLS`;
- `SAFFUI_ADMIN_CALLS_PER_TENANT`: a quarter of the pool, and at most
  `SAFFUI_ADMIN_CALLS`;
- `SAFFUI_ADMIN_ADDRESS_RATE` and `SAFFUI_ADMIN_ADDRESS_BURST`: 5 a second
  and 4, the burst at most half of `SAFFUI_ADMIN_UNAUTHENTICATED`, rounded
  up, and by default at most half of the quarter of the pool, rounded up:
  3 with the pool of 20;
- `SAFFUI_ADMIN_REALM_RATE` and `SAFFUI_ADMIN_REALM_BURST`: 10 a second and
  10.

Each is a whole number from 1 to 1000, one at least for a small pool.
With a pool of 1 or 2 connections, the places of the plane, one at least
each, leave none to the rest of the node. Above 2000 connections,
`SAFFUI_ADMIN_CALLS` defaults to 1000; above 4000, the other two do as
well. `SAFFUI_ADMIN_UNAUTHENTICATED` and `SAFFUI_ADMIN_CALLS`, each within
its ceiling, can together take the whole pool: keep their sum below its
size. A node refuses to start, with the code 2, on a value it cannot read
or above its ceiling.

## Lists

A list that grows with use answers a page:

```json
{ "items": [], "first": 0, "max": 100, "total": 0 }
```

It reads `first`, the offset of the page, 0 when left out and refused past
100000; `max`, the rows at most, 100 when left out and lowered to 500 past
it; and `count`, which asks for `total`. `total` is there only when it is
asked for, and `max=0&count=true` asks for the total alone. The `max` of
the answer is the window applied: a client compares it with the one it
asked for. Pages are read by offset, so a row written or removed between
two reads may be served twice, or not at all.

The clients, the people, the roles, the groups and the initial access
tokens of a realm can be ordered by `sort`: `<key>`, `<key>:asc` or
`<key>:desc`, ascending when no direction is said, one of the keys the
description lists for that list. Unasked, clients run by `client_id`,
people by `username`, roles and groups by `name`, ascending, and initial
access tokens by `created_at`, the newest first. Rows that tie on the key
run by their identifier, ascending, so the order is total. The names of
roles and groups compare byte for byte; the identifiers of clients and the
names of people in the collation of the database. The consents of a
person, the guards of a type and the subjects of a relation run in one
order: they refuse any `sort`.

A list that a bound on writes keeps short answers every item, never cut
and never paged, and reads no parameter:

```json
{ "items": [] }
```

These are the signing keys of a realm (20 at most), its webhooks (20, the
oldest first), the mappers of a client (50), its policies (200), and the
roles a person holds (1000, past which the list is refused rather than cut).

## Webhooks

A webhook asks that the events of a realm be sent to a URL: those of the
kinds it names, among the ones below, by their exact names. An event is what
the audit chain of the realm says of a change, and a webhook asks for what
happens after it was created, never for what happened before.

[What a webhook is sent](#what-a-webhook-is-sent) says how, and what its
receiver checks. A webhook made before saffui sent anything is sent what
happens from the upgrade on.

A node that is told to serve no webhook, as
[the capabilities a node serves](features.md) says, refuses with `403` and
`platform.feature_off` to create one, to enable it, to replay it and to pass a
rank of it. Reading the list and deleting one are served as ever, and so is
everything of a signal stream. Such a node sends to no webhook, and a webhook
no node sends to is still shown `enabled: true`: that member says that nothing
stopped it, and `progress` says how far the sending went.

The host of its URL is no secret: it is shown in clear in the list, written
in the audit chain, and sent to every webhook of the realm that asks for
`webhook.created`, `webhook.deleted`, `webhook.enabled`, `webhook.replayed`
or `webhook.passed`. A token the receiver checks goes in the path or the
query, which are sealed, never in the host. `webhook.created` says the audience
of a [signal stream](#signal-streams) as well.

- `realm.created`: the realm was made, before any webhook of it.
- `realm.settings_changed`: a part of the settings of the realm was replaced, which `part` names: `registration`, `quotas`, `mail`, `sign_in`, `sign_in_link` or `password_reset`. Those recorded before this version name no part: those that carry `max_persons` and `max_clients` replaced the quotas, those that carry `mail_locale` the language of mail, the others the registration settings.
- `key.created`: a signing key was made.
- `key.retired`: a signing key no longer signs, and still verifies.
- `key.deleted`: a signing key was removed, and no longer verifies.
- `client.created`: an administrator or the operator made a client.
- `client.registered`: a client registered itself.
- `client.registration_updated`: a client that registered itself changed.
- `client.registration_deleted`: the registration of a client, and it, ended.
- `client.initial_token_created`: a token that lets clients register was made.
- `client.initial_token_deleted`: such a token was taken back.
- `client.capabilities_granted`: the operator gave a client more capabilities.
- `client.capabilities_revoked`: the operator took capabilities from a client.
- `client.disabled`: a client was turned off.
- `client.enabled`: the operator turned a client on again.
- `client.secret_rotated`: a client was given another secret.
- `client.auth_method_changed`: a client proves itself another way.
- `client.mapper_created`: a client was given a mapper.
- `client.mapper_deleted`: a client lost a mapper.
- `policy.created`: a client was given a policy.
- `policy.deleted`: a client lost a policy.
- `person.created`: a person was made.
- `person.unlocked`: the failures counted against a person are forgotten.
- `person.attributes_written`: the attributes of a person were replaced.
- `person.email_verified`: a person proved that their address is theirs.
- `person.email_code_exhausted`: a code that proves an address has no try left.
- `person.password_reset`: a person set a new password from a mailed link, and
  every session of theirs ended.
- `person.disabled`: an administrator closed the account of a person, and every
  session of theirs ended.
- `person.enabled`: an administrator reopened it. `password_replaced` says
  whether they set another password, and `notice_queued` whether a mail
  [tells the person](security-notices.md) of it.
- `authenticator.enrolled`: a person was given a second factor, or recovery
  codes. Codes left without a factor go as the person sets a factor up:
  `recovery_codes_voided` counts them. The person [is told by
  mail](security-notices.md): `notice_queued` says whether.
- `authenticator.removed`: a person lost a second factor or their recovery
  codes, and with either every session it proved, and with their last factor
  their recovery codes and every session the password or a link alone opened.
  `factors_left` names the kinds they still hold, recovery codes left out. The
  person [is told by mail](security-notices.md): `notice_queued` says whether.
- `authenticator.codes_suspended`: the codes of a person are no longer read. The
  person [is told by mail](security-notices.md): `notice_queued` says whether.
- `authenticator.codes_resumed`: the codes of a person are read again.
- `authenticator.key_copy_suspected`: a security key answered as a copy would.
  The person [is told by mail](security-notices.md): `notice_queued` says whether.
- `session.opened`: a person signed in, and the oldest of their sessions ended
  past the most a realm keeps open for one person. The person [is told by
  mail](security-notices.md) of a sign-in by a recovery code: `notice_queued`
  says whether.
- `session.ended`: the session of a person ended.
- `token.issued`: a client was given a token, or several at once.
- `token.revoked`: the refresh tokens of one sign-in were revoked.
- `consent.granted`: a person allowed a client something.
- `consent.withdrawn`: what a person allowed a client was taken back.
- `role.created`: a role was made.
- `role.deleted`: a role was removed.
- `role.granted`: a person or a group was given a role.
- `role.revoked`: a person or a group lost a role.
- `group.created`: a group was made.
- `group.deleted`: a group was removed.
- `group.member_added`: a person joined a group.
- `group.member_removed`: a person left a group.
- `relation.schema_written`: the schema of relations was replaced.
- `relation.written`: a relation was written.
- `relation.deleted`: a relation was removed.
- `relation.guard_written`: a client guards a type of object.
- `relation.guard_deleted`: a client no longer guards a type of object.
- `webhook.created`: a webhook was created.
- `webhook.deleted`: a webhook was deleted.
- `webhook.enabled`: a webhook that failed, waited or was stopped is to be
  sent to again.
- `webhook.replayed`: a webhook is to be sent again what came after a rank,
  `after`.
- `webhook.passed`: a rank of a webhook, `rank`, is asked to be passed. Of a
  signal stream, `signal` is the place, from 0, of the one signal passed.

## What a webhook is sent

Each event is sent alone, in a `POST` to the URL of the webhook, over HTTPS
with a certificate that proves its host. Its body is an event of CloudEvents
1.0.2, in structured JSON:

```json
{
  "specversion": "1.0",
  "id": "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69",
  "source": "https://id.example.test/realms/acme",
  "type": "person.created",
  "time": "2026-12-01T09:30:00Z",
  "datacontenttype": "application/json",
  "chainseq": "42",
  "data": {
    "actor": { "client_id": "operator" },
    "person_id": "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a70"
  }
}
```

`source` is the issuer of the realm, `type` the kind of the event, `time`
when it happened, and `chainseq` its rank in the audit chain of the realm, in
decimal digits: a string, for a rank outgrows the integers of CloudEvents.
The chain holds every event of the realm, of every kind: how `chainseq`
grows tells a receiver how much happens in the realm, whatever kinds it asks
for. `data` is what the chain says of it. Its headers are those of HTTP, and:

- `content-type`: `application/cloudevents+json; charset=utf-8`;
- `user-agent`: `saffui`;
- `webhook-id`: the `id` of the event, the same each time it is sent;
- `webhook-timestamp`: when this attempt was made, in seconds since the epoch;
- `webhook-signature`: `v1,` then a signature in base64, of Standard Webhooks
  1.0.0: the HMAC-SHA256 of `<webhook-id>.<webhook-timestamp>.<body>`, under
  the 32 bytes the secret of the webhook holds in base64 after `whsec_`.

The envelope above and the names of the kinds are part of the contract of
this plane. The members of `data` are not: any may be added. A person is
told there by their identifier, never by their name or their address, and no
password, secret, token or code is. Some hold a text somebody chose, which
is for the receiver to escape as any text it is sent:

- `client.registration_updated`: the URIs a client that registered itself
  gave, and anybody registers one where the realm is open to it;
- `role.granted` and `group.member_added`: the reason an administrator gave;
- `role.created`, `group.created`, `policy.created` and
  `client.mapper_created`: the names they gave, and what a policy weighs or a
  mapper writes;
- `person.attributes_written`: the names of the attributes, never their
  values;
- `relation.written` and `relation.deleted`: the identifiers of the object
  and the subject, and `relation.schema_written` the schema whole;
- `webhook.created`, `webhook.deleted`, `webhook.enabled`, `webhook.replayed`
  and `webhook.passed`: the host, and the first the audience of a stream.

### What a receiver checks

In this order, before it believes anything of the body:

1. `webhook-timestamp` is within five minutes of its own clock. An older one
   may be a request that was recorded and is sent again.
2. `webhook-signature` is the one it computes itself from the headers and the
   bytes of the body as they came, compared in constant time. The header may
   come to hold several, separated by a space: one that matches is enough,
   and one that does not start with `v1,` is ignored.
3. `webhook-id` is none it already took: an event comes at least once, and
   may come again. One it knows is answered 200 and done nothing with.

### What an answer does

An answer is waited for 15 seconds, from the resolution of the name to the
end of the head. Its body is not read, and a head past 16 KiB or 64 headers
is no answer. A node asks the names of the webhooks of a realm two at a
time, and those of a tenant eight at a time, each from the moment it is
asked until it is answered, past its call or not: the others of that realm
or tenant wait for the next round, and count no failure. A node asks sixteen
names at once at most for all its webhooks: those of two tenants that are
never answered can take them all, and meanwhile the webhooks of every other
tenant wait, and count no failure.

- 200 to 299: the event is taken, and the next is sent.
- 410: the webhook is stopped, and its `disabled_because` says `gone`.
- Any other status, a redirection among them, which is not followed, and
  whatever is no answer: the attempt failed.
- An event, or a target, that saffui itself cannot read fails as well: no
  node would send it better.

An event that was not taken is sent again after 5 seconds at the soonest,
then 5 and 30 minutes, 2, 5, 10, 14, 20 and 24 hours, each moved by a fifth
at most either way, and never sooner than `Retry-After` asks, in seconds or
as an HTTP date in its usual form (IMF-fixdate), up to 24 hours. Any other
value is ignored. A node finds it again at its next round of looks, which
may come several tens of seconds later on a large deployment. The tenth
attempt in a row that fails, some three days after the first, stops the
webhook, and its `disabled_because` says `failures`.

Events are sent in the order of the chain, and none goes before one that was
not taken: an event a receiver always refuses holds what follows it until it
is passed or the webhook stops. A replay starts that order again after its
rank, or from where it was if that is before, once what a node is sending at
that moment is done, and the replay under way if there is one.
A receiver answers 2xx to an event it does not read, or cannot use, rather
than an error: anything else holds the events that follow.

The list of the webhooks says how each goes: `enabled`, `disabled_because`,
`failures`, `last_status` and `next_attempt_at`, there whenever a webhook
that is not stopped is not due yet. Why an attempt was not answered is said
in the journal of the node, and nowhere else; the list tells that it failed,
and when it is tried again, and how long an attempt takes tells an address
that answers from one that is mute. A target a node cannot open, or whose
realm has lost its data key, is given back and tried again without end: it
counts as no failure, and shows, to whoever reads the audit, as a webhook
that does not move. The journal of the node alone says why.

To a caller that holds `audit:read` too, the list and the answer to a
creation say how far each went: `progress`, by ranks of the chain.
`start_rank` is where its sending started. Each event it asks for up to
`reached_rank` was sent, or let go, and `head_rank` is the last of the chain.
`stepped_at` is when `reached_rank` last changed since the upgrade that shows it,
or when a signal stream took a signal of the event after it.
`replay_after` is the lowest replay no node took yet, `resume_asked` tells
that an enable or a replay waits for the next claim, and `replaying_until`,
there while a replay is under way, is the rank it goes to. `failing_rank`,
there while the last attempt was refused with a status, or found an event no
node reads, is the rank of that event, and `pass_asked` tells that a pass
waits. An attempt that met nobody, or a 410, tells no rank. The journal of a
node warns, hourly at most, of webhooks it finds due and cannot claim for ten
minutes.

`POST /admin/v1/realms/{realm}/webhooks/{webhook}/enable` asks that a
webhook that was stopped, whose last attempts failed or that waits be sent
to again at once: it goes on from the event it was at, and all that came
since is sent. The next claim of a node applies it; an attempt under way is
counted as it ends. Until then the list shows the webhook as its last
attempt left it. An enable asked while an enable or a replay of the webhook
waits writes nothing. A replay that no attempt took yet waits
through a stop, and is then taken as it would have been.

`POST /admin/v1/realms/{realm}/webhooks/{webhook}/replay`, with
`{"after": 41}`, has a webhook sent again what its receiver lost: each event
it asks for whose `chainseq` is past 41, in the order of the chain. The
claim after the one under way starts there, due at once unless that one
fails: the webhook goes back to the rank, never forward, so an event it was
not sent yet is sent all the same.

A replay asked while another is under way waits until that one reached the
head it read, then starts after its own rank: what came meanwhile goes with
that turn, so that an event is sent within two turns, however often a
replay is asked. One that moves nothing back is taken at once. Of two that
no node took yet, the one that goes back further stays. A receiver may pass
over a `chainseq` it already took.

What a node is sending when a replay is asked goes on, and may
come before the replay or, from a node that lost its claim, during it or
after, out of its order. That attempt settles as it would: one that fails
puts the next off, and a 410 stops the webhook until the next claim, which
takes the replay. Each event comes under the `id` it had the first time,
with a signature of the attempt, and with the same body as long as the
public origin of the deployment did not change: a receiver that drops an
`id` it has seen forgets first the ones it wants again. The rank is at least
where the sending to the webhook started, the event that created it or, for
a webhook created before saffui could replay, the rank its sending had
reached at the upgrade, and at most the last of the chain; another is
refused with `realm.webhook_replay_invalid`. An enable is asked with it and
applied by the next claim. A replay after a rank no lower than one in wait is
covered by it. A webhook holds at most 64 replays in wait: one more is refused
with 409 (`realm.webhook_replays_waiting`) until a node has taken them. Each
replay is written in the audit chain, with the rank.

`POST /admin/v1/realms/{realm}/webhooks/{webhook}/pass`, with
`{"rank": 42}`, asks that the event a receiver keeps refusing be let go, so
that what follows it is sent. The rank is the `failing_rank` the list shows:
any other is refused with 409 (`realm.webhook_pass_invalid`), and so is a
second one while a pass waits, or a pass of a webhook a 410 stopped. The same
rank asked again while it waits writes nothing. A 204 says the request is
taken, not that the event was passed: the next claim of a node judges it
again, and passes that rank alone, at once and with the failures forgotten: a
webhook they stopped starts again, and all that came since is sent. The pass
is dropped when the event was taken meanwhile, or when an attempt since
told no rank. A replay that covers the rank is applied instead. A webhook
stopped by a 410 is not started by a pass: one asked before the stop waits
for the enable or the replay that starts it, and is dropped then. An attempt
already in flight may still reach the receiver.

Each pass is written in the audit chain, with the rank, whether or not it is
applied. A receiver that wants to know what it did not take asks for
`webhook.passed` and compares `rank` with `chainseq`, only where `webhook_id`
in `data` is the `id` its creation returned: it is told of the passes of every
webhook of the realm. A webhook created before
this kind has to be created again to ask for it. A webhook that asks for
`webhook.passed` and refuses it gets one more each time a rank is passed:
register another one without that kind.

To upgrade from a version without `progress` or a pass, have no node relay any
more (`SAFFUI_RELAY=off`), migrate, then start the nodes of the new version.
A relay of a version without `progress` keeps the link it opened: it applies a
replay whatever is under way, and no `stepped_at` tells what it sends. A link
either opens once the schema is migrated is refused, and it then sends neither
events, mails nor logout tokens. Until the schema is migrated, a node of the
new version lists no webhook and replays none. Once it is, a node of the
version before fails a replay that goes back less far than one that waits,
and writes nothing. A migration that gives up on a lock changes nothing; those
before it stay: keep old nodes stopped, end the other sessions, run it again.

Requests to the relay are rows the serving role may only insert, in the unit
that records the event asking for them. A node applies each request once, in
the claim that removes it. The migration takes back every right to update a
delivery that the owner granted to the serving role, by its name or to
PUBLIC. An enable is applied by the next claim of a node. A webhook holds at
most 64 replays in wait; one more is refused until a node has taken them. A
replay or an enable asked before the upgrade, and found among the last
100 000 events of its realm, is kept.

### What is never sent

- What happened before the webhook was created, its own creation included but
  for a signal stream, even by a replay.
- The `webhook.deleted` of the webhook that is deleted: what was not sent to
  it by then is not sent.
- An event that was passed, once more, unless a replay goes back before it:
  each attempt the receiver refused carried it whole.
- An event of another realm, whatever its rank.
- Anything while the realm is disabled: what waits is sent once it is enabled.
- That a webhook was stopped: the chain does not say it, the list does.

What a webhook is sent is not judged again when it is sent: it goes on after
the client that created it lost its capabilities or was disabled, until it is
deleted. Two webhooks of one realm are sent the same event apart, each in its
own time.

## Signal streams

A signal stream is a webhook that is pushed security event tokens (RFC 8417, as
the Shared Signals Framework 1.0 and CAEP 1.0 write them) in place of the events
themselves. Its receiver learns of a session that a sign-out ended, that the
person or an administrator ended from elsewhere, or that a change of factor, a
new password, an account closed or another sign-in ended, and ends what it keeps
of it. It learns of the change too, and of a security key that answers like a
copy. Each token is posted alone (RFC 8935), signed in RS256 by the realm. A
realm without an active RS256 key is refused one
(`realm.key_algorithm_unavailable`), until a key of that algorithm is rotated
in.

`POST /admin/v1/realms/{realm}/signal-streams` opens one. It takes `audit:read`
beside `egress:write`:

```json
{
  "url": "https://signals.example.test/events",
  "kinds": ["session.ended"],
  "audience": "https://signals.example.test"
}
```

It asks for these kinds of what happens in the realm, and for no other:

| Kind | Signals, in this order |
| --- | --- |
| `session.ended` | `session-revoked` |
| `session.opened` | `session-revoked` for each session named that it ended |
| `authenticator.enrolled` | `credential-change`, `create`, then `session-revoked` for each session named that it ended or that a request held then |
| `authenticator.removed` | `credential-change`, `revoke`, then `session-revoked` for each session named that it ended or that a request held then |
| `authenticator.key_copy_suspected` | `credential-compromise` |
| `person.password_reset` | `credential-change`, `update`, then `session-revoked` for each session named that it ended or that a request held then |
| `person.disabled` | `account-disabled`, then `session-revoked` for each session named that it ended or that a request held then |
| `person.enabled` | `credential-change`, `update`, when another password was set, then `session-revoked` for each session named that it ended, then `account-enabled` |

Those of the stream itself are added: `webhook.created`, `webhook.enabled`,
`webhook.replayed` and `webhook.passed`. `audience` is a text of 1 to 512
printable ASCII characters, without a space. An audience is that of the stream
alone, never that of an API: a receiver that checks the signature, `iss` and
`aud` alone would take a signal for a token of its own. An API takes an access
token only when its `typ` is `at+jwt` and it carries an `exp`. The issuer of the
realm, which its access tokens name, is refused. There is no secret: the keys
the realm publishes check each token.

A stream takes one of the twenty places of the webhooks of the realm, and is
listed, deleted, enabled, replayed and passed as one. Its order, its retries and
what an answer does are those of a webhook: any answer from 200 to 299 takes a
signal, and 202 is the one of RFC 8935. The body of an answer that refuses one
is not read.

The streams and the webhooks of one realm are sent to one call at a time, and
each signal is a call: when one takes 60 ms, some 13 signals a second leave for
the whole realm, half of them to each of two streams. Sign-outs past that rate
wait in order, and `progress` shows how far each stream went.

The signals of an event are sent one by one, in that order, ten at most before
another realm has its turn. `reached_rank` stays before the event until the last
is taken, and each that is taken moves `stepped_at`. One that is refused holds
the rest of its event, and stops the stream after ten attempts in a row. An
enable goes on from it. A replay from before the event says the whole event
again.

A pass lets go of one signal, the one refused as the pass is asked, and the rest
of its event is sent. The request names the rank alone: asked again while a pass
of that rank waits, it answers 204 and changes nothing, even when another signal
of the event is refused by then. The next claim drops a pass whose signal was
taken meanwhile: ask again. Of an event no node reads, it lets go of the whole.
After a replay of an event some signals of which were taken, `failing_rank` is
empty until one is refused again.

A stream a node cannot sign for (no place to sign came, its database does not
answer, the key of the realm does not open) or that asks for a kind of a later
version is given back and tried again at each round without end: it counts as no
failure and does not move, and the journal of the node alone says why, or, while
its tenant signs as much as it may, how many were given back (`signing`).

To sign, a sender waits for a connection to the database, which the requests of
its node take too. While they are all taken, the webhooks of every realm leave
later, the later the more realms have a stream. Where that counts, send no
request to the nodes that relay, and have the others not relay
(`SAFFUI_RELAY=off`).

### What a stream is pushed

A `POST` whose `content-type` is `application/secevent+jwt`, and whose body is
one token. Its header names `RS256`, the key that signed it and the type
`secevent+jwt`. Its claims, for the end of a session:

```json
{
  "iat": 1796117402,
  "iss": "https://id.example.test/realms/acme",
  "aud": "https://signals.example.test",
  "jti": "5b1f6a52-93c1-8e0d-a1f4-0c7d2be99a13",
  "txn": "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69",
  "sub_id": {
    "format": "complex",
    "user": {
      "format": "iss_sub",
      "iss": "https://id.example.test/realms/acme",
      "sub": "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a70"
    },
    "session": { "format": "opaque", "id": "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a71" }
  },
  "events": {
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
      "event_timestamp": 1796117400,
      "initiating_entity": "admin",
      "reason_admin": { "en": "An administrator ended the session." }
    }
  }
}
```

`sub` and the identifier of the session are those a client with a public subject
reads in `sub` and `sid`. `event_timestamp` is when the session ended, and `iat`
when this token was signed: each attempt signs anew. `jti` stays the same from
an attempt to the next and in a replay, and so does all the rest as long as the
public origin of the deployment did not change. `txn` is the event of the audit
chain it says. `initiating_entity` is `admin` or `user` when the end was
asked by an administrator, or by the person from another session, `policy` when
another sign-in, a new factor or a password set by a link ended it, and is left
out otherwise. A session that ends twice in the chain is said ended twice.

The signals of a factor have the person alone as their subject, the `iss_sub`
above. `credential-change` (CAEP) says `change_type`, and `credential-compromise`
(RISC 1.0) that a security key answered as a copy would. Both name the factor in
`credential_type`: `app` for an application of codes, `webauthn` for a security
key and `recovery-code` for a set of recovery codes, two values CAEP does not
list. A receiver that refuses one it does not know stops its stream at the first
key, or the first set. Each draw of recovery codes is a `create`. Codes that go
with the last factor are told by the `revoke` of that factor alone.
`initiating_entity` is `admin` on a `revoke`, which an administrator asks for,
and is left out of the two others. A new password is told alike, by an `update`:
`credential_type` is `password`, and `initiating_entity` is `user` when the
person set it by a link, `admin` when an administrator set it as the account
reopened.

`account-disabled` and `account-enabled` (RISC 1.0) have the person alone as
their subject too, and carry no member.

A stream is pushed its own life too, its subject being its identifier: a
`verification` event of the framework first, without a `state`, which a replay
after its `start_rank` sends again, then a `stream-updated` that says `enabled`
each time it is enabled, replayed or passed.
A receiver that refuses `stream-updated` gets one more each time its stream is
enabled, replayed or passed.

### What the receiver of a stream checks

In this order, before it believes anything of a token:

1. Its signature, under the key of `jwks_uri` that its `kid` names, in RS256 and
   nothing else.
2. `typ` is `secevent+jwt`.
3. `iss` is the issuer of the realm, and `aud` its own audience.
4. `iat` is within five minutes of its own clock.
5. `jti` is none it already took, kept for as long at least: a signal comes at
   least once, and may come again.

A receiver answers 2xx to a signal about a person it does not know, and to an
event it does not use: anything else holds the signals that follow.

### What a stream does not say

- That a session ended with time.
- The sessions an event counts and does not name: past the first hundred that
  one sign-in ended, a webhook reads how many.
- Whether a person takes part (RISC 1.0, section 2.8, the opt-out): saffui asks
  nobody, and says what happens to every person of the realm.
- That a session answers nothing, though it is not ended, since its person set
  a factor up from it, or since its realm asks of every sign-in the second
  factor it did not prove.
- That an offline session ended otherwise than by a change of factor or of
  password, or as an account closed or reopened, or that a grant was taken back.
- That the stream was stopped or deleted: the list does.
- That the realm was disabled: its streams fall silent, while its sessions
  answer nothing.
- What it did not ask for as it was opened: open another one for a kind it
  lacks, or that a later version says.

A signal is a proof that can be handed on: whoever holds one checks it with the
keys of the realm, where the signature of a webhook proves something to the one
that holds its secret alone.

A stream belongs to no client, and says every session of its realm that ends. It
does not suit:

- a client with pairwise subjects, which would not know this `sub`, and would
  learn what its own subject hides;
- one client among others, which would learn the end of sessions that never
  served it;
- a product that is no client of the realm with a public subject: it never saw
  this `sub` nor this session, and matches nothing.

### Where a webhook may lead

A webhook leads to a public address, or to one in a range the operator
opened with `SAFFUI_EGRESS_PERMIT`, and to none in a range closed with
`SAFFUI_EGRESS_REFUSE`. Three cases are left to the operator to close, by
name or with `SAFFUI_EGRESS_REFUSE`, and a back-channel logout address leads
there too. A client that registers itself in a realm open to registration is
posted on the public network alone: the first case is closed to it, the two
others are not.

- the addresses of the nodes themselves, when a range that is opened holds
  them;
- the other names and addresses the deployment answers at, and its other
  nodes;
- a NAT64 prefix of the network of its own, which is not the well-known
  `64:ff9b::/96` and is not declared with `SAFFUI_EGRESS_NAT64`: the address
  it carries is not read out of it, and the prefix is judged as any other
  address.

`SAFFUI_EGRESS_NAT64` declares the prefixes the gateways of the network carry
IPv4 addresses under, separated by commas (`64:ff9b:1::/96`). An address in
one is judged by the IPv4 address it carries, read where RFC 6052 places it
for the length of the prefix, as one in `64:ff9b::/96` is: closed when the
address or the IPv4 address is, public when the IPv4 address is, and opened
only by a range for each. An address in one whose bits 64 to 71 or whose
suffix are not zero is refused. Declared in a block kept for a use, a unique
local one included, a prefix makes public an address whose IPv4 address is:
that is what declaring it asks for.

Declare a prefix with the length the gateway and its DNS64 compose addresses
with: read at another length, an address is judged by another IPv4 address
than the one it reaches. Declare a prefix only when a gateway carries every
address in it: the prefix of a stateless translator also holds the machines
of the network that IPv4 reaches through it (RFC 6052, section 3.3), and a
call to one goes to it directly. Close their IPv4 addresses with
`SAFFUI_EGRESS_REFUSE`: an address in a declared prefix is closed when the
IPv4 address it carries is.

No prefix is discovered, and every node is given the same prefixes, as it is
given the same ranges. A node of an earlier version reads none: it judges an
address in a prefix as any other address, and calls one under a prefix of the
public network whatever IPv4 address it carries. Keep a prefix closed with
`SAFFUI_EGRESS_REFUSE` until every node runs this version with it declared,
and close it again before any node goes back to an earlier version. A node
says at start which prefixes it reads, and refuses to start on one that is
not 32, 40, 48, 56, 64 or 96 bits long, that is outside `2000::/3`,
`fc00::/7` and `64:ff9b:1::/48`, that has bits set past its length, that is
96 bits long with bits 64 to 71 set, that holds or is held by another or
`64:ff9b::/96`, or on more than 16 of them.

A node refuses its origin by its name and its port alone, and itself only at
a public address of its own interface, which a node behind a load balancer
or an address translation does not have.

## The audit chain

A client that holds `audit:read` reads the audit chain of its realm: every
event whole, and its head, signed. Neither call writes an event. An event
says what was done in the realm, whichever capability guards it elsewhere:
when and how a person signed in and which clients they reached, as well as the
settings of the realm, the source of a schema of relations or the conditions
of a policy.

`GET .../audit/events` answers the events that follow the rank `after`, 0
when left out and refused under it, in their order: `max` of them at most,
100 when left out, lowered to 500 past it and one at 0, and about 1 MiB of
them at once, but for a larger one alone. A page shorter than `max` may not be
the last. To read the chain once, go on until an answer is empty, or up to the
`seq` of the head; to follow it, [see below](#following-the-chain).

```json
{ "items": [{ "seq": 1, "hash": "...", "envelope": "{\"id\":\"...\"}" }] }
```

`envelope` is a JSON object given as the very text that was hashed: hash the
bytes of the text once it is decoded, never those of the object written again.
`hash`, in base64url, is the SHA-256 of the previous hash, the rank on 8
bytes, most significant first, then the text of the envelope; the first event
follows 32 zero bytes.

`GET .../audit/head` signs the rank and the hash of the last event each time
it is asked. `head` is a compact JWS that says `iat`, `tenant_id`, `realm_id`,
`seq` and `hash`, and `key` the public key that verifies it. Whoever copies
the events, checks each link and keeps the copy where the owner of the tables
cannot write can tell that the chain was hashed again over what was copied.

To check a head, accept `ES256` and the `typ` `audit-head+jwt` alone: the same
key signs the tokens of the realm. Compute the thumbprint of `key` yourself
(RFC 7638) and check that it is the one you noted and keep out of the
database: the `kid` written in `key` is only what `key` says, and the keys a
realm publishes come from the same database as its chain. `GET .../keys`
(`key:read`) gives this thumbprint as the `kid` of the active `ES256` key: note
it as the realm is opened, for one noted later is trusted as it is found. A key
turned over gives another `kid`: note the one its author was answered, never
one read from the database.

Check that `iat` is recent: whoever answers in place of the node can show an
old head again. Then hash the events yourself, and compare with `hash` at
`seq`. A head whose `seq` is under a rank you held before you asked for it says
that events were taken away. Keep `key` beside `head`: a key that was removed
is no longer published.

`GET .../audit/head?pq=1` may answer a second signature: `pq_head`, the same
claims in `ML-DSA-87`, and `pq_key`, the key that verifies it. Both heads then
say `pq_kid`, the thumbprint of `pq_key` (RFC 9964, 6). An administrator makes
that key, with `{"alg": "ML-DSA-87"}`, on a node that serves
[`double-signed-heads`](features.md) with OpenSSL 3.5 or later, and notes the
`kid` it answers. It signs no token, and the realm does not publish it. With a
key that does not sign, the call is refused. [A copy](audit-export.md) may keep
both signatures, for `saffui chronicle verify` to check each under the key you
name. One begun with a single signature goes on that way.

Check `pq_head` as `head`, in `ML-DSA-87` alone. Compute the thumbprint of
`pq_key` yourself and check that it is the one you noted: `pq_kid` is only what
the heads say. The two hold the same text between their dots: an old `pq_head`
verifies on its own. While the realm has no active key of that algorithm, `head`
comes alone. While it has one, refuse an answer without `pq_head`: a node that
does not serve the capability gives `head` alone. Whoever retires it says so.

Ask for the head first. An empty page says that nothing follows the rank you
gave, not that you hold the whole chain: a database restored to an earlier
state answers the same.

A signed head does not say that the events are true, that none is missing, or
that the chain holds before the last one. A database can show one history,
have it signed, then show another: two heads of one rank with two hashes prove
it, to whoever kept both. Whoever holds the root key, or the private key that
signs, can sign a head at any date.

A copy proves something in the hands of whoever took it. Given by the owner of
the tables, a file that verifies says nothing of what they removed.
[Copies of an audit chain](audit-export.md) says how to keep and verify one.

The node signs no head its last event does not match: one changed, missing,
or followed by another. It answers 409 with `realm.audit_chain_broken`, as it
does for a page that holds an envelope that is not text, and writes an error
that names the realm in its journal.

### Following the chain

Of every event you take, keep the `seq`, the `hash` and the `id` its envelope
holds. Each turn, ask after the rank before your last event, or after 0 while
you hold none: the first event follows 32 zero bytes. The first one answered
must be the one you hold, and each one after it must carry the next rank and
the `hash` it gives with the one before. When yours comes alone, ask once more,
after its own rank: check what comes the same way. An empty answer to that
second call says that nothing follows yours. Until you get one, you have not
caught up: begin the next turn.

When an event does not match, or the first call finds nothing where you hold
one, the chain is not the one you read before. A restoration or a failover does
that, and so does someone who rewrites it. Keep what you took, and ask who runs
the database which it was. Then read back to the last event both chains share,
or to 0: it is your last event now, and you go on from there. An event whose
`id` you have is checked and becomes your last one as any other, and is not
counted twice; when its `hash` is not the one you kept, keep both. A 409 does
not pass with time: ask who runs the database then too.

Space your calls: a turn that finds nothing new takes two. A node takes
[five a second from one address](#how-often-it-may-be-called), three of them at
once with a pool of 20 and one with a pool of 10; and ten a second for one
realm, which all who call its administration share. On a 429 or a 503, wait for
what `Retry-After` says, or a few seconds when there is none. A token lives five
minutes, and each one taken is itself an event of the chain. To be told of
events as they happen, open a [webhook](#webhooks): it does not check the chain.

## The signing keys of a realm

A realm signs with its `active` keys, one of each algorithm at most. A
`retired` key signs nothing more: it is still published, and what it signed
still verifies. `GET /admin/v1/realms/{realm}/keys` lists both and takes
`key:read`; what follows takes `key:write`. An `ML-DSA-87` key, which signs the
head of [the audit chain](#the-audit-chain) a second time, is never published,
active or retired: keep `pq_key` beside `pq_head`.

- `POST .../keys`, with `{"alg": "ES256"}`, rotates: a new key signs at once,
  and the active key of that algorithm, if there is one, is retired.
- `POST .../keys/{kid}/retire` retires a key and makes none in its place. Asked
  again, it answers 204 and writes nothing. The active `ES256` and `RS256` keys
  are refused with 409 and `realm.key_needs_successor`: only a rotation replaces
  them.
- `DELETE .../keys/{kid}` removes a retired key: it is published no more, and
  what it signed no longer verifies. An active key is refused with 409 and
  `realm.key_still_active`: rotate it first, or retire it if its algorithm
  allows.

A client whose identity tokens are signed in an algorithm you retired is granted
nothing with `openid`, its access token included, until you rotate in a key of
it or register the client anew with another. Nor is it posted a logout token for
a session that ends meanwhile: its notice is lost, not kept for later, and the
journal of the node says so.

Rotate a key that leaked, then remove the old one at once: retired, it still
verifies what whoever holds it signs. An application that keeps a copy of the
key set accepts it until it reads the set again: have each one read it. A realm
that holds twenty keys refuses the rotation: remove another retired key first.

## Keys and requests a client publishes

A client that proves itself with a key (`private_key_jwt`) may be given
`jwks_uri` in place of `jwks`: the address it publishes its public keys at.
It names the algorithm of its assertions (`token_endpoint_auth_signing_alg`),
and holds no capability, now or later: whoever serves at the address would
hold them. An application that signs its requests
(`request_object_signing_alg`) may be given `request_uris`: one to ten
addresses of 512 bytes at most, without a fragment, where it publishes
request objects. Each is an `https` URL that leads [where a webhook may
lead](#where-a-webhook-may-lead), and never to the public origin. An
administrator who names them takes `egress:write`; a client that registers
itself names them on a node that judges it by its realm (see [A client that
registers itself](#a-client-that-registers-itself)), with no capability.
Nothing is read when the client is created.

A node reads keys when an assertion or a request object needs them, with no
transaction open: one GET answered 200, `application/json` or
`application/jwk-set+json`, 32 KiB at most, in five seconds, no redirection
followed and nothing decompressed. A set serves five minutes, and is read
again in its last thirty seconds while it serves on; a key it does not hold
has the set read again, once in thirty seconds at most. A private or
symmetric key anywhere refuses the whole set; a key for encryption, or of
another algorithm, is passed over; a key is kept with what its type is
verified by alone, its numbers base64url strings, or the set is refused. An
RSA key that names no algorithm is taken in the first RSA one the client
registered, that of its assertions before that of its requests: a client that
signs them in two RSA algorithms names `alg` on each key. A request names one
of its `request_uris` as it is written, its fragment left out, never a
prefix; the object is read once, `application/oauth-authz-req+jwt` or
`application/jwt`, 16 KiB at most, and judged as one sent by value. Whoever
names an address has its object read: an address serves an object made alike
for every request, never one written for a single sign-in. What fails is told
`invalid_request_uri`, `invalid_request_object` or `invalid_client`, never
why; a node too busy to read or check a document answers 503 or
`temporarily_unavailable`, and a set it read with no room to check is checked
by a later request, never read again for that. The audit chain names the
hosts alone (`jwks_uri_host`, `request_uri_hosts`).

What a client that registered itself publishes is read on the public network
alone, a range the operator opened included, by a reader of its own: eight
reads at once on a node and four of a tenant, its names asked apart from those
of every other client, two of a realm and eight of a tenant unanswered at
once. A read past them answers 503 or `temporarily_unavailable` at once. Its
sets are checked one at a time on the node and one of a realm at a time, apart
from those of every other client: a set of ten RSA keys of 4096 bits keeps one
core some 110 ms, and however many such clients there are, checking their
keys never takes more than two cores of a node, one for the keys they publish
and one for those they send as they register or change their registration.
They take at most 64 places of the sets a node keeps for a realm, 256 for a
tenant and 512 in all, and never put out the set of a client an administrator
made: one of its own goes first, and a set of a client an administrator made
puts out one of theirs before any other. None of it is counted against the
registrations a realm takes in a day. A name nobody answers holds its place
until the resolver of the system gives it up, which the node does not bound:
meanwhile, a client that registered itself may be answered 503, in its realm
once two such names are held there, in any realm of its tenant once eight are,
and in any tenant of the node once sixteen are, never a client an
administrator made.

## Requests a client pushes

A confidential client may push the parameters of an authorization request to
`/realms/{realm}/oauth2/par` (RFC 9126), then send the browser to the
authorization endpoint with its `client_id` and the `request_uri` it was
given. A public client is refused: `none` among the methods the discovery
document names is for the token endpoint alone. A push proves its client as
the token endpoint does, with the same methods and the same answers, an
assertion addressed to the issuer alone. Its form names `client_id`, the
client it proves, whatever the scheme; it is read up to 24 KiB, and names
neither `request_uri` nor a parameter twice.

The answer is 201, with `request_uri` and `expires_in`, 60 seconds, that no
cache keeps. A reference serves its own client alone, never a client made
again under the same identifier. A reference serves at the first arrival of
the browser: reloading that address shows that the request expired. A request
is judged when it is pushed, then judged again when the browser arrives,
against the client as it is then: enabled, its callbacks, its right to a code,
the object it is bound to send and the algorithm of that object. What the
authorization endpoint shows as a page is told at the push in JSON:
`invalid_client` for a client unknown or disabled, `unauthorized_client` for
one with no right to a code, `invalid_request_object` for an object. A push
keeps the values judged, as strings, 16 KiB at most once written, never the
object or the hint it was sent: a longer request is refused `invalid_request`.

A client bound to sign its requests pushes its object alone, in `request`
beside `client_id`: another parameter this endpoint reads is refused
`invalid_request`, one it does not read is left out. A client may be bound to
push (`require_pushed_authorization_requests`): any request it did not push is
refused before anything is fetched for it, whatever the node serves. A client
that registers itself, or a public one, may not be, and neither may any client
on a node that takes no push: there, this endpoint answers 404 with
`platform.route_unknown`, the discovery document leaves
`pushed_authorization_request_endpoint` out, creating such a client is refused
403 with `platform.feature_off`, and a reference another node gave is still
served once (see [the capabilities a node serves](features.md)). A pushed request object and an ID token hint are
verified when the request is pushed: a key or a secret retired within the 60
seconds does not stop that request.

Each confidential client may push 1200 requests per 10 minutes across the
deployment, about 2 a second; one judged then refused counts too. The operator
may raise it with `SAFFUI_PUSHES_PER_CLIENT`. On each node,
`SAFFUI_PUSHES_PER_REALM` (10 a second by default) sets a pace for the pushes
of a realm, and a client has a lower one of its own, raised with it. A push
these bounds refuse answers 503: wait before pushing again. Each sign-in of an
application that pushes takes one push: raise both bounds before binding a
busy one, and limit how often one visitor may start a sign-in.

A push removes up to two expired requests of its realm, passing over those
another request holds: expired requests of a realm that keeps pushing do not
pile up. Retention removes the others. A realm so holds no more requests than
its nodes let through in any 60 seconds, two more for each push under way:
under 2000 for each node at the default pace, and in proportion to that pace.
A transaction held open long in the database keeps what pushes remove
meanwhile: until it ends, each push of the realm reads about one more page for
each request removed since it began. Run long reads, a dump among them,
elsewhere than on the database the nodes serve.

## Back-channel logout

An application that signs people in may be given `backchannel_logout_uri`:
when a browser session it served ends, a node posts it a logout token there,
from server to server (OpenID Connect Back-Channel Logout 1.0). An
administrator who names one takes `egress:write` beside `client:write`, as for
a webhook, since the node will post where it leads, the ranges the operator
opened included. A client that registers itself through the protocol may name
one too, of the public network alone: a name inside, a name of one label, or
an address of a range the operator opened is refused at its registration when
its name says so, which tells it nothing of what is opened, and at each call
whatever it resolves to.

The address is an absolute `https` URL, without a fragment or credentials,
its query kept as it is written. Plain `http` is refused, for a confidential
client too. It leads [where a webhook may lead](#where-a-webhook-may-lead),
and never to the public origin of the deployment. No name is resolved when it
is registered: each address a name resolves to is judged at each call. A
client that registered itself and moves its address to a host that none of
its redirect URIs had, nor the one it was posted on, asks each person for
their consent again, and its consent page names that host; the sessions that
served it before are not told of there.

The address is no secret: whoever holds `client:read` reads it whole, and it
must carry none, in its query or elsewhere. The audit chain names its host
alone (`backchannel_logout_host`), as it does for every destination.

The discovery document of a realm says `backchannel_logout_supported` and
`backchannel_logout_session_supported`, both `true`. A registration is answered
`backchannel_logout_session_required` true, whatever it asked: every token
carries `sid`. A deployment where no node relays (`SAFFUI_RELAY=off` on
each) writes the tokens, or keeps the pairs, and posts none, though its
discovery document says the same: each node says so as it starts.

### What a client receives

A `POST` of `application/x-www-form-urlencoded`, with one parameter,
`logout_token`. The token is a JWT of `typ` `logout+jwt`, not encrypted,
signed by a key of the realm in the algorithm of the identity tokens of the
client. It says:

- `iss`, the issuer of the realm, and `aud`, the client;
- `iat`, and `exp` two minutes later;
- `jti`, its own identifier, the same each time it is posted;
- `sub` and `sid`, those of the identity tokens the session gave the client;
- `events`, whose one member, `http://schemas.openid.net/event/backchannel-logout`,
  is an empty object.

It never says `nonce`. A receiver checks the signature against the key set
of the realm, then `iss`, `aud`, `iat` and `exp` as it checks them in an
identity token, that `events` holds that member, and that there is no
`nonce`; it may compare `sid` and `sub` with those of the identity tokens it
holds. It answers 200, or 204, once it took it.

### How it is posted

A logout token is written with the end of the session, in its transaction:
there is none for a session that did not end. The session ends though a
token of it cannot be signed, sealed or kept within the 16 KiB of a row: the
journal says so, and the event of the end counts the clients left untold
(`backchannel_clients_untold`). A client is told though the person or an
administrator withdrew their consent to it, or it changed its keys or its
redirect URIs since: only a client that registered itself and moved its
address since to another host is not, and it is counted the same way.

One request signs a hundred tokens at most, whatever sessions it ends, those
of clients an administrator made first, then in the order they were served.
Each pair of a session and a client past them is kept, by the statement that
reads them, in the same transaction, and a node signs its token and writes
it after: the event of the end counts them (`backchannel_notices_deferred`).
A pair names the session, the client and the person, never an address nor
what the token says, read when it is signed. A node takes the pairs of a
realm by sets of 25, those of clients an administrator made first, then
those whose session ended first, four sets of a realm a round at most while
each is full, the first waiting for its places a second at most, the next
taking theirs at once or ending the sets of the realm. A round lists a
hundred realms that keep pairs at most: those of tenants with room first,
the first realm of each tenant before the second of any, then by name; it
starts at one drawn at random among those with room.

The room of a tenant is what its catch-up keeps in the outbox at most: a
hundred tokens, twenty-five of them at most for clients that registered
themselves, so that those of clients an administrator made always keep the
rest, as each round reads it. A round reads, as it starts, the tokens the
catch-up wrote for each tenant that are still in the outbox, whichever realm
or node wrote them, those of clients that registered themselves to their
twenty-five alone, and writes a set only while a whole one fits; a tenant
without room is held back, none of its realms resolved nor given a unit. A
token counts until it leaves the outbox, taken, refused, given up, or
removed once no call would end before it expires: one that waits for another
attempt still counts, and a token stays there about three minutes at most.
The tokens a request writes, and those of other tenants, count for none of
it. Past its room, the pairs of a tenant wait unsigned, where they live ten
minutes, rather than signed in the outbox, where a token lives two.

Of that room, a client of a realm holds twenty-five tokens at most, five if
it registered itself, counted as the room is, whichever node wrote them; a
client of the same identifier in another realm counts apart. A set takes no
more pairs of a client than keep it within its bound, and none of a client
at its bound: those wait, and the set takes the pairs of the other clients
of the realm, in the same order. A set that left pairs to the bound of their
client is followed by the next in the round, as a full one is.

The room and the bound of a client are rules of each round, read as it
starts: two nodes whose rounds cross may each write the room of a tenant, or
the bound of a client, and a node of the version before writes outside of
them for as long as it runs. A round that wrote tokens wakes the senders of
its node whose last pass found nothing due; one whose node could not call
rests whole. A node follows at once a round that left a full set behind with
room for another, rests 200 ms after one that wrote, removed or put off
pairs, a second after one that only held tenants back, of which the journal
says nothing, and longer otherwise.

A slow, silent or failing client holds its bound of the room until its
tokens leave; several of a tenant hold the whole of it, and slow its
catch-up, which may then last as long as its pairs live, ten minutes, rather
than let the tokens it signed expire. The pairs of the other clients of a
realm are written past one at its bound, and posted within seconds when the
fourth sender serves them; a slow client behind a silent one reaches its
bound in turn, and is passed over too. A client passed over long enough has
its pairs removed untold, ten minutes after they were kept. An application
alone with many pairs has them written a bound at a time, as its tokens
leave the outbox, more slowly than the room would let: toward a slow one,
more of its pairs reach their ten minutes untold. A realm whose pairs left
are all of clients passed over still opens a unit of work at each round,
which takes none of them. The senders of a node are shared, each realm
having its part: a tenant some of whose clients
are silent still loses tokens of its slow clients, several tenants behind
toward slow clients lose a part of the tokens they sign, and a tenant that
comes may wait for a call in progress to a silent client of another. A round
lists its realms over the one link to the database that the senders of its
node share: they wait while it reads. How soon a pair is told depends on how
many its realm keeps before it; past the first hundred realms a round lists,
a realm is not served while those before it keep pairs. A realm is signed by
one node at a time: another that comes meanwhile waits for it, then finds
nothing to take until its next round. A pair kept behind more than the node
signs in ten minutes is removed untold. The tokens a request writes wait in
the same outbox: under a flood of endings, those the senders do not post in
the two minutes a token lives expire there, untold.

A pair is removed untold, ten minutes after it was kept, or when its client
is gone, disabled, without an address, or registered itself and moved its
address since the session ended: the journal of the node counts those. A pair
goes untold, and is counted nowhere, when retention removes its session, its
person or its realm first, a session it is kept for expiring within the ten
minutes; and the pairs of a realm disabled or renamed meanwhile are told only
once it is enabled again, under its new name, or not at all.

A request that tells two clients at most in all, whatever their algorithms,
signs their tokens on its own thread. One that tells more waits for no place
to sign: it takes one of its tenant and one of the node at once, and signs
every token of every algorithm on them, or, with none free, signs none and
keeps every pair for a node, as past the hundred. Its sessions end all the
same: a request never answers busy for want of a place. A node signs as
many sets at once as it has cores but one, no more than a quarter of its
connections to the database, and two at least; a tenant half of them, one
at least. A set of the pairs kept waits for a place of its tenant, then one
of the node, in the order asked, a second at most for both: before any
request that asks after it, of its tenant for the first, of any tenant for
the second, which keeps its pairs meanwhile. Past the second, the realms of
the tenant wait for the next round when its place did not come, and the
round ends when the place of the node did not. A set of the pairs kept is
signed on its places whatever its size. What a signal stream is pushed is signed
on the same places, and waits for them as a set does: a request that finds none
free meanwhile keeps its pairs.

A node posts a token within seconds of its writing, while it is not behind:
its senders rest three to five seconds between two passes, less, after a
pass that found nothing due, once a round of the node wrote tokens. Two of
the four take the tokens of clients an administrator made before those of
clients that registered themselves; the third takes the token due longest,
whoever its client; the fourth takes those of clients an administrator made
alone: of the clients it heard answer within a second first, then of those
it never heard, never of one it heard answer late. A client that registered
itself never holds that sender. One an administrator made holds it for its
call, until it is heard late; a node keeps the pace of a thousand clients,
and calls one it forgot as one never heard. A call is given ten seconds in
all, its resolution included, on places to resolve names of its own, on each
lane: one for each sender of the lane, and the eight a tenant may hold; on
the lane of the three senders, the clients that registered themselves have
as many places of their own, apart from those of the other clients. On each
of its lanes, and apart for those clients, a node asks the names of a tenant
eight at a time, and those of a realm three at a time, two on the quick lane,
each from the moment it is
asked until it is answered: while as many are unanswered, the other tokens
of that realm or tenant wait, of the same sort of client alone. No
redirection is followed.

What delays a token, in words:

- an application an administrator made that stopped answering takes the two
  senders that serve such applications first; the clients that registered
  themselves are told by the third, in the order they were written, and fall
  behind when that application is written tokens faster than one sender
  calls it;
- among the clients that registered themselves in a realm open to
  registration, the most numerous delay the others: a node posts the token
  of one that answers once the many before it were tried;
- names that are never answered hold three places of their realm at most,
  two on the quick lane, and eight of their tenant, on each of its lanes and
  for each sort of client, for as long as the resolver of the node does, and
  delay the other clients of that realm or tenant of the same sort;
- the names of two tenants that are never answered can take every place a
  lane has for one sort of client, and delay every other token of that sort:
  eight and three on the lane of the three senders, for the clients an
  administrator made as for those that registered themselves in realms open
  to registration, and eight and one on the quick one;
- while the places of the clients that registered themselves are all taken,
  the third sender rests a few seconds at the first of their tokens it takes;
- a claim reads past the tokens it does not take: under a backlog of
  tokens that wait, of a realm or a tenant whose names are asked already,
  each claim costs the database more.

What comes of a call:

- A 2xx answer ends it.
- A redirection or any other 4xx ends it too: it is not posted again.
- A 5xx, a call that fails or is not answered in time is tried again after
  5, 15, then 45 seconds, only while a call still ends before the token
  expires.

Nothing is posted once the token expired, as far as the clocks of the nodes
and of the database agree: each node keeps its clock on time (NTP), and a
call starts only while it ends before `exp` by the clock of the node that
makes it. A token already written goes to the address it was written for,
though the client is disabled, deleted or moved in the two minutes it lives.

A node that dies during a call, an answer that comes after the call gave up,
or a node that loses the database between an answer and its settlement may
lead to a second post of the same token: a receiver takes one `jti` twice as
it takes it once. The journal of the node says what came of each, by its
realm, its client and its row, never its address nor its token.

### Which endings tell

A sign-out, a sign-out confirmed on the page of the realm, the setting up of
a second factor, which ends the sessions the password alone, or a link alone,
opened, the removal of a second factor by an administrator, which ends every
session it proved and, with the last one, every session a recovery code, the
password alone or a link alone opened, the voiding of recovery codes by an
administrator, which ends every session one of them opened, a new password set
from a mailed link, the closing of an account and its reopening, which end every
session, and a sign-in past the most browser sessions a
realm keeps open for a person, fifty, and those another request holds at that
instant, which ends the oldest of the others. The event `session.ended` says
how many tokens were written (`backchannel_notices_queued`), kept to be
signed after, and left untold, and by the same rules `authenticator.enrolled`,
`authenticator.removed`, `person.password_reset`, `person.disabled` and
`person.enabled` the same of the sessions they ended, which they count
(`sessions_ended`) and name (`ended_session_ids`).
An end asked from another session of the person, or by an administrator,
tells too. Its event
`session.ended` is written as the end is accepted, before its clients are
told: it names who asked (`actor`), and says nothing of the clients. A sign-in
signs nothing: every pair of the sessions it ends is kept for a node to sign,
and `session.opened` counts those sessions
(`ended_sessions`), names a hundred of them at most (`ended_session_ids`),
and counts the pairs. All of these but a sign-out, whose event counts them
(`refresh_tokens_revoked`), revoke the refresh tokens of the sessions they end
after their event, and answer then.
Of two sign-ins of a person at once, the second is told at once that the
node is busy (503). A session held at the instant of a sign-in is ended by
the next. The first sign-in, after an upgrade, of a person who holds more
than fifty ends all the others in one transaction.

Whoever holds the password of a person ends their sessions at will, by
signing in, the session in use elsewhere included, and during the setting up
of their factor too. A sign-out waits for nothing on the session it ends: one while
another ending of it, or an answer to it, is written is told at once that
the node is busy (503), ending nothing; a token of the session written
meanwhile, a rotation or the exchange of a code, holds nothing. Whoever holds
the cookie of a session can so keep it from being signed out for as long as
they repeat requests with it, twelve hours at most. The setting up of a
factor waits for no session either: one another request holds at that
instant is passed over, counted and named in its event (`sessions_held`,
`held_session_ids`), and its refresh tokens are refused from the commit of
the setting up on. No answer is decided for it once the setting up commits;
one decided before, on a session that existed, is completed. Once the request
that held it is done it ends, in a
transaction of its own, and every pair of it and a client is kept for a node
to tell, before the setting up answers. A call cut meanwhile does not stop
it. Should that end fail, the session still answers nothing while the person
keeps a factor, and the journal of the node says so unless the node stops
first. The clients of a browser session are told when a later sign-in of the
person ends it; should the person not sign in again before it expires, the
clients are not told. An offline one, which has no client to tell, ends at the
latest with the last factor of the person, or expires. A session
another request ended meanwhile is told by that request alone.

A sign-in and the setting up of a factor of the same person are ordered by a
lock of the person: a sign-in the password or a link alone proves either reads
the factor, and opens no session, or opens one the setting up then ends. The
first is told `auth.second_factor_now_required`, and the page of the realm
asks for the password again, then the factor. While the setting up holds
the person, a sign-in is told at once that the node is busy (503).

The removal of a factor takes one kind away, the authenticator application of
the person or all their security keys, and leaves the other:
`authenticator.removed` names what they still hold in `factors_left`, `totp`
or `security_key`.

A session answers only while its person holds each factor that proved it, set
up no later than the session was opened. Once one of them is taken away, no
answer is decided for the session from then on: they are sent to sign in, and
its refresh tokens are refused. An answer decided before is completed, and may
still give a code or a token. An access token of the session is told inactive
at introspection and refused at userinfo; a server that checks its signature
alone takes it until it expires, five minutes at most. A set of recovery codes
counts there as held since it was first drawn, until it is voided or goes with
the last factor of the person.

The sessions the factor proved end with the removal, offline ones included,
and the clients of the browser ones are told. One another request holds at
that instant is passed over, counted and named in the event (`sessions_held`,
`held_session_ids`): it ends once that request is done, before the removal
answers, and its clients are told then. A call cut meanwhile does not stop it.
The refresh tokens of all of them are revoked next, and the removal answers
then. Should an end fail, the session still answers nothing, the journal of the
node says so unless the node stops first, and the clients of a browser session
are told when a later sign-in of the person ends it; should the person not sign
in again before it expires, the clients are not told.

The removal of the last factor of a person ends every session the password or
a link alone opened, still active: among them the session that set the factor
up, which the setting up kept, one the setting up found held and failed to end,
and an offline one a code opened as the factor was set up. It waits for each
another request holds, an ending in flight included, the browser ones first,
then in the order of their identifiers, so that none answers once they hold no
factor. It takes the person first, then each lock it needs on the rows of the
factor, the recovery codes and the counters of the codes of the person, each
session the password or a link
alone opened and, last, the head of the audit chain, one after the other,
and waits for each at most the time a request waits for a lock: past it for any
one, the removal is refused, busy (503), and takes nothing away. Once it holds
the person, a sign-in of theirs is told at once that the node is busy (503). A
setting up only begun is no factor: the removal of the application of a person
who was shown a secret and confirmed none answers 404.

A setting up belongs to the session that began it: no other session of the
person replaces, spends or confirms the secret it was shown or the challenge
its key answers. The secret is confirmed by that session alone, while it is
active, and goes with the row of the session; the challenge goes five
minutes after it was made.

These are never told:

- a session that expires;
- the end of an offline grant (`offline_access`), which outlives the sign-out
  of the browser that opened it: its identity tokens carry the `sid` of its
  own session, never told either. A person keeps ten at most with one client,
  and a hundred in all: one more ends the oldest with that client past ten, the
  oldest of all past a hundred. Its refresh tokens are refused, and
  `token.issued` names it (`offline_sessions_ended`);
- a new sign-in in the same browser, which leaves the session before it
  standing, until a sign-in of the person finds forty-nine of their sessions
  open that were opened after it.

An application with no server of its own, a native one, cannot be told: it
has no address a node can reach.

### The sessions of a person

A person who is signed in sees their browser sessions on the page
`/realms/{realm}/account/sessions`: when each was opened and until when it
lasts, how it was proven, up to three of the clients it served, the first by
their identifier, how many it served, "100 or more" past a hundred, and
which one is in use. One that ended, expired or was asked to end is not
shown. One that answers no client is, for them to end it: one the password or a
link alone opened while they hold a second factor, the one they set it up in
among them, one a factor they no longer hold proved, one the realm holds to
setting a second factor up (see [Sign-in policy](#sign-in-policy)), or one a
link opened before the realm closed (see
[Sign-in by a link](#sign-in-by-a-link)). None of these reaches the page.

Ending another session asks for the password again. A wrong password is
refused as at a sign-in, and counted with the attempts on their name; a form
sent without one is shown again and counts nothing. The session in use is
not ended there: signing out ends it.

Ending a session from another session, or as an administrator, takes effect
once the end is accepted: no answer is decided for the session from then on,
its refresh tokens are refused, and the event `session.ended` is written,
naming who asked (`actor`). The tokens are revoked just after. An answer
decided before is completed, and may still give a code or a token. An access
token of the session is told
inactive at introspection and refused at userinfo; a server that checks its
signature alone takes it until it expires, five minutes at most. The session
then ends, and its clients with a back-channel address are told; one without,
even with a front-channel address, is not: its own session goes on. Should
that end fail, the session still answers nothing, the journal of the node
says so unless the node stops first, and its clients are told when a later
sign-in of the person ends it; should they not sign in again before it
expires, they are not told.

An end does not change the password: whoever can sign in as the person opens
another session. Nor does it end an offline session a client obtained while
the session was in use: withdrawing the consent of that client does. End the
sessions first, then withdraw the consents, for an open session can consent
again.

Taking a factor away withdraws no consent. `granted_at` says when each was
last given: once the factor is gone, withdraw those given since it was lost
that the person does not recognize. A withdrawal takes back every scope of that
consent, those given earlier included.

An administrator lists the browser sessions of a person still open with
`user:read`, at `GET /admin/v1/realms/{realm}/users/{person}/sessions`,
without their clients, and ends one with `user:write`, at
`DELETE .../sessions/{session}`. The list holds what the page of the person
shows, those that answer no client among them. A session that is unknown, of
another person, ended, expired or already asked to end is told
`auth.session_not_found` (404); a person who is unknown is told
`user.not_found` at the list.

### Recovery codes

A person who set up an authenticator application or a security key draws
recovery codes on the page `/realms/{realm}/account/recovery-codes`, from a
session that proved two factors, giving their password again: a wrong one is
refused as at a sign-in. Ten codes are drawn at once and shown once; drawing
again voids every code drawn before. A page sent again, or a draw from another
page meanwhile, draws nothing. The pages `/realms/{realm}/account/authenticator`
and `/realms/{realm}/account/security-key` tell them when each factor was set up.

At sign-in, after the password, a code answers the second step once, as a code
of the application or a key would. The session it opens is proven by `pwd` and
`recovery_code`, reaches level `2`, and its tokens carry `amr`
`["pwd", "otp", "mfa"]`. A session a code opened can set up a security key, or
an authenticator application when the person holds none, and draw a new set,
which voids the codes left.

A recovery code is counted with the codes of the application: ten wrong in a row
suspend both until an administrator resumes them or takes the application away,
or an authenticator application is set up. A right code, a key and a new draw do
not resume them.

No administration route gives the codes; whoever reads the events of the realm
can count the draws and the sign-ins by a code. The person sees on their page how
many are left. With `user:write`, an administrator voids them at
`DELETE /admin/v1/realms/{realm}/users/{person}/recovery-codes`, even once all
are spent. A person who holds no set is told `user.recovery_codes_not_found`
(404). Once the codes are voided, or go with the last factor they stand beside,
no session a recovery code opened answers any more, offline ones included, and
its refresh tokens are refused; [Which endings tell](#which-endings-tell) says
what an answer decided before and an access token already given may still do.
Codes drawn later do not make such a session answer again. Spending the last
code or drawing a new set stops no session.

Voiding the codes takes nothing else back: a security key or an application set
up from such a session, and the consents given in it, stay until they are taken
away in turn. The person [is told by mail](security-notices.md) when codes are
drawn, used or voided. `authenticator.enrolled` and `authenticator.removed` of
kind `recovery_codes`, and `session.opened` with its methods, tell a webhook.

## Closing an account

`POST /admin/v1/realms/{realm}/users/{person}/disable` closes the account of a
person. It takes `user:write` and answers 204. From then on the person signs in
by nothing, no link is mailed to them for a request made after, every session of
theirs ends, offline ones included, and the nodes refuse the tokens these gave.
An answer decided before is completed. A service that checks only the signature
of an access token takes one until it expires, five minutes at most. An
application keeps its own session when it has no back-channel address, or when
the session it was opened from had expired: end it there. The person is not told
by mail. The answer comes once the refresh tokens of the sessions are revoked,
and a call cut meanwhile does not stop it.

`person.disabled` says who asked (`actor`) and whether the account was open
(`was_open`), and names each session ended (`ended_session_ids`) and each one a
request held (`held_session_ids`), which answers nothing and ends just after.
The account keeps its username, its address, its password, its second factors,
its consents, its roles, its groups, its relations and its attributes, and
counts against the quota of the realm.

`POST /admin/v1/realms/{realm}/users/{person}/enable`, with the body `{}`,
reopens it. It takes `user:write` and answers 204. It first ends what remained
of the sessions. When a request holds one for more than five seconds, it answers
503 and the account stays closed: ask again. The person signs in with the
password and the second factors they had. A password tried meanwhile counts as a
wrong one, even the right one: the name, or a browser, may still be
[locked](password-reset.md#what-it-leaves). A link mailed before works again if
it has not expired: one that sets a password even if it was tried meanwhile, one
that signs in only if it was not.

With `{"password": "..."}` it also sets another password, by the rules of a new
person. No link mailed before works then, nor a sign-in begun with the password
they had. This takes `password:write` too, which only the operator gives:

```
saffui operator grant --realm acme --client support --capability password:write
```

Whoever drives such a client, or made it and saw its secret, can enter every
account of its realm: give it to a client that does nothing else. The person is
told by mail when their address is verified and the node sends mail, and
`notice_queued` says so. An open account is refused (409,
`user.already_enabled`). For one closed because someone else used it, follow
[these steps](#an-account-someone-else-used).

Ask to close a closed account when you want it closed too: this ends what
remained and writes `person.disabled` in your name. To reopen an open one
answers 204 and writes nothing. After a 503, ask again.

### An account someone else used

Take these steps in this order. They take `audit:read`, `user:read`,
`user:write` and `password:write`, and `client:write` to turn a client off.

1. [Close](#closing-an-account) the account, even when it is closed already.
   When an application keeps a session of its own, end it in that application.
2. Read in [the audit chain](#the-audit-chain) what clients did to the person:
   the events whose `actor` has a `client_id`, and that name the person by
   `person_id`, in `holder` for a role, or in `subject` or `object` for a
   relation. For each one that nobody you know asked for,
   [turn off](#turning-a-client-off) that client, even one of yours, then close
   the account again. Leave the other events to the next steps.
3. Make sure that whoever asks for the account is the person. Ask for something
   that whoever used it cannot have: not its mailbox, not its telephone number,
   not what the account shows. Until you are sure, stop here: leave it closed.
4. Take away its authenticator application, its security keys and its recovery
   codes, those the person set up included: `DELETE` on
   `/admin/v1/realms/{realm}/users/{person}/authenticator`, `.../security-keys`
   and `.../recovery-codes`. A 404 says that there is none.
5. Show the person the consents of the account (`GET .../consents`). Withdraw
   each one they do not recognize (`DELETE .../consents/{client_id}`).
6. Read with the person the address of the account: `email` in
   `GET /admin/v1/realms/{realm}/users`. Note `email_verified` for step 8.
   - If it is not theirs alone, or its mailbox is lost, leave the account closed
     and stop here. Make them another one, with another username and another
     address: no route changes the address of a person.
   - If someone else may read its mailbox, on a lost or stolen device too, wait
     until the person alone reads it. A `person.password_reset`, or a
     `session.opened` whose `methods` is `["email"]`, that the person did not do
     says that someone else reads it.
7. [Reopen](#closing-an-account) the account with another password, drawn at
   random: `{"password": "..."}`. Give it to the person neither by mail, nor
   through their telephone number, nor on a device that was lost or stolen. A
   409 says that the account is open already: start again at step 1.
8. Have the person do this at once, in one browser, on a device that they alone
   hold:
   - sign in to an application of the realm;
   - set a second factor up, at `/realms/{realm}/account/authenticator` or
     `/realms/{realm}/account/security-key`;
   - sign out of that application, then sign in to it again, with that factor;
   - choose a password, where the account has an address and the realm
     [mails a link](password-reset.md) to it. If `email_verified` was false,
     prove that address first, at `/realms/{realm}/account/email`. Elsewhere no
     page changes the password: whoever gave it to them knows it.

Then read the chain again, from the last time you closed the account. Start
again at step 1 when it shows one of these:

- a sign-in (`session.opened`) that the person did not do;
- a change that nobody asked for;
- a `person.enabled` that is not yours, or without `"password_replaced": true`.

The roles, groups, relations and attributes of the person stay as they are: put
right what step 2 showed. What was done in each application stays too.

`POST .../users/{username}/unlock` gives back a name that too many wrong
passwords locked, and `DELETE .../code-attempts` gives back suspended codes. The
first leaves locked a browser that signed in before,
[up to a day](password-reset.md#what-it-leaves), and an address for ten minutes
at most: the person signs in from another browser, or waits.

## Pairwise subjects

An application that signs people in is made with `subject_type` `public`,
the default, or `pairwise` (OpenID Connect Core 1.0, section 8), and keeps it:
a change that names another is refused. A pairwise client is told of a
person a `sub` of its sector alone, a UUID of version 8 that the clients of
one sector share and no other sector can tie to it, and of each session a
`sid` of its own, drawn at random the first time the session serves it. Its
identity and access tokens, userinfo, introspection, the frames and the
logout tokens of the end of a session all say the same two. The property
`Id` of a mapper writes that `sub`, and so does `subject.id` at the point of
decision; relations still name the person. Where a request or a token names
the person again, a pairwise client costs one more read of the database: an
authorization request with `id_token_hint` or `claims.sub`, whether its
answer signs or not, the introspection of a refresh token, and a logout with
a hint. A sign-in that completes a request naming the person reads the
client, and for a pairwise client its secret too.

Its sector is the one host of its redirect URIs, in any case, port or final
dot; or the host of its `sector_identifier_uri`, an `https` document read once
when it is made, that lists each of its redirect URIs as written, and its
`backchannel_logout_uri` when that is on another host. Several hosts without a
document, an address, a name of this machine and the host of the deployment
are refused. A sector is a host: whoever publishes a document on it shares its
subjects. An administrator who names a document takes `egress:write`; a client
that registers itself must name one, read on the public network alone, and its
redirect URIs are names: an address or a name of this machine is refused,
naming `redirect_uris`, since whatever listens there would be told the
subjects of the sector that lists it. Each read a registration asks is counted
against the registrations the realm takes in a day, refused or not; one an
administrator asks is not. A node reads one sector document of a tenant at a
time, and four in all: one too busy answers 503 or `temporarily_unavailable`,
for as long as five seconds while an unknown caller's read holds the place.
The back-channel address of a pairwise client is on a host of its redirect
URIs, or listed in its document. A change through the protocol keeps its type
and its document when it names neither, and changes neither its redirect URIs
nor a back-channel address off their hosts. The audit chain names
`subject_type`, `sector` and `sector_identifier_host`, never the document
itself, and never a pairwise `sub` or `sid`.

No node lets a pairwise client be made until it is opened with
`SAFFUI_PAIRWISE_SUBJECTS=open`, the same on each node; closed, the default,
a creation is refused naming `subject_type`, and the discovery document says
`subject_types_supported` `["public"]` alone. Open it only once no process of
an earlier version runs, a rolling or blue-green deployment included: such a
process tells a pairwise client the person. There is no going back once a
pairwise client is made: closing again refuses new ones, and serves those
made as they were made, never as public.

Each subject is computed from a secret of the realm, drawn when its first
pairwise client is made, sealed under the data key of the realm, and never
replaced, since every subject would change with it: a rotation of that data
key must seal it again. A copy of the database alone computes no subject, but
it ties to its person each `sid` a client was told while the session lives,
and each subject a request names, by a hint or by `claims`, while the request,
its code or its refresh tokens live: with what a client was told, it names the
people behind them. A secret opened by a node taken over cannot be replaced. A
subject that cannot be computed refuses the token, and never falls back to the
person. Pairwise hides the identifier alone: `email`, `profile` and the
username still tie two clients that are granted them, and `auth_time`, the
instant of logout tokens and frames loaded at one instant can tie two
sessions.

## A client that registers itself

A realm open to registration lets a client register itself
(`/realms/{realm}/oauth2/register`, RFC 7591) and manage itself with the
token it is handed (RFC 7592). Two settings of the realm say how far it goes,
next to its other settings of registration:

- `registrable_response_types`: which of the six response types it may be
  handed, `code` among them and each named once; `["code"]` by default. A
  client handed more names its grants: `authorization_code` for a type with
  `code`, `implicit` for a type with `id_token` or `token`, both for a hybrid,
  `refresh_token` only beside a code, and none other. Each type with `token`
  puts an access token in an address the browser holds (RFC 9700, section
  2.1.2): a realm opens them for clients it cannot otherwise serve. A client
  that sends people back to this machine (`localhost` or a loopback address)
  is handed `code` alone. A name counts as this machine only under
  `localhost`: what another name resolves to is never asked.
- `registered_clients_pkce`: `always`, the default, binds each code of such a
  client to a challenge; `public_clients` lets off a client that keeps a
  secret and sends nobody back to this machine. A client that proves nothing
  is bound whatever the realm says. The audit chain says each client let off
  (`require_pkce`).

A setting is read when a client is made or changed, and again in the unit of
work that writes it: a realm that names fewer types, or binds every code
again, changes no client already made. A client that proves itself with a key
may also name `jwks_uri`, read as said in [Keys and requests a client
publishes](#keys-and-requests-a-client-publishes), and is given `RS256` when
it names no algorithm and the node signs it; `request_uris` are kept without
their fragment, named twice they are refused, and dropped when no algorithm
of its requests is named. Keys, `jwks` or `jwks_uri`, of a client that does
not prove itself with a key are dropped before they are read.
`initiate_login_uri` (OpenID Connect Core 1.0, section 4), for a client that
signs people in, is an `https` URL of 2000 bytes at most without a fragment:
kept and said back, never called. An administrator may name it too.

A change through the protocol is judged on the row it writes, under its lock:
the response types are kept when it names none and refused when it names
another set, its grants are judged against the types kept, and what it may
change and leaves out is taken off. The person's consent is asked again when
`jwks_uri` changes, or keys move between `jwks` and `jwks_uri`; a rotation at
the same address asks nothing.

No node judges such a client by its realm until it is opened with
`SAFFUI_REGISTRATION_PARITY=open`, the same on each node; closed, the
default, a client that registers itself is handed `code` and bound to a
challenge whatever its realm says, and `request_uris`,
`request_object_signing_alg` and the `jwks_uri` of a client that proves
itself with a key are refused by name. Open it only once no process of an
earlier version runs, a rolling or blue-green deployment included: such a
process lets a client handed more than a code, or let off its challenge, add
an address of this machine, and reads what a client that registered itself
publishes with the reader of every other client. Closing again serves the
clients made as they were made, binds each one it changes to a challenge,
and refuses a change that names what a closed node refuses.

## Turning a client off

`POST /admin/v1/realms/{realm}/clients/{client_id}/disable` turns a client
off. It takes `client:write` and every capability the client holds. From then
on the client proves itself nowhere, a node refuses the tokens it holds, and
no change is made in its name. A service that checks only the signature of an
access token takes one until it expires, five minutes at most.

The answer names the webhooks and signal streams the client made (`webhooks`),
stopped ones included: the others are sent to until each is deleted. It names
its initial access tokens with a use left (`initial_access_tokens`), which still
let clients register. Delete the ones you do not want: the first take a client
that holds `egress:write`, the second one that holds `realm:write`. Ask again,
and the answer says how things stand now. A 503, or a command that ends with 1,
may come once it is done: ask again then too.

It names nothing else the client made. When what proves a client may have
leaked, turn that client off, and each other one its owner gave the same key.
One whose keys are read at a `jwks_uri` would not come back: while its owner
holds that address, leave it on and have them take the key away from there. Five
minutes later that key proves nothing.

Then look in [the audit chain](#the-audit-chain) for what each of them did since
the leak as `actor`, and for what each client named here did in turn. Start with
the clients that hold a capability: the operator's command, below, names those
that are on. Turn off at once each one you do not know, then each client that
any of these made (`client.created`) if it names an address you do not know, or
proves itself with a key and has no `jwks_uri`: `GET .../clients/{client_id}`
shows both. Give a new secret to each other one that has a secret, and to each
client they gave another (`client.secret_rotated`), but turn off one that holds
capabilities. End each client registered with one of their initial access
tokens, the `actor` of its `client.registered` (`client.initial_token_created`
says who made it), or while they let anyone register. The people, groups, roles,
relations, mappers, policies and settings they changed stay, and the chain names
them: put them right.

An account they made, reopened with a password (`"password_replaced": true`),
gave tries back to (`person.unlocked`, `authenticator.codes_resumed`) or took a
second factor from is one [someone else used](#an-account-someone-else-used),
unless somebody you know did it through them. For each other account they closed
or reopened, read the first `person.disabled` or `person.enabled` of the account
since the leak, whoever asked for it. [Reopen](#closing-an-account) it if
`was_open` is true there, unless another client or somebody you know had it
closed since the leak. Otherwise leave it closed, or close it again.

Last, have the operator turn on again, as below, each client that is off and
that you keep. One that signs with a key is given keys its owner just made.

A client does not turn itself off (409, `client.is_caller`), and one that
registered itself is ended with its registration (409,
`client.registered_itself`). An application keeps the sessions it opened on
its own side, and is told of no sign-out while it is off. A client that is off
still counts against the quota of its realm.

The operator does the same from a machine that reaches the database, whatever
the client holds and past the paces of the nodes, waiting a minute at most for
the requests that hold its row, and takes capabilities back from any client, the
last one too:

```
saffui operator disable-client --realm acme --client billing
saffui operator revoke --realm acme --client billing --capability user:write
```

Both name the webhooks and the initial access tokens that remain. A client left
with no capability still gets tokens, and every route of this page answers it
403. `disable-client` also names each other client of the realm that is on and
holds a capability, with what it holds (`other_client`).

Keep one client that holds every capability but `password:write`, and use it for
nothing else: a client that lacks one of them cannot turn it off. The operator
turns off one that holds `password:write`. When one you use lacks a
capability, `saffui operator grant` gives it. When you can use none that the
command names, have the operator turn them off until it names none, turn on the
one whose proof leaked, then delete what is left and read the chain with it.

Only the operator turns a client on again, once it has been off for a quarter of
an hour:

```
saffui operator enable-client --realm acme --client billing
```

One that keeps a secret is given a new one, shown once. One that signs with a
key is given the public keys of the file `--jwks`, none of which it ever had;
the command and `client.enabled` name each by its thumbprint (RFC 7638). One
that proves nothing comes back as it was. One whose keys are read at `jwks_uri`,
one that registered itself, and one that would have replaced over a hundred keys
do not come back: make another. If a client is on and its secret was not shown,
give it another by `POST .../clients/{client_id}/secret`, or turn it off and on.

Its refresh tokens are revoked and the offline sessions they lived in end. Its
webhooks and its initial access tokens are as you left them. The more it holds,
and the more tokens the database keeps, the longer the command takes: about half
a minute for 200 000 grants, longer on a busy database. Until it ends, whoever
signs out of a session it was used in, or withdraws a consent to it, may be
answered 503: nothing is done, and they can try again. Run it at a quiet hour.

## Sign-in policy

Read what a realm asks of every sign-in with
`GET /admin/v1/realms/{realm}/settings/sign-in` and `realm:read`. Replace it
with `PUT` on the same path and `realm:write`, both fields sent:

- `second_factor`: `optional`, the default, or `required`.
- `max_authentication_age`: how old, in seconds, a sign-in may be for its
  session to answer an authorization request without a new sign-in, from
  300 to 43200, or null for no bound, the default.

A body that leaves out either field, or names another, or gives a value of
another type, or a number below 0 or above 4294967295, is refused with 400
`platform.request_invalid`, and a `second_factor` or a count of seconds
outside these with 400 `realm.settings_invalid`: nothing is written. The
response is the policy written, with `accepts_requirements`.

Where a realm requires a second factor, a session answers a client only
when its sign-in proved something the person holds, a code of their
authenticator application, a security key or a recovery code, beside their
password. A session opened by the password alone, or a link alone, gives no
code and no token, and the tokens it gave are no longer served: refresh and
userinfo refuse them, and introspection says they are not active. A person who
holds no factor and gives the right password is sent to set one up: that
session serves the pages that set up a factor and the sign-out, nothing else,
and the request waits until it expires. Once a factor is set up, the person
signs in again with it.

The age bound is judged when a session is reused for a new request, with
the `max_age` the client asks for, whichever is shorter, and again when a
consent is answered. Past it, a new request asks the person to sign in again,
or tells the client `login_required` under `prompt=none`. A consent answered
past it gives no code: the person is told to start again from the
application, and the client is told nothing.

A change applies from its commit to every session, those already open
included. The audit chain records it as `realm.settings_changed`, with
`part` set to `sign_in`.

Limits:

- A self-contained access token already issued stays valid until it expires at a resource server that does not introspect it.
- A request that read its session before a change of the policy may still answer after it, once: with a code, or with the tokens of an exchange, a refresh, or the implicit and hybrid flows.
- While a person holds no factor, their password alone lets them set one up. Removing the last factor of a person opens the setup again to whoever still knows their password, and sign-in by link again to whoever reads their mail.
- Lifting the requirement lets the sessions it had stopped answer again, with the tokens they were given.
- The age bound does not apply to refresh.
- Clients are not told when a session stops answering under the policy.
- `accepts_requirements` says whether this node writes a requirement. A policy already written is served either way. A node where `SAFFUI_SIGN_IN_POLICY` is not `open` refuses any policy but the defaults, with 400 `realm.settings_invalid`.

## Sign-in by a link

Read whether a realm lets people sign in with a
[link mailed to them](sign-in-link.md) with
`GET /admin/v1/realms/{realm}/settings/sign-in-link` and `realm:read`. Open or
close it with `PUT` on the same path, `realm:write` and `{"open":true}` or
`{"open":false}`. The response is `open`, and `served`: whether this node has
the `email-sign-in` feature on and sends mail. The audit chain records a change
as `realm.settings_changed`, with `part` set to `sign_in_link`.

Opening it lets whoever reads a person's mail sign in as that person while they
hold no second factor, through the mail service of the servers as well as their
own mailbox. Keep it closed for a realm whose people use shared mailboxes or
have their mail read by others.

Closing it stops links already sent from signing anyone in, and silences every
session a link alone opened, offline ones included. From its commit on, none of
them gets a code or a token, their refresh tokens are refused, and introspection
says their tokens are not active. Opening it again brings none of them back, nor
any link sent before: only the sessions opened from links sent since then
answer. A person signs in with their password as before.

Limits:

- A session silenced this way is not ended, and the clients it served are not told. A browser session stays listed until it expires, twelve hours at most, for its person or an administrator to end it. An offline one lasts ninety days at most, and ends when the consent of its client is withdrawn.
- A self-contained access token already issued stays valid until it expires, five minutes at most, at a resource server that does not introspect it. A request that read its session before the closing may still answer after it, once.
- A server without the `email-sign-in` feature silences these sessions as well, for what it serves. Turn the feature on again, and those of a realm left open answer again: close the realm to silence them for good.
- What a person allowed a client from such a session stays allowed, until they withdraw it.

## The capabilities of a node

`GET /admin/v1/realms/{realm}/features`, with `realm:read`, answers every
capability this release knows, in the order of its registry, each with its
`name`, its `stage` (`stable`, `preview`, `experimental` or `deprecated`),
`enabled_by_default`, whether the node answering has it `enabled`, and
`lost_when_off`, one sentence saying what that node no longer does without
it. No row of the realm is read for the answer, which comes from the
registry and from the switches of that node; the guard before it costs what
it costs on every route of this plane.

It speaks of the node that answered, not of the deployment: two calls may land
on two nodes and answer differently. `enabled` says the capability is turned
on there, not that it can be used: one may still wait on a setting of its own,
such as mail for sign-in by a link. The `features` member of the realm
settings lists the names that node serves, and stays.

What turning one off means, name by name, and how to update a fleet, is on
[the capabilities a node serves](features.md). "Stable" is said there of a
capability, never of this plane, which is not declared stable.

## What breaks a client

A change breaks a client when it:

- removes or renames a route, a member or a parameter, a schema of the
  description or the `operationId` of a route;
- changes the type of a member or a parameter, a default value, the status
  of a success or of a refusal, the meaning or the `type` of a code, the
  capability a route requires, or the order a list runs in when none is asked;
- makes required what was optional;
- tightens a validation or a bound.

The `operationId` of a route and the names of the schemas are part of this
contract: a client generated from the description is made of them.

A change does not break a client when it adds a route, a member of an
answer, a value of a closed vocabulary that an answer gives, an optional
parameter or member of a request, a code, or a header.

These additions stay safe only if a client tolerates them:

- it ignores a member of an answer it does not know;
- it keeps a value of a vocabulary it does not know apart from those it
  knows: it is taken for none of them, and never for harmless;
- it reads a code it does not know by its status;
- it expects any route to answer 429 or 503, and to say with `Retry-After`
  when to try again;
- it matches a refusal on `type` or `code`, never on `title`.

## How a breaking change is made

Until `/admin/v1` is declared stable, in the notes of a release, a breaking
change is made in place. Its commit carries `!` in its title and a
`BREAKING CHANGE:` line that says what breaks and what to do about it, as
[CONTRIBUTING.md](../CONTRIBUTING.md) asks. Until then, a client should
expect such changes, to the base of the problem types among others.

Once `/admin/v1` is declared stable, a breaking change creates `/admin/v2`,
served beside it, with a description of its own. From the release that
serves `/admin/v2`:

- every answer of `/admin/v1` carries `Deprecation: @<seconds>`, the time of
  that release as a number of seconds since the epoch (RFC 9745, section
  2.1), and `Link: <url>; rel="deprecation"` to the page that says what
  replaces it;
- `Sunset`, an HTTP date (RFC 8594), gives the time `/admin/v1` is removed,
  at least 12 months after that release. It is a hint: the removal may come
  later, never sooner but under the exception below;
- it is removed only in a major release of saffui, but under the exception
  below;
- its description marks each deprecated element `deprecated: true` and
  gives, in its description, both dates and what replaces it.

A change that closes a vulnerability, or that a law requires, is not held to
this rule: it is made in place, on every version served, even when it
refuses what was accepted or removes a route, it changes no more than that
takes, and no notice is promised. The notes of the release, and the advisory
when there is one, say what breaks and what to do.

## A forgotten password

Open or close [a new password by a mailed link](password-reset.md) in a realm
with `PUT /admin/v1/realms/{realm}/settings/password-reset`, `realm:write` and
`{"open":true}` or `{"open":false}`. The settings of the realm show it as
`password_reset`. The audit chain records a change as `realm.settings_changed`,
with `part` set to `password_reset`.

## Realm creation quotas

Read `max_persons` and `max_clients` in
`GET /admin/v1/realms/{realm}/settings` with `realm:read`. Replace both
quotas with `PUT /admin/v1/realms/{realm}/settings/quotas` and
`realm:write`. A quota is an integer from 1 to 10000. Leave a field out or
send null to remove its limit. The response shows null for an unlimited
quota. Registration settings and other settings remain intact.

A quota counts all stored people or clients, including disabled records.
The client quota permits dynamic registrations up to one less than the
total, leaving the last place for a client created by an administrator.
Existing dynamic registration limits still apply. Only removal by
retention frees a place held by an ended dynamic registration. To admit
more people when their quota is full, increase or remove the quota.
Lowering a bound does not remove any records.

Admission costs statements to the database, in every realm. A person
created without a password takes 2 more than in a version without quotas,
a person with a password 6 more, a client created by an administrator 2
more, and a dynamic registration 1 more, 2 with an initial access token.
When a quota is set, these become 3, 8, 3, 1 and 2. A realm whose settings
were never written takes 2 more once, at its first creation, and each
connection of the pool prepares the new statements once.

A full realm refuses creation with 403 `realm.quota_reached`, or 403
`access_denied` at the dynamic registration endpoint. Where an initial
access token is required, a request without a live one counts against its
caller and is refused before the records of the realm are counted. A valid
token keeps its use when the realm is full at the early admission check, and
may be spent if the last place is taken between that check and the final one.

Creations in one realm take its settings one after the other. Through the
administration each waits in a place of its tenant: past those places a
call is refused at once with 503 `auth.admin_busy`, and past the pace of
the realm with 429, both with `Retry-After`. A wait of more than a second
for the settings gives a 503 that may be retried. At the dynamic
registration endpoint, the initial access token is spent before that
wait: a token with no use left is refused at the retry.

A stored settings document this version cannot read is not overwritten.
The administration answers 409 `realm.settings_unreadable` to a creation,
a settings read or a settings write that needs it, and the dynamic
registration endpoint answers as for a closed realm. The journal of the
node names the tenant, the realm and the part of the settings it cannot
use, never what the document holds.
