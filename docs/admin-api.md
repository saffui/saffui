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
`client:read`, but for two that require two: to create a webhook and to
enable one take `audit:read` beside `egress:write`. The description writes
them as the roles of the route's security requirement. A test reads each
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
- 413 for a body larger than the route reads, 64 KiB but for the schema of
  relations;
- 415 for a body not sent in a JSON media type: one whose subtype is `json`
  or ends in `+json`, such as `application/json`;
- 500 when the node fails: its journal says how;
- 503 when the node cannot answer now, its database unreachable for one:
  never a refusal that blames the client.

The description lists for each route the refusals its use case gives, and a
`default` for any other: a failure of the node, or a refusal added later.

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

The host of its URL is no secret: it is shown in clear in the list, written
in the audit chain, and sent to every webhook of the realm that asks for
`webhook.created`, `webhook.deleted` or `webhook.enabled`. A token the
receiver checks goes in the path or the query, which are sealed, never in
the host.

- `realm.created`: the realm was made, before any webhook of it.
- `realm.settings_changed`: the settings of the realm were replaced.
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
- `authenticator.enrolled`: a person was given a second factor.
- `authenticator.removed`: a person lost a second factor.
- `authenticator.codes_suspended`: the codes of a person are no longer read.
- `authenticator.codes_resumed`: the codes of a person are read again.
- `authenticator.key_copy_suspected`: a security key answered as a copy would.
- `session.opened`: a person signed in.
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
- `webhook.enabled`: a webhook that failed or was stopped was enabled.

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
- `webhook.created`, `webhook.deleted` and `webhook.enabled`: the host.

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
is no answer.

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
not taken: an event a receiver always refuses holds what follows it until the
webhook stops. A receiver answers 2xx to an event it does not read, or cannot
use, rather than an error: anything else holds the events that follow.

The list of the webhooks says how each goes: `enabled`, `disabled_because`,
`failures`, `last_status` and `next_attempt_at`. Why an attempt was not
answered is said in the journal of the node, and nowhere else; the list
tells that it failed, and when it is tried again, and how long an attempt
takes tells an address that answers from one that is mute. A target a node
cannot open, or whose realm has lost its data key, is given back and tried
again without end: it counts as no failure and does not show in the list,
and the journal of the node alone says it.
`POST /admin/v1/realms/{realm}/webhooks/{webhook}/enable` starts a webhook
that was stopped again, and one whose last attempts failed: it goes on from
the event it was at, and all that came since is sent.

### What is never sent

- What happened before the webhook was created, its own creation included.
- The `webhook.deleted` of the webhook that is deleted: what was not sent to
  it by then is not sent.
- An event of another realm, whatever its rank.
- Anything while the realm is disabled: what waits is sent once it is enabled.
- That a webhook was stopped: the chain does not say it, the list does.

What a webhook is sent is not judged again when it is sent: it goes on after
the client that created it lost its capabilities or was disabled, until it is
deleted. Two webhooks of one realm are sent the same event apart, each in its
own time.

### Where a webhook may lead

A webhook leads to a public address, or to one in a range the operator
opened with `SAFFUI_EGRESS_PERMIT`, and to none in a range closed with
`SAFFUI_EGRESS_REFUSE`. Three cases are left to the operator to close by
name:

- the addresses of the nodes themselves, when a range that is opened holds
  them;
- the other names and addresses the deployment answers at, and its other
  nodes;
- a NAT64 prefix of the network of its own, which is not the well-known
  `64:ff9b::/96`: the address it carries is not read out of it, and the
  prefix is judged as any other address.

A node refuses its origin by its name and its port alone, and itself only at
a public address of its own interface, which a node behind a load balancer
or an address translation does not have.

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
