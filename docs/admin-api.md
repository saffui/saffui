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
`client:read`; the description writes it as the role of the route's
security requirement. A test reads each verb macro it finds in the server,
fails while one of the plane declares no capability, and refuses the other
ways of mounting a route that it knows.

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

These are the signing keys of a realm (20 at most), the mappers of a client
(50), its policies (200), and the roles a person holds (1000, past which the
list is refused rather than cut).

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
