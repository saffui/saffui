# The capabilities a node serves

A saffui node serves a set of capabilities. `SAFFUI_FEATURES` names those it
turns on and those it turns off; everything else keeps the default of the
release. The variable is read once, as the process starts, and holds for
every realm that node serves.

Nothing here is shared between nodes. Two nodes of one deployment read their
own variable and may serve different sets. A capability turned off on one
node is turned off on that node alone.

## What turning one off means

What acts or opens stops. What shows, takes back or refuses goes on being
served. No refusal of saffui is behind one of these switches: turning a
capability off never lets through what saffui would otherwise deny.

A capability turned off deletes nothing and changes the state of nothing.
Turning it back on gives everything back.

## The capabilities

| Name | Stage | Default | What this node no longer does without it |
|---|---|---|---|
| `authorization` | stable | on | This node denies every question asked of `/authz/decide`, whatever the rules of a realm allow. |
| `par` | stable | on | This node takes no pushed request: a client bound to push signs in only with one another node took. |
| `webhooks` | stable | on | This node opens no webhook and sends nothing to them, signal streams apart: what happens waits for a node that sends. |
| `session-management` | experimental | off | This node does not tell the page of a client that the session of its browser changed. |
| `email-sign-in` | experimental | off | This node signs nobody in by a mailed link, and a session a link alone opened does not answer on it. |

Turning `session-management` on asks for a public origin over TLS, and it
alone does. Turning a capability off never asks for one. What each of the
two experimental capabilities needs beside its name is on its own page:
[browser session management](session-management.md) and
[sign-in by a mailed link](sign-in-link.md). Setting
[a new password from a mailed link](password-reset.md) has no name here: a
variable of its own, `SAFFUI_PASSWORD_RESETS`, opens it on a node.

## The stages

- **stable**: it stays.
- **preview**: it is whole, and its shape may still change.
- **experimental**: it may change or go between two releases.
- **deprecated**: it still serves, and will go.

A capability whose shape may still change, `preview` or `experimental`, is
off until a node is told to serve it. A capability on its way out keeps the
default it had.

"Stable" is said of the capability, not of the administration plane: that
plane is not declared stable, as its own page says.

## What the variable holds

Items between commas, each naming one capability once:

- `+name` turns it on;
- `-name` turns it off;
- a name the list leaves out keeps its default;
- an empty variable leaves every capability at its default.

Naming a capability in the state it already has is read, not refused: a list
holds a node to that state across a release that would change the default.

A node refuses to start, with exit code 2, on an item that is neither
`+name` nor `-name`, an empty item, an item with a space in it, a name this
release does not know, a name given twice, `+name,-name` included, and on
turning on a capability that asks for TLS on an origin over http. The
message gives the place of the item in the list, counted from one, and never
what was written.

## What a node says as it starts

Right after the line that says where it listens, a node writes one line with
the whole registry: `features on="..." off="..."`. Comparing two nodes is
comparing those two lines.

Beside it, a node warns once per start for each stable capability it was
told to turn off, with what that costs, and for each deprecated capability
it still serves. A capability whose shape may still change says nothing when
it is off: that is what it is for.

Nothing of this is written to the audit chain of a realm. It is a setting of
a node, and only its journal says so.

## Reading the list over the plane

`GET /admin/v1/realms/{realm}/features`, with `realm:read`, answers every
capability of the registry, in the order above, with its stage, its default,
whether the node answering serves it and what that node loses without it.
Two calls may reach two nodes of one deployment and answer differently.

`enabled` says that the capability is turned on where the call landed. It
does not say that it can be used: a capability may still wait on a setting
of its own, such as mail for sign-in by a link.

The realm settings keep their `features` member, which lists the names the
node answering serves.

## Updating a fleet

Going forward, a release that adds a name: put the new release on every node
first, then write the list. A node of the release before refuses to start on
a list that holds a name it does not know, or any `-name` at all, and exits
with code 2.

Going back: take each `-name` and each name of the new release out of the
list first, otherwise the release before will not start.

Before writing `-par`, read the list of clients for those bound to push: no
route lifts that requirement from a client once it is made, and creating
such a client is refused while `par` is off.

## What a node without `authorization` answers

`POST /realms/{realm}/authz/decide` goes on being served. The client proves
itself as before and is answered `200` with
`{"decision":"deny","reason":"not_served"}`.

It is answered, and not refused, on purpose: an application that treats any
error as consent would open on a `404`. An application that asks its
question the other way round, such as "is this person barred?", reads "no"
from a node that decides nothing. No choice of saffui can help there: ask
the plane what each node serves, or read `reason`.

The eleven routes that prepare, read and withdraw policies, schemas,
relations and guards are unchanged: without them a role a policy names
could no longer be deleted.

## What a node without `par` answers

`POST /realms/{realm}/oauth2/par` is not mounted: it answers `404` with
`platform.route_unknown`, and the discovery document of the realm leaves
`pushed_authorization_request_endpoint` out.

A reference another node gave is still honored, once, within its minute: a
browser that arrives with one signs in. A client bound to push that arrives
without a reference is refused, as it is on any node.

Creating a client bound to push is refused with `403` and
`platform.feature_off`. The refusal names the node, not what was asked: on a
node that takes no push, no client is bound to push.

## What a node without `webhooks` answers

`POST /admin/v1/realms/{realm}/webhooks` is refused with `403` and
`platform.feature_off`: a node that sends to no webhook opens none.
`GET .../webhooks` and `DELETE .../webhooks/{webhook}` are unchanged, so that
where a channel leads is still read and the channel still closed.

`POST .../webhooks/{webhook}/enable`, `.../replay` and `.../pass` answer the
same `403` for a webhook, and are served for a signal stream: each is judged
on the row it reads already.

A signal stream has an audience, and this switch is not of it: a node without
`webhooks` goes on opening streams and sending to them, and
`POST .../signal-streams` is served. Mail and the logout tokens of a sign-out
have no part in this either.

Nothing of what waits is lost. The events stay in the audit chain, which no
sending purges, and the cursor of each webhook stays where it was. Turning the
capability back on sends what waited, in the order of the chain, to every
webhook that is not stopped. One that a 410 or too many failures stopped is
sent nothing until it is asked to start again, and a node without the
capability refuses that: ask a node that serves webhooks. How long the
catching up takes is not promised here: every realm comes back at once, a
node sends a realm one call at a time, and its senders are shared by all of
them, the signal streams of every realm among them. A new event of a
webhook goes after its backlog, while a signal stream shares the pace rather
than waiting behind it. How far the sending to each webhook went is in
`progress`, as `GET .../webhooks` shows it to a caller that reads the chain.
