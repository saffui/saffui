# Copies of an audit chain

Whoever keeps a copy of the audit chain of a realm where the owner of the
tables cannot write can tell that the chain was hashed again over what was
copied. `saffui chronicle export` makes a copy, or goes on with one, and
`saffui chronicle verify` checks it with no database, no network
and no setting of saffui. [The administration
API](admin-api.md#the-audit-chain) says how the chain is hashed and what a
signed head says.

## The file

One JSON object a line, each line ended and of 4 MiB at most, 8 KiB for a head:

```json
{"saffui_chronicle":1,"tenant_id":"...","realm_id":"..."}
{"seq":1,"hash":"...","envelope":"{\"id\":\"...\"}"}
{"head":"...","key":{"kty":"EC","crv":"P-256","x":"...","y":"..."}}
```

The first line says whose chain it is. By hand, write the two identifiers that
`saffui bootstrap` prints and every envelope names. Nothing signs it: each
event and each head is compared with it, and a slip there reads as `foreign`.
Then comes each item of `GET .../audit/events` as it was answered, from the
first event of the realm, then the answer of `GET .../audit/head`: ask for it
before the events, without `pq`, and stop at its `seq`.

The file may go on with later events and another head. The heads before it
stay: they date what they cover. An older head under a key you did not name
dates nothing. A file holds up to its last signed head, and what follows is
not covered yet.

It carries identifiers of persons and what they did, and nothing removed from
saffui is removed from it: whoever keeps it answers for it. Let nobody else
read it.

## Making it grow

```sh
export SAFFUI_CLIENT_ID=witness SAFFUI_CLIENT_SECRET=file:///run/secrets/witness
export SAFFUI_SERVER=http://127.0.0.1:8080
saffui chronicle export --realm acme --to acme.jsonl --key KID
```

It makes the file, or goes on with it, up to a head the node signs then. Its
client needs `audit:read` alone. Each event is checked against what the file
holds before it is written, so an export that was stopped goes on the next
time. It never reads again what a signed head covers in the file, and says 0
over a line damaged there: run `verify` on the file from time to time.

It calls a loopback address only. Run it beside the node, carry the file away
after each run and compare it with the one before. Or open a tunnel from the
machine that keeps the file, if no other account uses it: when the tunnel is
down, the secret goes to whatever listens on that port. Do not export several
realms at once from one machine: they share the pace of its address.

| Exit code | What it says | What to do |
|---|---|---|
| 0 | `verdict extended`: the file ends at a head signed now | |
| 1 | Not known: the node or the file did not answer, or the end of the file was damaged, maybe with its last head, and is set aside | Run it again, alert when it lasts. Keep what is set aside: nothing compares it any more |
| 2 | An option is wrong, or the file is not an export of this realm, may be read by others or is held by another command | Fix it |
| 3 | The client, its secret or the realm is not known, or the realm is closed | Fix it. When no secret was changed, look into it |
| 4 | `verdict diverged`. Without that line, the client lost its right, or the node finds that its chain does not hold | Alert at once |
| 5 | The node has no such routes | Fix it |

`verdict diverged` names the `reason` and the rank, `at_seq`. Keep the file, and
do not start again under its name.

- `key_not_named`: the last head of the file, or the one the node signs, has a
  key you did not name. If nobody turned the key over, look into it.
- `signature` at rank 0, on a file that has events: its last head is damaged.
  Export to a new file, and compare the two as said below.
- `rewritten`: the lines after the last head are moved to the file `set_aside`
  names, or `not_set_aside` says why they are not. Keep it too: they show what
  the node answered, and prove it to nobody else. After an exit 1 that set lines
  aside, a signed head may have covered them: look into it the first time.
- `gap`, `altered` and others: what the node answers does not follow the file.

When an export says `shrunk`, or `rewritten` with neither `set_aside` nor
`not_set_aside`, the chain lost or changed an event that was signed. A database
restored to an earlier state does that, and so does a replica that took over
without the last writes, or someone who rewrites the chain. Ask who runs the
database which it was, and when. Then export to a new file, and run `verify`
with `--continues` and the file you kept: it tells the first event the two do
not share. From there on, that file is the only record of what the chain said.

## Verifying it

```sh
saffui chronicle verify --key KID -- copy.jsonl
```

`verdict holds` says that a node signed this history. It does not say that it
signed no other. `signed_to` is the rank of the last head signed by a key you
named. `verify` says a file holds, not that it is up to date: look at
`signed_at` too, and alert when no new copy was made.

A script puts `--` before a file name it did not choose, and reads the exit
code or whole lines: a value taken from the file may say anything.

| Exit code | What it says | What to do |
|---|---|---|
| 0 | `verdict holds`, up to the end of the file | |
| 1 | `verdict unfinished`: no signed head covers its last events, or its last line was cut. Or the file could not be read | Alert when it lasts |
| 2 | An option is wrong, a file is absent, held by another command or no copy of an audit chain, or the kept one is of another realm or holds a line this version does not read | Fix it |
| 4 | `verdict broken`, with the `reason` and the rank, `at_seq` | Alert at once |

| `reason` | What broke |
|---|---|
| `gap` | An event is missing, moved or repeated |
| `altered` | An event is not the one that was hashed after the one before it |
| `foreign` | An event or a head names another realm than the first line |
| `not_from_birth` | The first event is not the creation of the realm |
| `head_mismatch` | A head is not that of the event before it |
| `signature` | A head is not signed by the key beside it |
| `key_not_named` | The last head is under a key you did not name: `kid` says which |
| `unreadable` | A line is not one this version reads, or is too long |
| `not_continued` | An event of the file `--continues` names is not in this one |
| `shrunk` | To an export, the chain ends before the last signed head of the file |
| `rewritten` | To an export, the chain no longer holds the last event of the file |

## The key to name

A key read from the file proves nothing by itself: `--key` names the one you
expect, by its `kid`. `saffui bootstrap` prints it as it creates the realm:
note it, out of the database. For a realm already open, `GET .../keys` tells
the active `ES256` key: the first one you note is trusted as it is found.

When a key is turned over, take the new `kid` from whoever did it, never from
the keys the realm publishes. Name both, with `--key` twice, until the first
copy that ends at a head of the new key, then the new one alone.

## Comparing two copies

Before a new copy takes the place of the one you keep, check that it only adds
to it: `saffui chronicle verify --key KID --continues kept.jsonl -- new.jsonl`.
It tells the first event the two do not share. `compared` says how many events
of the kept file are in the new one. Under `verdict holds`, fewer than you kept
says that the kept file lost some, and 0 proves nothing. The kept file is only
compared with: verify it by itself too.

An event already copied may have changed in the database since. From time to
time, copy the whole chain to a new file and compare it the same way. A
database restored to an earlier state no longer continues the file either.

## What it does not say

A file that holds does not say that the events are true, that none is missing,
or that nothing was rewritten before it was copied. Whoever holds the root key,
or the private key that signs, can sign a head at any date. Given by the owner
of the tables, a file that verifies says nothing of what they removed.
