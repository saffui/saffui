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

A copy whose first line says `"saffui_chronicle":2` may keep both signatures of
a head, in a line of 16 KiB at most. Its heads are the answers of
`GET .../audit/head?pq=1`, with `pq_head` and `pq_key` when the node signs
twice. Without `pq_key`, the key is the last one written above.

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
| 1 | Not known: the node, the file or the cryptographic library here did not answer, or the end of the file was damaged, maybe with its last head, and is set aside | Run it again, alert when it lasts. Keep what is set aside: nothing compares it any more |
| 2 | An option is wrong, or the file is not an export of this realm, may be read by others or is held by another command | Fix it |
| 3 | The client, its secret or the realm is not known, or the realm is closed | Fix it. When no secret was changed, look into it |
| 4 | `verdict diverged`. Without that line, the client lost its right, or the node finds that its chain does not hold | Alert at once |
| 5 | The node has no such routes | Fix it |
| 6 | A head is signed twice, and the library here does not check `ML-DSA-87`. A file that keeps one signature goes on all the same, and a new one is not begun | Run it with OpenSSL 3.5 or later |

`verdict diverged` names the `reason` and the rank, `at_seq`. Keep the file, and
do not start again under its name.

- `key_not_named`: the last head of the file, or the one the node signs, has a
  key you did not name. If nobody turned the key over, look into it.
- `pq_key_not_named`: the same of the second key of the head the node signs.
- `pq_signature_missing`: run `verify` on the file, without `--pq-key`. If it
  says the same, a head of the file names a second key and lost that signature:
  look into it, then do as for `signature`. If not, the node signed once. See
  whether it serves `double-signed-heads`. If it does and nobody tells you they
  retired the key you named, or if you named none, look into it.
- `signature` at rank 0, on a file that has events: its last head is damaged.
  Export to a new file, and compare the two as said below.
- `pq_signature`: the second signature of the last head of the file, or of the
  one the node signs, does not hold. Do the same. If a new file fails too, it is
  the node: look into it.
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
| 1 | `verdict unfinished`: no signed head covers its last events, or its last line was cut. Or, as its line `error:` says, the file could not be read or the cryptographic library here does not serve | Alert when it lasts |
| 2 | An option is wrong, a file is absent, held by another command or no copy of an audit chain, or the kept one is of another realm or holds a line this version does not read | Fix it |
| 4 | `verdict broken`, with the `reason` and the rank, `at_seq` | Alert at once |
| 6 | No verdict: a head is signed twice, the library here does not check `ML-DSA-87`, and nothing after that head was read | Run it with OpenSSL 3.5 or later |

| `reason` | What broke |
|---|---|
| `gap` | An event is missing, moved or repeated |
| `altered` | An event is not the one that was hashed after the one before it |
| `foreign` | An event or a head names another realm than the first line |
| `not_from_birth` | The first event is not the creation of the realm |
| `head_mismatch` | A head is not that of the event before it |
| `signature` | A head is not signed by the key beside it |
| `key_not_named` | The last head is under a key you did not name: `kid` says which |
| `pq_signature_missing` | A head names a second key and has one signature, or the last one has one and you named a second key |
| `pq_signature` | A second signature is not that of the key its head names, over the same claims |
| `pq_key_not_named` | The last head is signed again under a key you did not name: `pq_kid` says which |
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

## Keeping both signatures

The journal can be signed twice. Turn [`double-signed-heads`](features.md) on in
every node, then make the `ML-DSA-87` key: the call that makes it answers its
`kid`. Note it as the first one: never take it from a copy, nor from what
`export` or `verify` says.

```sh
saffui chronicle export --realm acme --to acme.jsonl --key KID --pq-key PQ_KID
saffui chronicle verify --key KID --pq-key PQ_KID -- acme.jsonl
```

With `--pq-key`, the last head has to carry both signatures, over the same
claims, each under a key you named. Always name both keys: without `--pq-key`, a
last head that names no second key holds, and the node gives one to whoever asks
without `pq`. A second signature that is there is checked all the same, and
`pq_key_not_named`, under `verdict holds` or `verdict extended`, gives the `kid`
you did not name.

When the `ML-DSA-87` key is turned over, name the old and the new one, with
`--pq-key` twice, as for the first. Leave the option out only once whoever
retired the last one says so.

A file keeps the format its first head gave it, and `export` refuses `--pq-key`
on one that keeps a single signature. To keep both, export the whole chain to a
new file, compare the two as said below, then put it in the place of the other.
A version of saffui before this one does not read it.

## Comparing two copies

Before a new copy takes the place of the one you keep, check that it only adds
to it: `saffui chronicle verify --key KID --continues kept.jsonl -- new.jsonl`.
It tells the first event the two do not share. `compared` says how many events
of the kept file are in the new one. Under `verdict holds`, fewer than you kept
says that the kept file lost some, and 0 proves nothing. The kept file is only
compared with: verify it by itself too. The two are of one realm, and may be of
two formats.

An event already copied may have changed in the database since. From time to
time, copy the whole chain to a new file and compare it the same way. A
database restored to an earlier state no longer continues the file either.

## What it does not say

A file that holds does not say that the events are true, that none is missing,
or that nothing was rewritten before it was copied. Whoever holds the root key,
or the private key that signs, can sign a head at any date. Given by the owner
of the tables, a file that verifies says nothing of what they removed.
