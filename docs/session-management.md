# Browser session management

Session Management is experimental and disabled by default. Set
`SAFFUI_FEATURES=+session-management` on every server sharing the HTTPS
issuer, once all of them run a release that reads it: an earlier one
leaves the marker as it was when it signs a browser in or out.
Realm readers see what the node answering serves, in the realm settings and
on [the capabilities a node serves](features.md), and discovery advertises
`check_session_iframe`.

Create a web client with `session_management_enabled: true` using the
administration API. Give it HTTPS redirect URIs with canonical origins.
Each realm can hold up to 32 opted-in clients, 64 distinct client and
origin pairs, and 3 KiB of distinct origin sources. These limits count
disabled clients. A loaded frame sees the allowed origins as they were
when it loaded. Reload after a change to that list.

The browser marker is separate from the session ticket. It holds a
random value and nothing of the session. It is named for its realm, sent
to the whole origin of the issuer, and kept until the browser closes. A
new session replaces it, and a sign-out takes it back. Two
sign-ins of one browser that run side by side without a marker each draw
one: the last kept wins, and the clients the other answered see one more
`changed` than they need.

What the frame tells is public. Its policy names every origin of the
enabled clients opted in to its realm: anyone who loads it reads them.
A page of any of those origins can also learn whether the browser holds
a marker of the realm, and when it changes: the frame offers this to
every registered origin, not to one client alone.

The frame accepts messages from registered origins and replies to their
source with `unchanged`, `changed` or `error`. The relying party should
verify the source window and issuer origin before acting. On a change,
stop checking and perform one top-level `prompt=none` navigation, with
an identity token hint where available. Apply backoff to repeated change
signals. The session cookie remains SameSite=Lax. A cross-site iframe
can lose access to third-party cookies or see partitioned storage.
A remotely expired or revoked session may leave no browser signal.

The separate conformance plan is run by hand. Inspect it with
`conformance/run.sh --session-management --list`. The regular inventory
remains automatic.
