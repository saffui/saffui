# A forgotten password

A person who forgot their password types their address at
`/realms/{realm}/password/forgot`. If an account of the realm holds that
address, verified it, is enabled and has a password, a link goes there. The
page answers the same for every address.

The link works for thirty minutes and until a new password is set, by it or by
another. It does not sign anybody in. The page that reads it needs JavaScript:
the link carries its secret after the `#`, which no browser sends to these
servers. A mail service that rewrites links may read it. No link is mailed for a
request made once the account is closed. One mailed before works again if the
account reopens, with the password it had, before it expires.

## What a new password ends

No session of the person opened before answers any more, offline ones included
and whatever proved it. They end with the change, and the clients of the browser
ones are told, as when an administrator ends one. One that another request holds
at that instant is passed over, counted and named in `person.password_reset`
(`sessions_held`, `held_session_ids`): it ends once that request is done, and
its clients are told then. The refresh tokens of all of them are revoked just
after. Should an end fail, the session still answers nothing, the journal of the
node says so unless the node stops first, and the clients of a browser session
are told when a later sign-in of the person ends it; should they not sign in
again before it expires, the clients are not told. An access token already
issued lives out its five minutes with whoever checks it alone; introspection
refuses it at once.

A sign-in begun with the old password is refused, and so is a link to sign in
sent before the change, as far as the clocks of the nodes agree. While they
differ, a link sent just after it may be refused too: the new password signs in
at once.

The person is written to at the address the link went to, with what to do if it
was not them. That message waits a day at most: if mail does not go out
meanwhile, it is lost, and the event says what happened. It names no contact: a
realm keeps none. [What a person is told by mail](security-notices.md) says of
what else they are written to, and what an event tells of each mail.

## What it leaves

- A second factor stays, and is asked at the next sign-in. If the person does
  not recognize it, take it away.
- Consents stay: read them, and withdraw those the person does not recognize.
- A name locked by failed sign-ins stays locked, for the new password too: ten
  minutes at most, or up to a day past a hundred failures, which an
  administrator can end. A browser that signed in before is locked apart, up to
  a day past twenty failures, and unlocking the name does not end that.
- The mailbox is the proof: whoever reads it can set the password, and then set
  up a second factor in a realm that asks for one. Have people set theirs up
  before you open this. An administrator takes a factor away.

## Turning it on

Set `SAFFUI_PASSWORD_RESETS=open` on every node once all run a version that has
it, then `PUT /admin/v1/realms/{realm}/settings/password-reset` with
`{"open": true}`. Mail must be served. Closed on a node, the variable wins over
the realm, and links already sent stop working there until it is open again.

## Bounds

Ten requests in ten minutes from one address, or from one /64 of IPv6, and
thirty from one /48. Ten for one address typed within the last twenty-four
hours: past ten, no more is sent until the oldest are a day old. Past the bound
of the realm, or when the storage takes too long to keep a link, nothing is
sent, the page answers the same, and the journal of the node says so. A request
writes no event: only a password that was set does.

`SAFFUI_PASSWORD_RESETS_PER_REALM` bounds how many links to set a password a
realm is sent in a day, 5000 by default. Only a link that is mailed counts.
Whoever knows enough addresses of the realm can use the count up, ten links an
address, which stops new passwords by link there for the day; and at the last
place, whether the next link arrives tells whether the address asked for just
before belongs to someone. The lower the bound, the fewer addresses it takes:
five hundred at the default, five for a bound of 50.
