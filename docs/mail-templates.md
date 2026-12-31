# Mail templates

## Verification mail

Address verification sends plain text and HTML alternatives with the same
code. The mail language is chosen when the message is queued. The `locale`
attribute of the user takes precedence when the catalog supports it,
followed by the realm preference and English. The catalog supports English
and French, including regional preferences such as `fr-CA`.

Set the realm preference with `PUT /admin/v1/realms/{realm}/settings/mail`,
using `realm:write` and `{"mail_locale":"fr"}` or `{"mail_locale":"en"}`.
Omission or null removes the preference. The settings read requires
`realm:read`. A stored language the server does not know reads as no
preference. The catalog is compiled and there are no remote resources in
the mail.

## Mail of a sign-in link

The [link to sign in](sign-in-link.md) is mailed the same way, in the same
languages. It is written as text in both alternatives, never as an HTML link:
what the person reads is the address they open. The message says when and where
the link was asked for, and what to do when the person did not ask.

## Upgrading

An upgraded relay reads the text-only messages already queued. An earlier
relay cannot read a message with an HTML alternative: it gives the message
back and sets its realm aside for the rest of the pass. Upgrade in this
order:

1. Set `SAFFUI_RELAY=off` on every node of the earlier version, and restart
   it. No relay runs until the next step: a code asked for meanwhile waits,
   and is not sent once it expires, at most ten minutes after it was asked for.
2. Start the nodes of the new version.
3. Once no node of the earlier version reads or writes realm settings, set
   the preference.

An earlier relay left running claims such a message again at every pass and
gives it back, as long as the message lives, a day at most, and writes a line
in its journal each time.

Before putting an earlier relay back, stop the nodes of the new version and
let the messages they queued be delivered or expire. Before rolling back to
a server that rewrites the whole settings document, remove the preference.
