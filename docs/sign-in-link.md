# Sign-in by a mailed link

A person types their verified email address on the page of sign-in, and opens
the link they are mailed in the same browser. It is off until both are done:

1. Set `SAFFUI_FEATURES=+email-sign-in` on every server, once all of them run a
   release that reads it (see [the capabilities a node
   serves](features.md)). It needs a server that sends mail
   (`SAFFUI_SMTP_URL`).
2. Open it for the realm with
   `PUT /admin/v1/realms/{realm}/settings/sign-in-link`, `{"open":true}` and
   `realm:write` (see [Sign-in by a link](admin-api.md#sign-in-by-a-link)).

The link works once, for ten minutes at most, and only in the browser that
asked for it. Opened anywhere else, or a second time, it shows a page that says
so and changes nothing. Opening it shows a button, and only the button signs
in: a mail scanner that follows the link spends nothing. The secret part of the
link stays after `#`, so no browser sends it to the servers in a request line
or a Referer; a mail service that rewrites links may read it. The page needs
JavaScript to use it.

A request takes three links, a minute apart, and only the last one sent works.
The page answers the same whether the address belongs to an account or not,
within the limit said [below](#how-many-are-sent), and mail leaves only for an
enabled person whose address is verified. No link is mailed for a request made
once the account is closed. One mailed before, and not tried meanwhile, works
again if the account reopens, with the password it had, before it expires. A
session a link opened says `amr` `["email"]` and `acr` `"1"`.

## Who can sign in with a link

A link proves only that whoever uses it read the mail sent to the address. It
works only in the browser that asked for it: a link the person asked for signs
nobody in from another browser. But whoever asks for a link in their own
browser, and can read the mail sent to the address, signs in as the person
while the person holds no second factor. That mail passes through the mail
service named by `SAFFUI_SMTP_URL`, every server on its way, and the mailbox of
the person. A forwarding rule, a delegate, a shared address, or a tool that
reads the mailbox gives the same power to whoever reads through it. A person
who holds a second factor never signs in with a link. Each sign-in by link is
told to the realm as a `session.opened` event whose `methods` is `["email"]`.

A realm that requires a second factor sends the person a link signed in to set
one up, which asks for their password.

## How many are sent

A mail address is sent ten links a day, whoever asks. All who share a network
address may ask for twenty links an hour between them, and try thirty; an IPv6
network of 48 bits may ask for sixty. A refusal that comes sooner tells whoever
asks that others asked for this address that day, or from the network that hour.

`SAFFUI_SIGN_IN_LINKS_PER_REALM` bounds how many links a realm is mailed in a
day, from 1 to 1000000, 1000 by default. Once they are sent, sign-in by link is
refused to everyone in the realm until the first of them are a day old, and
whoever knows enough addresses of the realm can bring it there. Keep the bound
well above what the realm uses: near its end, the page hides less of which
addresses have an account. A server warns when a realm takes its last place.
