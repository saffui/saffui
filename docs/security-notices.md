# What a person is told by mail

A person is written to when a second factor or the recovery codes of their
account change, when a recovery code signs in, when their codes are suspended,
when a security key answers as a copy would, and when another password is set by
a mailed link or by an administrator. No setting turns these notices off.

| What the person is told of | Its event |
|---|---|
| An authenticator application or a security key was added | `authenticator.enrolled` |
| Recovery codes were drawn | `authenticator.enrolled` |
| A recovery code signed in | `session.opened` |
| Too many wrong codes suspended their codes | `authenticator.codes_suspended` |
| A security key answered as a copy would | `authenticator.key_copy_suspected` |
| An administrator took a factor away, or voided their recovery codes | `authenticator.removed` |
| A mailed link set another password | `person.password_reset` |
| An administrator set another password as they reopened the account | `person.enabled` |

## Where a notice goes

To the address of the person, once they proved it is theirs. Nobody else is
written to, and a node that sends no mail writes to nobody: the change is made
all the same, and its event says why nobody was told (`notice_withheld`). Read
it to know who will not be.

| `notice_withheld` | Why nobody was told |
|---|---|
| `mail_off` | the node sends no mail |
| `no_address` | the account has no address |
| `address_unverified` | nobody proved that the address is theirs |
| `address_unsupported` | no mail can be sent to such an address |
| `told_today` | enough mails of that day told them already, of a copied key or of recovery codes |
| `not_sealed` | the node could not seal the mail: its journal says why |

Some changes wait for their notice. A factor is not added, nor are codes drawn,
nor is another password set, while the node cannot seal the mail that says so
(500). A mailed link sets a password only on a node that sends mail.

Run one version, with the same mail settings, on every node: the node that
serves a change is the one that writes.

## What it says

What changed, when, what to do first and whom to tell, in the language of [the
other mails](mail-templates.md). It never holds a link, a telephone number, a
code, the name of an administrator or anything of the device. One of its steps
has the person ask for a link on the sign-in page: that one alone is to be
opened.

Tell the people of your realm beforehand whom to call. A notice never gives them
a number to call or a link to follow: a notice that gives one does not come from
this service.

It asks for a new password of the mailbox first, then of the account, then for
what an administrator takes away: in that order, neither the old password nor
the mailbox opens the account again, as long as nobody else still reads the
mailbox, by a forwarding rule for instance. The two mails of another password
ask for less: to tell an administrator and, when a mailed link set it, to change
the password of the mailbox first. Open [new passwords by a mailed
link](password-reset.md), or be ready to block the account. To block is what
this documentation calls [to close](admin-api.md#an-account-someone-else-used).

## When somebody calls about one

Block the account at once, whoever asks, and make sure of the person before
anything else, as [an account someone else
used](admin-api.md#an-account-someone-else-used) says. A notice does not prove
who calls: whoever knows the password can have one sent, and whoever reads the
mailbox holds one that was not theirs. Never ask for a password or a code.

## How long it waits

A day at most. When the mail service puts it off, it is tried nine times over
fifteen hours and a half, then lost: the journal of the node names it by its
`message_id`, which stands between `<` and `@` in its `Message-ID`. The
`notice_digest` of its event is the SHA-256 of it:
`printf %s "$message_id" | sha256sum` writes it. It is sent once, or twice when
a node stops as it sends.

## What it does not do

A notice goes to one mailbox, and nothing says it was read. Have a webhook tell
another system of the same events. A signal stream tells neither of a sign-in by
a recovery code nor of suspended codes.
