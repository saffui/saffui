# The cryptography of a node

The cryptographic library of saffui is OpenSSL. This page says what saffui asks
of it and what is computed elsewhere, then what a `fips-strict` build changes.

## What goes through the library

- The keys of a realm are made there. Tokens and the heads of audit chains are
  signed there, and verified there.
- What saffui stores sealed, such as those private keys, is sealed and opened
  there, in AES-256-GCM.
- Its digests and its MACs are computed there, the codes of an authenticator
  application among them. So is the check of what a security key signs.
- The random numbers saffui draws come from there: those of its keys, its codes,
  its tokens and its identifiers.
- The TLS of the links a node opens, that to the database included, and the
  certificates it checks at the other end.

## What does not

- A password is hashed in Argon2id by the crate `argon2`, with a salt from the
  library.
- The keys saffui derives from the root key come out of HKDF, whose steps are
  written in saffui over the HMAC of the library.
- The driver of PostgreSQL proves the password of a role by itself, with the
  crates `sha2`, `hmac`, `md-5` and `rand`.
- The challenges of a security key come from the crate `rand`.
- PostgreSQL computes the SHA-256 that chains the events of an audit chain, and
  that of each migration applied.
- The TLS of the links that browsers and clients open ends at the proxy in front
  of a node: nothing on this page is about that proxy or its library.

## Which library serves

`SAFFUI_CRYPTO_PROVIDER`, or the option `--crypto-provider`, names the library
that seals, signs, computes digests and draws random numbers for saffui.
`openssl` is the default, and the only name this binary carries. `serve`,
`bootstrap`, `operator grant` and `operator rotate-key` read it, the option
first. Any other name, an empty one included, ends the command with code 2 and
the names it could have been: no library is taken in the place of the one you
named.

It does not choose all of [what goes through the
library](#what-goes-through-the-library): the links a node opens, that to the
database included, and the check of what a security key signs are those of
OpenSSL. Of [what does not](#what-does-not), it chooses only the salt of a
password and the HMAC under HKDF: not the challenges of a security key, nor the
driver of PostgreSQL.

`chronicle verify` and `chronicle export` have no such setting: they check
signatures with OpenSSL.

## What is asked of the library first

Before a command reads its settings, saffui asks the library for answers that
are known in advance:

- the SHA-256, SHA-384 and SHA-512 of a text, an HMAC with each of them and with
  SHA-1, which the codes of an authenticator application need, and a key derived
  by HKDF;
- a text sealed with AES-256-GCM, opened, then refused once one bit of it has
  changed;
- two random draws, which must differ;
- for each algorithm this build signs tokens in, a published signature,
  verified, then refused once one bit of it has changed. In ES256 and EdDSA, it
  also makes a key, signs with it and checks that signature the same way.

A wrong answer, or none, ends the command with code 1:

```text
error: the cryptographic library failed its self-test on ES384 signatures
```

The message names what was answered wrongly: `SHA-2 digests`, `HMAC`, `HKDF`,
`AES-256-GCM`, `random numbers`, or the signatures of one algorithm. Look at the
library this machine loads and at the file `OPENSSL_CONF` names, then run the
command again: it read no setting of saffui, and wrote nothing.

`ML-DSA-87`, which signs the heads of audit chains a second time, is asked for
apart, when a command prepares its signatures: the library makes a key and signs
with it, and that signature is verified, then refused once one bit of it has
changed. The answer holds until the command ends. A library that does not serve
it stops no node. A realm without a key of it has its heads signed once. A realm
that has one is refused a head asked for with both signatures, and an export
that keeps both, or begins a file, ends with code 1, until that key is retired
or `double-signed-heads` is turned off: [leave `--pq-key`
out](audit-export.md#keeping-both-signatures) then, once whoever did it says so.
With such a library, `chronicle verify`, or an export that has to check a head
that is signed twice, gives no verdict and ends with code 6.

## The links a node opens

[What the links of a node offer](features.md#what-the-links-of-a-node-without-hybrid-links-offer),
and what a hybrid key exchange protects, is said with the capabilities, the link
to the database and the proxy included. A `fips-strict` build offers this on the
links to webhooks, signal streams, clients and the mail relay, and on the link
to the database, whose offer an ordinary build leaves to the library:

- AES-256-GCM and AES-128-GCM alone;
- `X25519MLKEM768` first, then `SecP256r1MLKEM768`, where the module gives them,
  then P-256, P-384 and P-521. Without `hybrid-links`, the curves go alone on
  every link but the one to the database.

An end that takes only ChaCha20, or only X25519 by itself, is not reached. Nor
is one, the database apart, whose certificate or an authority above it has a key
that is neither RSA of 2048 bits or more nor on one of these three curves.

## A `fips-strict` build

Built with `fips-strict`, saffui refuses to start unless the FIPS provider of
OpenSSL is loaded. Which certificate covers that provider is that of the module
you install, if you set it as its security policy says. saffui has no
certificate, and does not check that your module has one.

### Building it

```sh
cargo build --release --locked -p saffui --features fips-strict
```

Name the feature on `saffui`, which sets it in the crates that read it: a build
where one of them alone has it stops with an error. So does a build that has the
feature `chacha20` of the crate `crypto` beside it.

### Installing the module

saffui brings no module. Install one that the OpenSSL your binary runs on can
load, as the security policy of that module asks. Work as root: root alone may
write the module, the two files below and the folders they are in, and the
account saffui runs as must be able to read them all.

On each machine, have `openssl` test the module and write its settings. Where
your distribution ships the module with a file of settings, leave this command
out and include that file below:

```sh
openssl fipsinstall -pedantic -module /opt/fips/fips.so -out /etc/saffui/fipsmodule.cnf
```

`-pedantic`, which `openssl` has from 3.2 on, turns on every check of the module
that it knows. Without it several stay off, and a link in TLS 1.2 opens even
where the other end has no extended master secret.

Include what the command wrote, as it is, in a file that activates `fips` and
`base` and no other provider, here `/etc/saffui/openssl.cnf`:

```ini
openssl_conf = library
.include /etc/saffui/fipsmodule.cnf

[library]
providers = activated

[activated]
fips = fips_sect
base = base_sect

[base_sect]
activate = 1
```

`fips_sect` is the section `openssl fipsinstall` writes. Then name this file,
and the folder of the module unless it is the one `openssl version -m` prints:

```sh
export OPENSSL_CONF=/etc/saffui/openssl.cnf
export OPENSSL_MODULES=/opt/fips
```

A service does not read these two lines: set both in its unit, with
`Environment=`. Set them for every command, not for `serve` alone: `migrate`,
`bootstrap`, `realm`, `operator` and `chronicle` ask for the module too.

What these variables name is judged as [any file a variable
names](upgrading.md#what-a-variable-that-names-a-file-must-name): no command
starts when others than its owner may write it. OpenSSL reads `fipsmodule.cnf`
by itself, and saffui judges neither that file nor its folder: keep both for
root alone to write.

### What it refuses

A command opens the library before it reads a setting of its own. Where the
library does not serve, the command writes one line, exits with code 1 and does
nothing else. Only `--help`, `--version` and a command line that cannot be read
ask nothing of the library.

| What the line says after `error:` | What to do |
|---|---|
| `the FIPS provider of OpenSSL cannot be loaded` | Go through the list below. |
| `another provider of OpenSSL is loaded beside the FIPS one` | Take every provider but `fips` and `base` out of the file. |
| `OpenSSL takes a digest, a cipher, a key or its random numbers from something other than a provider` | Take the engines out of the file. |
| `the FIPS provider of OpenSSL does not give SHA-2, AES, RSA, EC and HMAC` | Have the file name the module you installed as `fips`, and take any `default_properties` out of it. |

Two other lines name no setting, `OpenSSL does not keep to its FIPS provider`
and `the cryptographic library failed its self-test`, which ends with [what was
answered wrongly](#what-is-asked-of-the-library-first): look at the OpenSSL and
at the module this command loads.

When the provider cannot be loaded, check in this order that:

1. `OPENSSL_CONF` is set where the command runs, and the file it names includes
   `fipsmodule.cnf`;
2. `OPENSSL_MODULES` names the folder of the module, unless it is the default
   one;
3. the account that runs the command can read `fipsmodule.cnf` and the module;
4. the module is still the file that was tested: what `openssl fipsinstall`
   writes fits that file and no other. If it changed, find out what changed it.
   Only once it is the one you mean to run, run `openssl fipsinstall` again,
   with `OPENSSL_CONF` unset: `openssl` would read the same file, and fail.

The tests of saffui run this build without a module: they show that it refuses,
not that it serves on yours.

### What it does without

- No key in `EdDSA` is made, and no token is signed or verified in it.
- No security key is served, since its challenges would come from the crate
  `rand`: a person who holds only a key cannot sign in. A node says so as it
  starts.
- A module of OpenSSL from before 3.5 has neither ML-KEM nor ML-DSA: no link is
  hybrid, and no head of an audit chain is signed or checked a second time.

### What is not approved

With the module loaded, all that [does not go through the
library](#what-does-not) is still computed outside of the module, and Argon2id
is no approved algorithm wherever it runs. Inside the module, these at least are
not approved either:

- the encryption that seals what saffui stores: its nonce is drawn from the
  library and handed back to it, and OpenSSL does not count as approved an
  encryption in AES-GCM whose nonce comes from outside of its module. OpenSSL
  makes the nonce of a link in TLS 1.3 outside of it too: the security policy of
  the module says when it allows that;
- X25519 by itself: a `fips-strict` build takes it beside ML-KEM alone, in
  `X25519MLKEM768`.

That something is not named here does not mean that it is approved. The security
policy of the module you install says what is, and under which conditions.
