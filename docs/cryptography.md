# The cryptography of a node

saffui runs on OpenSSL. A binary built with the feature `aws-lc` carries a
second library, AWS-LC, and a deployment chooses which of the two serves its
keys, its tokens and its sealing. This page says what saffui asks of a library
and what is computed elsewhere, then what each choice, and a `fips-strict`
build, changes.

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
- The keys saffui derives from the root key come out of HKDF. Over OpenSSL, its
  steps are written in saffui, on the HMAC of the library. AWS-LC does the whole
  of it.
- The driver of PostgreSQL proves the password of a role by itself, with the
  crates `sha2`, `hmac`, `md-5` and `rand`.
- The challenges of a security key come from the crate `rand`.
- PostgreSQL computes the SHA-256 that chains the events of an audit chain, and
  that of each migration applied.
- The TLS of the links that browsers and clients open ends at the proxy in front
  of a node: nothing on this page is about that proxy or its library.

## Which library serves

`SAFFUI_CRYPTO_PROVIDER`, or the option `--crypto-provider`, names the library
that seals, signs, computes digests and draws random numbers for saffui:
`openssl`, the default, or `aws-lc` where [the binary carries
it](#a-binary-that-carries-aws-lc). `serve`, `bootstrap`, `operator grant`,
`operator rotate-key`, `operator disable-client`, `operator enable-client` and
`operator revoke` read it, the option first. Any other name, an empty one
included, ends the command with code 2 and the names it could have been: no
library is taken in the place of the one you named. What the library you named
refuses is refused: the other is not asked in its place.

It does not choose all of [what goes through the
library](#what-goes-through-the-library): the links a node opens, that to the
database included, and the check of what a security key signs are those of
OpenSSL. Of [what does not](#what-does-not), it chooses only the salt of a
password and HKDF: not the challenges of a security key, nor the driver of
PostgreSQL.

`chronicle verify` and `chronicle export` have no such setting: they check
signatures with OpenSSL.

As it starts, after the line that says where it listens, a node names the
library that serves, that of its links, and what the first leaves to OpenSSL:

```text
cryptography library="aws-lc" version="5.16.0" links="OpenSSL 3.5.4 30 Sep 2025" left_to_openssl=["AES-CBC", "RSA-OAEP", "ML-KEM", "SHAKE", "the concatenation KDF", "the digests of imported passwords", "the key store"]
```

Outside of its links, whose hybrid key exchange takes ML-KEM from OpenSSL,
nothing a node does asks for what this list names. Beside it, OpenSSL reads each
key that AWS-LC makes and tries it before it is given out, and it checks the
modulus of the RSA key of a client.

## A binary that carries AWS-LC

```sh
AWS_LC_SYS_USE_SYSTEM=0 cargo build --release --locked -p saffui --features aws-lc
```

The variable has the build take the AWS-LC that `Cargo.lock` names over one
found on the machine. AWS-LC is linked without its FIPS module: a build that has
`fips-strict` beside the feature stops with an error. Whoever you hand the
binary to is owed the licence of AWS-LC, which its sources hold in the file
`LICENSE`.

Both libraries keep a key, a sealed value and a password in the same form, so
nodes of either serve one database together. To change, install a binary that
carries AWS-LC on every node, then set `SAFFUI_CRYPTO_PROVIDER` on one node at a
time. To go back, name `openssl` the same way. Nothing stored is written again.

What it changes for whoever runs it:

- AWS-LC is in the binary. A flaw in it is corrected by building saffui again
  and installing it, not by an update of your distribution, which corrects
  OpenSSL.
- Each command told to use AWS-LC takes some 30 ms more to start, nearly all of
  it for the first random numbers. A node draws them before it listens.
- Where AWS-LC finds no random numbers, it stops the process at once, and a node
  drops the requests it was answering.
- A key in RSA takes longer to make: some 0.3 s, where OpenSSL takes 0.2 s on
  the same machine. A node makes fewer of them each second, and answers sooner
  that it is busy when many are asked for at once.

## What is asked of the library first

Before a command reads its settings, saffui asks OpenSSL for its name and its
version: another library that stands in for it, or an OpenSSL older than 3.0,
ends the command with code 1. Then it asks for answers that are known in
advance:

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

A command told to use AWS-LC then asks the same of it, before it reaches the
database. An answer that is wrong ends the command with code 1, and so does a
version other than the one saffui was written for, which a build without
`AWS_LC_SYS_USE_SYSTEM=0` may link. Build the binary again then.

```text
error: AWS-LC failed its self-test on ES384 signatures
error: this binary was written for AWS-LC 5.16.0, and carries "5.15.0"
```

`ML-DSA-87`, which signs the heads of audit chains a second time, is asked for
apart, when a command prepares its signatures: the library makes a key and signs
with it, and that signature is verified, then refused once one bit of it has
changed. The answer holds until the command ends. A library that does not serve
it stops no node. AWS-LC serves it beside an OpenSSL that reads the keys it
makes. One older than 3.5 reads none, nor does one whose configuration refuses a
key written as its seed: neither stops a node. An AWS-LC that answers wrongly
ends the command as above. A realm without a key of it has its heads signed
once. A realm that has one is refused a head asked for with both signatures, and
an export that keeps both, or begins a file, ends with code 1, until that key is
retired or `double-signed-heads` is turned off: [leave `--pq-key`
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
| `saffui runs on OpenSSL 3.0 or later, and this process loaded`, then what it loaded | Have the binary load an OpenSSL from 3.0 on. |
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
