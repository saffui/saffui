#!/bin/sh
# Judges the packages that the crypto crate takes directly for its tests, and not
# what they bring in turn. Fails if its served code takes one too, or if one that
# no other crate needs is in the saffui binary, whatever its features and target.
# Usage: scripts/check-witness-stays-out.sh
set -eu

cd "$(dirname "$0")/.."
# In no binary.
apart="aes-gcm ed25519-dalek hkdf ml-dsa p256 p384 proptest rsa"
# In the binary by its database driver, and by nothing in crypto.
driver="hmac sha2"
# In the served code of crypto too.
shared="crypto tokio"

# The packages in the tree of $1, which has to hold $1 itself.
list_packages() {
  listed="$(cargo tree --color never --locked --target all --prefix none --format '{p}' -p "$@")"
  if ! printf '%s\n' "${listed}" | grep -q "^$1 v"; then
    echo "error: cargo tree does not name $1 in its own tree" >&2
    exit 1
  fi
  printf '%s\n' "${listed}"
}

# Fails if one of the packages $1 is in $2, the tree of $3.
refuse_packages() {
  for package in $1; do
    if printf '%s\n' "$2" | grep -q "^${package} v"; then
      echo "error: ${package}, which only the tests of crypto may take, is in $3" >&2
      exit 1
    fi
  done
}

tested="$(list_packages crypto -e dev --depth 1)"
for package in $(printf '%s\n' "${tested}" | cut -d ' ' -f 1); do
  case " ${apart} ${driver} ${shared} " in
  *" ${package} "*) ;;
  *)
    echo "error: the tests of crypto take ${package}: name it in this script" >&2
    exit 1
    ;;
  esac
done

served="$(list_packages crypto --all-features -e normal,build --depth 1)"
refuse_packages "${apart} ${driver}" "${served}" "the served code of crypto"
shipped="$(list_packages saffui --all-features -e normal,build)"
refuse_packages "${apart}" "${shipped}" "the saffui binary"
