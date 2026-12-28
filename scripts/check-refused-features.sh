#!/bin/sh
# Builds the crypto crate with two features it refuses together, and fails
# unless the build stops on the line that refuses them.
# Usage: scripts/check-refused-features.sh
set -eu

cd "$(dirname "$0")/.."
refusal="error: feature 'fips-strict' is incompatible with the non-FIPS 'chacha20' cipher"

if said="$(cargo check --color never --locked -p crypto --features fips-strict,chacha20 2>&1)"; then
  echo "error: crypto builds with fips-strict and chacha20 together" >&2
  exit 1
fi
if ! printf '%s\n' "${said}" | grep -Fxq "${refusal}"; then
  printf '%s\n' "${said}" >&2
  echo "error: the build stopped, and not on the refusal of fips-strict with chacha20" >&2
  exit 1
fi
