#!/bin/sh
# Builds the crypto crate with each pair of features it refuses together, and
# fails unless the build stops on the line that refuses that pair.
# Usage: scripts/check-refused-features.sh
set -eu

cd "$(dirname "$0")/.."
# The AWS-LC that Cargo.lock names, over any found on the machine.
export AWS_LC_SYS_USE_SYSTEM=0

# check_refused <feature> <what the refusal says fips-strict is incompatible with>
check_refused() {
  refusal="error: feature 'fips-strict' is incompatible with $2"
  if said="$(cargo check --color never --locked -p crypto --features "fips-strict,$1" 2>&1)"; then
    echo "error: crypto builds with fips-strict and $1 together" >&2
    exit 1
  fi
  if ! printf '%s\n' "${said}" | grep -Fxq "${refusal}"; then
    printf '%s\n' "${said}" >&2
    echo "error: the build stopped, and not on the refusal of fips-strict with $1" >&2
    exit 1
  fi
}

check_refused chacha20 "the non-FIPS 'chacha20' cipher"
check_refused aws-lc "'aws-lc', which links AWS-LC without its FIPS module"
