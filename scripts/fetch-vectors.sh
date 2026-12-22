#!/bin/sh
# Download pinned NIST ACVP ML-KEM FIPS 203 vectors and verify SHA-256.
set -eu
cd "$(dirname "$0")/.."
TAG=v1.1.0.44
BASE=https://raw.githubusercontent.com/usnistgov/ACVP-Server/$TAG/gen-val/json-files
mkdir -p conformance/vectors
fetch() {
  dir=$1; want=$2
  mkdir -p "conformance/vectors/$dir"
  out="conformance/vectors/$dir/internalProjection.json"
  [ -f "$out" ] || curl -fsSL "$BASE/$dir/internalProjection.json" -o "$out"
  got=$(shasum -a 256 "$out" | cut -d' ' -f1)
  if [ "$got" != "$want" ]; then echo "HASH MISMATCH $dir: $got" >&2; exit 1; fi
  echo "ok $dir $got"
}
fetch ML-KEM-keyGen-FIPS203 1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713
fetch ML-KEM-encapDecap-FIPS203 42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055
