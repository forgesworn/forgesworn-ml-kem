#!/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cargo build --manifest-path "$ROOT/ffi/Cargo.toml" --release
ls -lh "$ROOT/ffi/target/release/"*forgesworn_ml_kem*
