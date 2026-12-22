#!/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
NDK=${ANDROID_NDK_HOME:-$HOME/Library/Android/sdk/ndk/27.1.12297006}
BIN="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin"
API=24

CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$BIN/aarch64-linux-android${API}-clang" \
CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
  cargo build --manifest-path "$ROOT/ffi/Cargo.toml" --release --target aarch64-linux-android

CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$BIN/x86_64-linux-android${API}-clang" \
CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
  cargo build --manifest-path "$ROOT/ffi/Cargo.toml" --release --target x86_64-linux-android

for abi in aarch64-linux-android x86_64-linux-android; do
  so="$ROOT/ffi/target/$abi/release/libforgesworn_ml_kem.so"
  echo "=== $abi ($so) ==="
  ls -lh "$so"
  "$BIN/llvm-readobj" -l "$so" | grep -E "Type:|Alignment:" | head -n 12
done
