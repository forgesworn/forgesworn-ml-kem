#!/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cargo build --manifest-path "$ROOT/wasm/Cargo.toml" --release --target wasm32-unknown-unknown
WASM="$ROOT/wasm/target/wasm32-unknown-unknown/release/forgesworn_ml_kem_wasm.wasm"
ls -lh "$WASM"
mkdir -p "$ROOT/js/src"
python3 - "$WASM" "$ROOT/js/src/wasm-bytes.ts" <<'PY'
import base64, hashlib, sys
wasm_path, out_path = sys.argv[1], sys.argv[2]
data = open(wasm_path, "rb").read()
b64 = base64.b64encode(data).decode("ascii")
sha = hashlib.sha256(data).hexdigest()
with open(out_path, "w") as f:
    f.write(
        f"// Generated from forgesworn_ml_kem_wasm.wasm ({len(data)} bytes, sha256:{sha})\n"
        f"export const ML_KEM_768_WASM_SHA256 = '{sha}'\n"
        f"export const ML_KEM_768_WASM_BASE64 = '{b64}'\n"
    )
print(f"Wrote {out_path} ({len(data)} wasm bytes, {len(b64)} base64 chars, sha256:{sha})")
PY
