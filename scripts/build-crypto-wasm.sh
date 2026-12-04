#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WRAPPER="$ROOT/crates/kutup-crypto-wasm"
OUT="$ROOT/frontend/wasm/crypto-wasm"

if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "wasm-bindgen CLI is required (install version 0.2.126)" >&2
  exit 1
fi

# Three runtimes from the one crate (docs/plans/crypto-wasm-split.md):
# `crypto` for every app, without OpenPGP; `crypto-mail` (the `mail`
# feature: Mail's OpenPGP), which Mail loads instead of `crypto` and Account
# and Contacts beside it on first use; and `crypto-calendar` (the `calendar`
# feature: OpenPGP, calendars and the time zone database) for the apps that
# need it, which load it instead of `crypto`.
build() {
  local out="$1"
  shift
  mkdir -p "$out"
  RUSTFLAGS='--cfg getrandom_backend="wasm_js"' cargo build \
    --manifest-path "$WRAPPER/Cargo.toml" \
    --profile wasm-release \
    --target wasm32-unknown-unknown \
    "$@"
  wasm-bindgen \
    "$ROOT/target/wasm32-unknown-unknown/wasm-release/kutup_crypto_wasm.wasm" \
    --target web \
    --typescript \
    --remove-name-section \
    --remove-producers-section \
    --out-dir "$out" \
    --out-name kutup_crypto_wasm
}

build "$OUT"
build "$ROOT/frontend/wasm/crypto-mail-wasm" --features mail
build "$ROOT/frontend/wasm/crypto-calendar-wasm" --features calendar
