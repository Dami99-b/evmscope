#!/usr/bin/env bash
# Builds the browser debugger into web/pkg. Needs the wasm32 target and a wasm-bindgen CLI
# whose version matches the wasm-bindgen crate (see crates/evmscope-wasm/Cargo.toml).
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release --target wasm32-unknown-unknown -p evmscope-wasm
wasm-bindgen --target web --no-typescript --out-dir web/pkg \
  target/wasm32-unknown-unknown/release/evmscope_wasm.wasm
if command -v wasm-opt >/dev/null; then
  wasm-opt -Os --enable-bulk-memory --enable-nontrapping-float-to-int \
    web/pkg/evmscope_wasm_bg.wasm -o web/pkg/evmscope_wasm_bg.wasm
fi
ls -l web/pkg
