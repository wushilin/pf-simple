#!/bin/sh
# Builds the Rust library and generates the Swift bindings from it. Run it
# after changing rust/src; the bindings it writes are committed.
set -eu
cd "$(dirname "$0")"
cargo build --release --manifest-path rust/Cargo.toml
out=rust/target/bindings
rm -rf "$out"
mkdir -p "$out"
(cd rust && cargo run --features bindgen --bin uniffi-bindgen -- \
    generate --no-format --language swift --out-dir target/bindings target/release/libpfrelay_ffi.a)
cp "$out/pfrelay_ffi.swift" Sources/PFRelayBindings/
cp "$out/pfrelay_ffiFFI.h" Sources/pfrelay_ffiFFI/include/
