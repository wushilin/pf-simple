#!/bin/bash
# Builds PFRelayFFI.xcframework: the Rust library for iPhones, the iPhone
# simulator and the Mac (all arm64). Needs a Mac with Xcode, and Rust
# (https://rustup.rs).
set -euo pipefail
cd "$(dirname "$0")"
export IPHONEOS_DEPLOYMENT_TARGET=15.0 MACOSX_DEPLOYMENT_TARGET=12.0
targets=(aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin)
rustup target add "${targets[@]}"

headers=rust/target/headers
mkdir -p "$headers/pfrelay_ffiFFI"
cp Sources/pfrelay_ffiFFI/include/pfrelay_ffiFFI.h "$headers/pfrelay_ffiFFI/"
cat > "$headers/pfrelay_ffiFFI/module.modulemap" <<'MAP'
module pfrelay_ffiFFI {
    header "pfrelay_ffiFFI.h"
    export *
}
MAP

args=()
for t in "${targets[@]}"; do
    cargo build --release --lib --manifest-path rust/Cargo.toml --target "$t"
    args+=(-library "rust/target/$t/release/libpfrelay_ffi.a" -headers "$headers")
done
rm -rf PFRelayFFI.xcframework
xcodebuild -create-xcframework "${args[@]}" -output PFRelayFFI.xcframework
