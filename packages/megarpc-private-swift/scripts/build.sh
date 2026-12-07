#!/bin/sh
# Builds the Rust client (crates/private-mobile) for iOS devices, the iOS simulator and macOS
# (Apple silicon), generates its Swift bindings, and packages MegarpcPrivateFFI.xcframework.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$here/../.." && pwd)
cd "$root"
export IPHONEOS_DEPLOYMENT_TARGET=15.0 MACOSX_DEPLOYMENT_TARGET=12.0
for target in aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin; do
  cargo build --release -p megarpc-private-mobile --lib --target "$target"
done
gen="$here/build/generated"
rm -rf "$gen" && mkdir -p "$gen"
cargo run -q --release -p megarpc-private-mobile --bin uniffi-bindgen -- generate \
  --library "target/aarch64-apple-darwin/release/libmegarpc_private_mobile.dylib" \
  --language swift --out-dir "$gen" --no-format
cp "$gen/megarpc_private_mobile.swift" "$here/Sources/MegarpcPrivate/MegarpcPrivateMobile.swift"
headers="$here/build/headers"
rm -rf "$headers" && mkdir -p "$headers"
cp "$gen/megarpc_private_mobileFFI.h" "$headers/"
cp "$gen/megarpc_private_mobileFFI.modulemap" "$headers/module.modulemap"
rm -rf "$here/MegarpcPrivateFFI.xcframework"
xcodebuild -create-xcframework \
  -library "target/aarch64-apple-ios/release/libmegarpc_private_mobile.a" -headers "$headers" \
  -library "target/aarch64-apple-ios-sim/release/libmegarpc_private_mobile.a" -headers "$headers" \
  -library "target/aarch64-apple-darwin/release/libmegarpc_private_mobile.a" -headers "$headers" \
  -output "$here/MegarpcPrivateFFI.xcframework"
