#!/bin/sh
# Builds the Rust client (crates/private-mobile) for Android (arm64-v8a, x86_64) with the NDK,
# and generates its Kotlin bindings into the library module.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$here/../.." && pwd)
sdk=${ANDROID_HOME:-$HOME/Library/Android/sdk}
ndk=${ANDROID_NDK_HOME:-$(ls -d "$sdk"/ndk/* | sort -V | tail -1)}
host=$(ls "$ndk/toolchains/llvm/prebuilt" | head -1)
tc="$ndk/toolchains/llvm/prebuilt/$host/bin"
api=24
cd "$root"
for pair in aarch64-linux-android:arm64-v8a x86_64-linux-android:x86_64; do
  target=${pair%%:*} abi=${pair##*:}
  triple=$(echo "$target" | tr '-' '_')
  upper=$(echo "$triple" | tr '[:lower:]' '[:upper:]')
  env "CARGO_TARGET_${upper}_LINKER=$tc/$target$api-clang" "CC_$triple=$tc/$target$api-clang" "AR_$triple=$tc/llvm-ar" \
    cargo build --release -p megarpc-private-mobile --lib --target "$target"
  mkdir -p "$here/megarpc-private/src/main/jniLibs/$abi"
  cp "target/$target/release/libmegarpc_private_mobile.so" "$here/megarpc-private/src/main/jniLibs/$abi/"
done
# the bindings are the same on every platform; the host's library still carries UniFFI's metadata
# (release builds for Android are stripped of it)
cargo build --release -p megarpc-private-mobile --lib
host_lib=$(ls target/release/libmegarpc_private_mobile.dylib target/release/libmegarpc_private_mobile.so 2>/dev/null | head -1)
out="$here/megarpc-private/src/main/kotlin"
cargo run -q --release -p megarpc-private-mobile --bin uniffi-bindgen -- generate \
  --library "$host_lib" --language kotlin --out-dir "$out" --no-format
echo "sdk.dir=$sdk" > "$here/local.properties"
