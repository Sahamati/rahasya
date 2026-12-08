#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
case "$(uname -s):$(uname -m)" in
    Linux:x86_64) arch=amd64 ;;
    Linux:aarch64|Linux:arm64) arch=arm64 ;;
    *) echo 'Build Rust image inputs on a native Linux amd64 or arm64 host.' >&2; exit 1 ;;
esac
native="${RAHASYA_LIB_DIR:-$PWD/build/interop/native}"
output="build/rust-image/$arch"
mkdir -p "$output/lib"
RAHASYA_LIB_DIR="$native" cargo build --locked --release --manifest-path rust-service/Cargo.toml
cp rust-service/target/release/rahasya-service "$output/"
# Upload the actual library under its SONAME so artifact transfer needs no symlinks.
soname=$(objdump -p "$native/libX25519.so" | awk '$1 == "SONAME" { print $2 }')
case "$soname" in
    libX25519.so.*) cp -L "$native/libX25519.so" "$output/lib/$soname" ;;
    *) echo "Unexpected Rahasya native library SONAME" >&2; exit 1 ;;
esac
