#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
    echo "Usage: sh tests/package-artifacts.sh <amd64|arm64> <native-deps-directory> <output-directory>" >&2
    exit 1
fi

platform=$1
case "$platform:$(uname -m)" in
    amd64:x86_64|arm64:aarch64|arm64:arm64) ;;
    *) echo "Runner architecture does not match $platform" >&2; exit 1 ;;
esac

deps=$(cd "$2" && pwd)
mkdir -p "$3"
output=$(cd "$3" && pwd)
cd "$(dirname "$0")/.."
repository=$(pwd)
staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT

# Package the exact shared provider built and tested by tests/run.sh.
case $(uname -s) in
    Linux) system=linux; library=libX25519.so ;;
    Darwin) system=macos; library=libX25519.dylib ;;
    *) echo 'Unsupported SDK operating system' >&2; exit 1 ;;
esac
name="rahasya-c-$system-$platform"
cmake --install build/interop/native --config Release --prefix "$staging/$name"
test -f "$staging/$name/lib/$library"
mkdir -p "$staging/$name/deps/sodium/lib"
cp -R "$deps/sodium/include" "$staging/$name/deps/sodium/"
cp "$deps/sodium/lib/libsodium.a" "$staging/$name/deps/sodium/lib/"
test -f "$deps/libsodium-1.0.22/LICENSE"
cp "$deps/libsodium-1.0.22/LICENSE" "$staging/$name/deps/sodium/LICENSE"
cp "$deps/boringssl-src/LICENSE" "$staging/$name"/LICENSE-boringssl
test -f "$staging/$name/include/rahasya/RahasyaV2.h"
test -f "$staging/$name/include/rahasya/RahasyaSigning.h"
tar -C "$staging" -czf "$output/$name.tar.gz" "$name"

# Exercise the relocated SDK without using the original library prefix.
mkdir "$staging/verify"
tar -C "$staging/verify" -xzf "$output/$name.tar.gz"
sdk="$staging/verify/$name"
mkdir -p "$staging/consumer"
cat > "$staging/consumer/CMakeLists.txt" <<'CMAKE'
cmake_minimum_required(VERSION 3.13)
project(rahasya_consumer LANGUAGES C)
find_package(Rahasya 0.3 CONFIG REQUIRED)
add_executable(smoke smoke.c)
target_link_libraries(smoke PRIVATE Rahasya::X25519)
CMAKE
cat > "$staging/consumer/smoke.c" <<'C'
#include <X25519.h>
#include <RahasyaV2.h>
#include <RahasyaSigning.h>

int main(void) {
    struct SerializedKey pair;
    if (x25519_generate_key_pair(&pair) != 0) return 1;
    sodium_memzero(&pair, sizeof pair);
    RahasyaV2Key *key = rahasya_v2_key_generate(RAHASYA_V2_SUITE_MLKEM1024);
    if (!key) return 1;
    rahasya_v2_key_free(key);
    return 0;
}
C
cmake -S "$staging/consumer" -B "$staging/smoke" "-DCMAKE_PREFIX_PATH=$sdk;$sdk/deps/sodium"
cmake --build "$staging/smoke"
"$staging/smoke/smoke"

# Rust and Node are source archives and are identical on both architectures.
if [ "$platform" = amd64 ]; then
    export CARGO_TARGET_DIR="$repository/build/interop/rust"
    export RAHASYA_LIB_DIR="$sdk/lib"
    export LD_LIBRARY_PATH="$RAHASYA_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    cargo package --locked --manifest-path rust/Cargo.toml
    cp "$CARGO_TARGET_DIR"/package/rahasya-*.crate "$output/"
    (cd node && npm pack --pack-destination "$output")
fi
