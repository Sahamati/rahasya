#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
repository=$(pwd)
native_build="$repository/build/interop/native"
node_executable=$(command -v node)
rust_enabled=${RAHASYA_TEST_RUST:-0}
if [ "$rust_enabled" = 1 ]; then
    set -- "$@" -DBUILD_SHARED_LIBS=ON
fi

cmake -S C-X25519 -B "$native_build" "$@" \
    -DBUILD_TESTING=ON -DRAHASYA_BUILD_V2=ON -DCMAKE_BUILD_TYPE=Release
cmake --build "$native_build" --config Release --parallel
(ctest --test-dir "$native_build" -C Release --output-on-failure)

c_peer="$native_build/rahasya_v2_interop"
if [ ! -x "$c_peer" ]; then
    c_peer="$native_build/Release/rahasya_v2_interop"
fi
test -x "$c_peer"
export RAHASYA_C_V2_INTEROP="$c_peer"
signing_peer="${c_peer%/*}/rahasya_signing_peer"
test -x "$signing_peer"
export RAHASYA_C_SIGNING_PEER="$signing_peer"
export RAHASYA_NODE_SIGNING_PEER="$repository/tests/node/signing-peer.cjs"
export RAHASYA_NODE_V2_INTEROP="$repository/tests/node/package-peer.mjs"
export RAHASYA_NODE_EXECUTABLE="$node_executable"

if [ "$rust_enabled" = 1 ]; then
    RAHASYA_LIB_DIR="${c_peer%/*}"
    export RAHASYA_LIB_DIR
    export LD_LIBRARY_PATH="$RAHASYA_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export DYLD_LIBRARY_PATH="$RAHASYA_LIB_DIR${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
    export CARGO_TARGET_DIR="$repository/build/interop/rust"
    cargo test --locked --manifest-path rust/Cargo.toml
    cargo build --locked --manifest-path rust/Cargo.toml --example interop_peer
    export RAHASYA_RUST_V2_INTEROP="$CARGO_TARGET_DIR/debug/examples/interop_peer"
fi

"$node_executable" --test node/test/*.test.mjs
"$node_executable" --test tests/node/*.test.mjs
./gradlew --no-daemon --console=plain test --rerun
