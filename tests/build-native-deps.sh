#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "Usage: sh tests/build-native-deps.sh <build-directory>" >&2
    exit 1
fi

repository=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$1"
work=$(cd "$1" && pwd)
jobs=$(getconf _NPROCESSORS_ONLN)
sodium_version=1.0.22
sodium_archive="libsodium-$sodium_version.tar.gz"
boring_commit=b7698d190a815bfe1b7af5cbea46606b2968a574

curl --fail --silent --show-error --location --retry 3 --output "$work/$sodium_archive" \
    "https://github.com/jedisct1/libsodium/releases/download/$sodium_version-RELEASE/$sodium_archive"
(
    cd "$work"
    printf '%s  %s\n' adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349 "$sodium_archive" \
        | shasum -a 256 -c -
    tar -xzf "$sodium_archive"
    cd "libsodium-$sodium_version"
    CFLAGS="-O2" ./configure --prefix="$work/sodium" --disable-shared --enable-static --enable-pic
    make -j"$jobs"
    make install
)

git init -q "$work/boringssl-src"
git -C "$work/boringssl-src" fetch --depth 1 https://github.com/google/boringssl.git "$boring_commit"
git -C "$work/boringssl-src" checkout --detach FETCH_HEAD
git -C "$work/boringssl-src" apply "$repository/C-X25519/patches/boringssl-hpke-sha512.patch"
cmake -S "$work/boringssl-src" -B "$work/boringssl-build" \
    -DBUILD_TESTING=OFF -DCMAKE_BUILD_TYPE=Release -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DCMAKE_INSTALL_PREFIX="$work/boringssl" -DCMAKE_INSTALL_LIBDIR=lib
cmake --build "$work/boringssl-build" --parallel "$jobs"
cmake --install "$work/boringssl-build"
