#!/bin/sh
set -eu

cd "$(dirname "$0")"
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build --config Release
(cd build && ctest -C Release --output-on-failure)
