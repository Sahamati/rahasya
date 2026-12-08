# Rahasya for C and C++

Rahasya provides in-process v2 HPKE encryption and signing, plus legacy X25519 key agreement and session-key derivation.

## Download and use the native SDK

Open a version on [GitHub Releases](https://github.com/Sahamati/rahasya/releases) and expand **Assets**. Choose `rahasya-c-linux-amd64.tar.gz` for Linux x86-64 or `rahasya-c-linux-arm64.tar.gz` for Linux AArch64. The matching SDK is also available in **Artifacts** on a successful [GitHub Actions run](https://github.com/Sahamati/rahasya/actions).

Extract the archive. From the consuming CMake project's directory, set `CMAKE_PREFIX_PATH` to the SDK root and its bundled libsodium prefix. Link to `Rahasya::X25519` in your project as shown below.

```sh
sdk=/absolute/path/to/extracted/rahasya-c-linux-amd64
cmake -S . -B build -DCMAKE_PREFIX_PATH="$sdk;$sdk/deps/sodium"
cmake --build build
```

On ARM64, set `sdk` to the extracted ARM64 directory. Make the SDK's `lib/` directory discoverable by the runtime linker. For a local Linux test, include that directory in `LD_LIBRARY_PATH`. See the [v2 guide](README-v2.md#link-and-use) for HPKE calls and the [signing guide](../docs/signing-v2.md#c-and-node-libraries) for ML-DSA-87.

## Build from source on amd64 or ARM64

Use a native host and toolchain for your target architecture. The compiler, libsodium, BoringSSL, and Rahasya library must target the same architecture. CI builds the published SDK separately on Linux amd64 and ARM64. On macOS, build the library and its dependencies for the target Mac architecture.

Follow the [v2 build guide](README-v2.md#compile-and-install) for the full SDK. The following steps build and test the default v1-only library.

Install CMake 3.13 or later, a compiler, and libsodium 1.0.22 or later with its development headers. Run the test script from the repository root.

```sh
sh c/test.sh
```

The script builds `libX25519.a` and runs the CTest suite. The tests check the RFC 7748 shared-secret vector, the Java and Node v1 HKDF output, the existing C BLAKE2b output, and rejection of a low-order public key. The tests print no private keys or session keys.

## Install and link

These commands install a static library, public header, and CMake package into a user-owned prefix. Pass `-DBUILD_SHARED_LIBS=ON` at configure time if you need a shared library.

```sh
cmake -S c -B c/build/install \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
  -DCMAKE_INSTALL_PREFIX="$HOME/.local/rahasya"
cmake --build c/build/install --config Release --target install
```

In the consuming project's `CMakeLists.txt`, find and link the installed target. Set `-DCMAKE_PREFIX_PATH="$HOME/.local/rahasya"` when configuring the consumer. The target supplies the header search path and links libsodium.

```cmake
find_package(Rahasya 0.3 CONFIG REQUIRED)
add_executable(my_app main.c)
target_link_libraries(my_app PRIVATE Rahasya::X25519)
```

For a minimal `main.c` that checks key generation, use:

```c
#include <X25519.h>

int main(void)
{
    struct SerializedKey key;
    if (x25519_generate_key_pair(&key) != 0) {
        return 1;
    }
    /* Distribute only key.publickey. Keep key.privatekey local. */
    sodium_memzero(&key, sizeof key);
    return 0;
}
```

## Choose the matching API

| API | Use |
| --- | --- |
| `x25519_generate_key_pair` | Generate a key pair and return a status code. |
| `x25519_shared_secret` | Compute the raw 32-byte X25519 secret. |
| `x25519_derive_v1_session_key` | Derive the 32-byte Java and Node v1 session key using HKDF-SHA256. Provide the raw private and peer public keys and both decoded 32-byte nonce inputs. |
| `get_shared_secret` | Keep interoperating with existing C peers that derive keys using the legacy salted BLAKE2b format. |

The status-returning functions return `0` on success and `1` on failure. Check the return value before using the output. Outputs are cleared on failure when a buffer is provided. The header is `src/X25519.h`.

Use the v1 derivation only for interoperability with existing v1 systems. For the native hybrid v2 library, see [Rahasya v2 for C](README-v2.md).

## Debug

Build with debug symbols from the repository root and run the native tests with failure output.

```sh
cmake -S c -B c/build/debug -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON
cmake --build c/build/debug
ctest --test-dir c/build/debug --output-on-failure
lldb -- c/build/debug/x25519_test
```

Use `gdb --args` in place of `lldb --` on installations with GDB. For a v2 debug build, use the native v2 CMake configuration with `-DCMAKE_BUILD_TYPE=Debug` and debug the `rahasya_v2_interop` or `rahasya_signing_peer` test executable. For multi-configuration generators, build with `--config Debug`, pass `-C Debug` to CTest, and look in the `Debug/` subdirectory for the executable.
