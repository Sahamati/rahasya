# Rahasya v2 native C library

The native Rahasya library implements the same v2 envelope format as the Java service. All suites use single-shot HPKE Base mode and AES-256-GCM. ML-KEM-1024 uses HKDF-SHA512. The compatibility suites use HKDF-SHA256.

| Suite ID | Operations | Raw recipient public key | Encapsulation |
| --- | --- | ---: | ---: |
| `rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2` | Seal and open | 1,568 bytes | 1,568 bytes |
| `rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1` | Seal and open | 1,216 bytes | 1,120 bytes |
| `rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1` | Open only | 32 bytes | 32 bytes |

Choose ML-KEM-1024 for new integrations and X-Wing (ML-KEM-768 + X25519) for hybrid compatibility. Standalone X25519 opens classical v2 HPKE envelopes with the matching recipient key. Route v1 ciphertext to its original v1 implementation. Register permitted suites and trusted public keys in the calling application. The native library leaves HTTP transport, partner policy, recipient key storage, sender authentication and replay prevention to the application. [BoringSSL HPKE API](https://commondatastorage.googleapis.com/chromium-boringssl-docs/hpke.h.html) · [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html)

## Compile and install

To use a prebuilt Linux SDK, select the matching amd64 or ARM64 release archive and follow the [SDK setup instructions](README.md#download-and-use-the-native-sdk). These source build commands run on a host for the target architecture. Build BoringSSL and libsodium for that same architecture.

Install CMake 3.22 or later, a C/C++ toolchain with C++17 support and libsodium 1.0.22 or later with development headers. Build BoringSSL at commit `b7698d190a815bfe1b7af5cbea46606b2968a574` with the [HKDF-SHA512 patch](patches/boringssl-hpke-sha512.patch). The patch exposes `EVP_hpke_hkdf_sha512` through BoringSSL’s existing HPKE HKDF implementation. Run these commands from the Rahasya repository root.

```sh
boring_src="$HOME/src/boringssl"
boring_prefix="$HOME/.local/rahasya-boringssl"
rahasya_prefix="$HOME/.local/rahasya-v2"

git clone https://github.com/google/boringssl.git "$boring_src"
git -C "$boring_src" checkout b7698d190a815bfe1b7af5cbea46606b2968a574
git -C "$boring_src" apply "$PWD/c/patches/boringssl-hpke-sha512.patch"
cmake -S "$boring_src" -B "$boring_src/build-rahasya" \
  -DBUILD_TESTING=OFF -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_INSTALL_PREFIX="$boring_prefix"
cmake --build "$boring_src/build-rahasya" --parallel
cmake --install "$boring_src/build-rahasya"

cmake -S c -B c/build/v2 \
  -DRAHASYA_BUILD_V2=ON -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release \
  -DOpenSSL_DIR="$boring_prefix/lib/cmake/OpenSSL" -DCMAKE_INSTALL_PREFIX="$rahasya_prefix"
cmake --build c/build/v2
ctest --test-dir c/build/v2 --output-on-failure
cmake --install c/build/v2
```

`OpenSSL_DIR` points to BoringSSL’s CMake package, which uses that package name. Use the same BoringSSL provider in the consumer and avoid linking an unprefixed second OpenSSL-compatible provider into the same process. Build with `-DBUILD_SHARED_LIBS=ON` for a shared library. The v1-only build needs only libsodium and remains the default.

## Link and use

For a source build using static BoringSSL, configure your application with `-DCMAKE_PREFIX_PATH="$rahasya_prefix" -DOpenSSL_DIR="$boring_prefix/lib/cmake/OpenSSL"`. Enable both `C` and `CXX` in the consuming CMake project so the linker can resolve the static BoringSSL dependency. Application source can be entirely C.

```cmake
find_package(Rahasya 0.3 CONFIG REQUIRED)
add_executable(my_app main.c)
target_link_libraries(my_app PRIVATE Rahasya::X25519)
```

Recompile existing v2 consumers against the 0.3 headers. `rahasya_v2_key_public` now takes a `kid_capacity` argument. Allocate `RAHASYA_V2_MAX_KID_SIZE` bytes for an identifier buffer that works for every suite. The new ML-KEM-1024 suite uses an 86-character SHA-512 identifier. X-Wing and standalone X25519 retain their 43-character SHA-256 identifiers.

Include `<RahasyaV2.h>` and call:

1. **Recipient provisioning** uses `rahasya_v2_key_generate(RAHASYA_V2_SUITE_MLKEM1024)` to create an in-memory private key handle. Use `rahasya_v2_key_public(key, public_key, sizeof public_key, &public_key_len, kid, sizeof kid)` to export its public bytes and `kid`. The private key remains inside the handle. Call `rahasya_v2_key_free` when finished.
2. **Sender sealing** uses `rahasya_v2_seal` with the authenticated recipient public key, its suite, and a `RahasyaV2Context`. Allocate a `RahasyaV2Envelope` and a ciphertext buffer of at least plaintext length plus `RAHASYA_V2_TAG_SIZE`. The function fills the header, public encapsulation and ciphertext. Plaintext can contain arbitrary bytes, up to 1 MiB.
3. **Recipient opening** uses `rahasya_v2_open` with the original private key handle, the expected context from trusted state, the envelope and the ciphertext. Allocate a plaintext buffer of at least ciphertext length minus `RAHASYA_V2_TAG_SIZE`. The function returns plaintext only after successful authentication.

Check the return status on every call. The status-returning calls return `0` on success and `1` on failure. Key generation returns `NULL` on failure. The current API keeps private key handles in memory and provides no import or persistence across restarts.

## Exchange envelopes with the Java service

Encode public keys, encapsulation and ciphertext as unpadded base64url for JSON. Keep the authentication tag appended to ciphertext. For a C recipient, register its public key with Java using `POST /crypto/v2/keys` with `suite`, `audience`, `publicKey` and a valid `expiresAt`. Verify that Java returns the same `kid`. For a Java recipient, obtain its authenticated descriptor and pass the decoded public key and exact suite ID to C.

| C envelope field | Java JSON field |
| --- | --- |
| `version`, `suite`, `kid` | `header.version`, `header.suite`, `header.kid` |
| `transaction`, `audience`, `purpose` | `header.context.transaction`, `header.context.audience`, `header.context.purpose` |
| `message_id` | `header.messageId` |
| `enc` and `enc_len` | `enc` encoded using exactly `enc_len` bytes |
| Separate ciphertext buffer | `ciphertext` |

When reading JSON into the C envelope, validate lengths before copying and terminate header strings with a NUL. The library binds these fields in the same order and format as Java. When opening with Java, pass the received envelope and expected context to `POST /crypto/v2/decrypt`.

## Run the C and Java interoperability tests

After building C with `BUILD_TESTING=ON`, run the following from the repository root with Java 27. Both toolchains must target the machine running Gradle. When using a multi-config generator, point the variable at the executable in its configuration directory.

```sh
RAHASYA_C_V2_INTEROP="$PWD/c/build/v2/rahasya_v2_interop" \
  ./gradlew test --tests 'io.yaazhi.forwardsecrecy.v2.NativeV2InteropTest' --rerun-tasks
```

The C and Java tests check ML-KEM-1024 and X-Wing in both directions. The [standalone test suite](../tests/README.md) also checks that C and Java can open classical v2 envelopes from the independent Node.js test peer. The native CTest suite checks that classical sealing fails and covers tamper rejection and empty payloads for the two sealing suites.

The v2 build also exports `RahasyaSigning.h` for ML-DSA-87 JWS and detached signatures. See the [wrapped-file signing guide](../docs/signing-v2.md).
