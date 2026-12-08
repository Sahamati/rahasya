# Rahasya interoperability tests

Run this suite from a checkout of Rahasya. It builds the C peer, runs the native and Node.js tests, and runs the Java tests with both peers enabled. It requires Java 27, Node.js 26, CMake, libsodium 1.0.22 or newer, and BoringSSL with ML-KEM-1024 and X-Wing HPKE support. Follow the [C v2 build guide](../c/README-v2.md) to install the native dependencies.

```sh
sh tests/run.sh -DOpenSSL_DIR="$HOME/.local/rahasya-boringssl/lib/cmake/OpenSSL"
```

Additional arguments to the runner go to CMake. For a non-system libsodium installation pass its prefix as `-DCMAKE_PREFIX_PATH=...`. Build output goes under `build/interop`. The Java HTTP tests start a service on an ephemeral loopback port.

| Coverage | Checks |
| --- | --- |
| v1 key agreement | C, Java and Node.js verify the same RFC 7748 shared secret and Rahasya HKDF session key. The native suite also checks legacy C BLAKE2b and invalid peer keys. |
| v2 C ↔ Java | ML-KEM-1024 and X-Wing in both directions. |
| v2 Java ↔ Node.js | ML-KEM-1024 and X-Wing in both directions using the Node package, and classical X25519 from the fixture generator to Java. |
| v2 C ↔ Node.js | ML-KEM-1024 and X-Wing in both directions, classical X25519 from the fixture generator to C, and rejection of modified ciphertext for both sealing suites. |
| Existing regression suites | Java HTTP, v1 deprecation, suite policy and HPKE vectors. C native round trips, tampered ciphertext and empty payloads. |

The Node.js tests exercise the public package API and use an independent fixture generator for classical v2 interoperability. The generator also produces a fixture that the Node package opens locally. The v2 tests exchange ephemeral public keys and encrypted binary fixtures over child-process pipes. Private keys stay with the recipient. [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) · [X-Wing draft](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem)

Module-native tests stay in their normal directories so `ctest` and `./gradlew test` continue to work. Running Gradle on its own skips peers whose executable or script paths were not provided. The standalone runner supplies both and also runs C ↔ Node.js.

Signing tests open Node-provisioned files in Java, C, and Node. They cover compact JWS, detached signature exchange, and refusal to open keys with a mismatched purpose or key ID. The Java tests also exercise the signing HTTP routes through MockMvc.

Set `RAHASYA_TEST_RUST=1` to build the C provider as a shared library and add the Rust crate to the suite. This runs Rust key agreement and envelope tests, exchanges ML-KEM-1024 and X-Wing envelopes with Java and Node, opens classical Node fixtures in Rust, and checks bidirectional signing interoperability with Java and Node. The signing tests use disposable keys in temporary directories. The CI matrix enables Rust and uses dependencies built on each native runner. The dependency sources and versions are recorded in `tests/build-native-deps.sh`.

## Find the tests

| Location | Coverage |
| --- | --- |
| [`tests/java/`](java/) and [`tests/node/`](node/) | Cross-language adapters, fixtures, and assertions |
| [`src/test/java/`](../src/test/java/) | Java service, suite policy, signing, and legacy routes |
| [`c/tests/`](../c/tests/) | Native v2 fixtures and signing. The v1 test is [`c/test.c`](../c/test.c). |
| [`node/test/`](../node/test/) | Node.js package tests |
| [`rust/tests/`](../rust/tests/) | Rust library vectors and interoperability |
| [`tests/container-contract.py`](container-contract.py) | Java and Rust HTTP compatibility |

## Test the service containers

Build the local images using the [Java](../docs/java-library.md#java-image) and [Rust](../rust-service/README.md#build-on-linux-amd64-or-arm64) guides. With Docker, Node.js 26, OpenSSL, jq, curl, and Python 3 installed, run this command from the repository root.

```sh
sh tests/test-container-contract.sh rahasya:local rahasya-rust:local
```

The harness starts both images on loopback ports with disposable signing keys, checks encryption and signing in both directions, and cleans up the containers and key files.
