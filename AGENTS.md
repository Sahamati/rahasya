# Rahasya

Rahasya is a cryptography project for Account Aggregator integrations. Applications can embed a Rahasya library in process or call a Rahasya REST service. Java runs as a standalone JAR or a Docker container, and Rust is available as a v2 Docker service. The C library is the native implementation of Rahasya. Choose the integration form that fits the application and preserve the wire format across implementations.

## Project map

- `src/main/java/io/yaazhi/forwardsecrecy/` contains the Spring Boot service. `ForwardSecrecyApplication` registers the Bouncy Castle provider. `v2/` implements HPKE envelopes and suite policy. `controller/` exposes the deprecated `/ecc/v1` and `/x25519/v1` endpoints.
- `src/legacyJava/java/` contains the historical embedded ECDH API. Gradle assembles it as a separate Java 8-targeted JAR.
- `src/test/java/io/yaazhi/forwardsecrecy/` contains JUnit 5 tests for the application context, both controller flows, and an RFC 7748 X25519 vector.
- `c/` builds the native Rahasya C/C++ library as a static or shared library, exported as `Rahasya::X25519`. It exposes v1 key agreement via `X25519.h` and v2 HPKE via `RahasyaV2.h` when built with `RAHASYA_BUILD_V2=ON`.
- `node/` is the installable Rahasya Node.js package. It exports v2 HPKE and v1 X25519 key agreement and session-key derivation. `x25519.js` demonstrates the legacy API. `tests/node/` contains package adapters and an independent compatibility fixture generator.
- `rust/` is the Rust crate. It uses the C shared library for v1 key agreement, v2 envelopes, and signing. Its native bindings are private to the crate.
- `rust-service/` wraps the Rust crate with the v2 HTTP API and bundles the native provider in a separate container.
- `tests/` contains the C, Java, Node.js, and Rust interoperability suite and its runner.

## Build and validate

- Java uses the checked-in Gradle 9.9.3 wrapper and a Java 27 toolchain. Use JDK 27 for the build and runtime. Run `./gradlew test` for tests, `./gradlew build` for the full build, or `./gradlew bootRun` to start the service. The local Swagger UI is at `http://localhost:8080/swagger-ui.html`.
- For C, install libsodium 1.0.22 or newer with development headers. Run `sh c/test.sh` for the default native build and tests. Use the [C v2 build guide](c/README-v2.md) for BoringSSL with ML-KEM-1024 and X-Wing HPKE and the full native v2 build.

- On Node.js 26 or newer, run `npm --prefix node test`. Run `npm pack --dry-run` from `node/` to inspect the registry artifact.
- Run `RAHASYA_TEST_RUST=1 sh tests/run.sh` with the native dependency paths described in [the interoperability guide](tests/README.md) to test across all implementations. CI uses native Linux `amd64` and `arm64` runners.

## Compatibility

- Preserve the existing endpoint versions, JSON fields, key encoding, and ciphertext format unless the task explicitly changes the protocol. A local encrypt/decrypt round trip can pass even when interoperability breaks, so use known vectors for protocol changes.
- In v1, the C library provides the Java and Node HKDF-SHA256 session-key derivation and retains a legacy salted BLAKE2b API for older C peers.
- In v2, use ML-KEM-1024 with HKDF-SHA512 and AES-256-GCM for new integrations. Preserve X-Wing for partner compatibility. Standalone X25519 HPKE is decrypt-only and accepts classical v2 envelopes with the matching recipient key. Route v1 ciphertext to its original v1 decrypt implementation.
- Use public test vectors or disposable keys for verification. Keep private keys, shared secrets, and plaintext out of service logs and test reports.

The [v2 signing guide](docs/signing-v2.md) documents the shared wrapped-key format, startup unlock, and the Java, C, and Node signing APIs.
