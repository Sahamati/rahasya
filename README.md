# Rahasya 

[![Codacy Badge](https://app.codacy.com/project/badge/Grade/8d51e12ebfff45c1a212af0f38aaa0cc)](https://www.codacy.com/gh/Sahamati/rahasya/dashboard?utm_source=github.com&amp;utm_medium=referral&amp;utm_content=Sahamati/rahasya&amp;utm_campaign=Badge_Grade)

Rahasya provides cryptographic key agreement and encryption for Account Aggregator integrations. Embed the [C/C++ library](c/README.md), the [Node.js package](node/README.md), or the [Rust crate](rust/README.md), or run the Java REST service as a JAR or Docker container. The libraries and service use the same v2 envelope format. See the [native v2 guide](c/README-v2.md) for C/C++ build instructions.

For build, installation, and usage instructions, see the [Java guide](docs/java-library.md), [C and C++ guide](c/README.md), [Node.js guide](node/README.md), [Rust crate guide](rust/README.md), or [Rust service guide](rust-service/README.md).

The [encryption protocol](protocol.md) covers the legacy v1 exchange, the v2 wire format, and suite transitions. The [ReBIT specification change request](request-for-spec-changes.md) compares the current and proposed AA payloads.

__NOTE__: This project is moved from gsasikumar/forwardsecrecy as on 25/08/2021

## Getting Involved / Contributing

To contribute, simply make a pull request and add a brief description of your addition or change. For
more details, check the [contribution guidelines](.github/CONTRIBUTING.md).

## Run the Java service

Install JDK 27 and run the following from the repository root. The Gradle wrapper downloads the pinned Gradle distribution on first use.

```sh
./gradlew build
java -jar build/libs/forwardsecrecy.jar
```

Use `./gradlew test` to run the tests or `./gradlew bootRun` to start the service directly. The [Swagger UI](http://localhost:8080/swagger-ui.html) serves the [OpenAPI 3 document](http://localhost:8080/v3/api-docs).

### Java release artifacts

| JAR | Use |
| --- | --- |
| `forwardsecrecy.jar` | Executable Spring Boot service for Java 27 |
| `rahasya_ecc25519_x25519.jar` | [Embeddable library for legacy Java ECDH integrations](docs/java-library.md) |

Gradle builds both JARs, and GitHub Releases carries both. The legacy library is built from source and uses a separately resolved Bouncy Castle provider.

## Run with Docker

Choose the [Java or Rust container](rust-service/README.md) for the v2 HTTP API, or use the [Rust crate](rust/README.md) to embed Rahasya. The Java image also provides the legacy v1 HTTP endpoints. For tag `v<version>`, the Docker Hub tags are `gsasikumar/forwardsecrecy:<version>` for Java and `gsasikumar/forwardsecrecy:rust-<version>` for Rust.

### Switching runtimes during a security incident

We offer both Java and Rust so operators can move v2 traffic to an unaffected runtime when a zero-day vulnerability is disclosed in one implementation or its runtime. Both services implement the same v2 HTTP API and use the same encryption and signing wire formats. This lets operators switch without changing v2 clients, buying time to assess and patch the affected deployment. An issue in a shared protocol or dependency needs mitigation in every affected deployment.

Configure and test both images before an incident. During a switch, start new encryption sessions with recipient keys issued by the replacement instance. Existing sessions require the original instance's in-memory keys, so restart those sessions if the affected instance must be taken offline. [Rust service configuration](rust-service/README.md)

### Java image

Build the Java application first, then build and run the image.

```sh
./gradlew build
docker build -t rahasya:local .
docker run --rm --read-only --tmpfs /tmp:rw,nosuid,nodev,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 rahasya:local
```

The image uses a digest-pinned, shell-free Chainguard Java 27 runtime on Linux amd64 and ARM64. It runs as UID and GID `65532`. Make mounted runtime secrets readable by that user or group and mount them read-only. Update the pinned digest after validating a newer Java 27 image on both architectures. [Chainguard JRE specifications](https://images.chainguard.dev/directory/image/jre/specifications)

The previously published `gsasikumar/forwardsecrecy:V1.2` image is listed on [Docker Hub](https://hub.docker.com/r/gsasikumar/forwardsecrecy/tags).

## Download packages

Open a version on [GitHub Releases](https://github.com/Sahamati/rahasya/releases) and expand **Assets**. For unreleased builds, open a successful [GitHub Actions run](https://github.com/Sahamati/rahasya/actions) and look under **Artifacts**. For builds run on a fork, open the Actions run on that fork.

| Format | Asset or tag | Architecture |
| --- | --- | --- |
| Java JARs | `forwardsecrecy.jar`, `rahasya_ecc25519_x25519.jar` | Same JARs for amd64 and ARM64 |
| C SDK | `rahasya-c-linux-amd64.tar.gz`, `rahasya-c-linux-arm64.tar.gz` | Choose the matching Linux archive |
| Node.js package | `rahasya-<package-version>.tgz` | Same tarball for amd64 and ARM64 |
| Rust crate | `rahasya-<crate-version>.crate` | Same source package for both architectures. Link the matching C SDK. |
| [Docker Hub images](https://hub.docker.com/r/gsasikumar/forwardsecrecy/tags) | `gsasikumar/forwardsecrecy:<version>`, `gsasikumar/forwardsecrecy:rust-<version>` | Docker selects the Linux amd64 or ARM64 image |

Extract the C SDK for your architecture and set `CMAKE_PREFIX_PATH` to both the extracted SDK root and its `deps/sodium` directory. Link your application to `Rahasya::X25519`. The SDK contains the shared Rahasya library, headers, CMake package files, and libsodium development files. The Rust crate uses the same SDK. Extract the `.crate` for a Cargo path dependency and set `RAHASYA_LIB_DIR` to the SDK's `lib` directory. Install the Node package with `npm install ./rahasya-<version>.tgz`. [C build guide](c/README-v2.md) · [Rust build guide](rust/README.md)

Docker publication runs when a GitHub release is published. Stable tags such as `v2.0.0` must point to a commit on `main`. A marked prerelease uses a suffixed tag such as `v2.0.0-rc.1`, which publishes Docker tag `2.0.0-rc.1`. An existing Docker tag is skipped. Enable immutable tags on Docker Hub for registry-level enforcement. If GitHub immutable releases are enabled, attach the build artifacts to the draft before publishing. [Docker Hub tag immutability](https://docs.docker.com/docker-hub/repos/manage/hub-images/immutable-tags/) · [GitHub immutable releases](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository)

## Migrate from v1

Follow the [v2 migration guide](docs/v2-migration.md) for the rollout order, a two-instance smoke test, and rollback.

All operations under `/ecc/v1` and `/x25519/v1` are deprecated. They remain available for existing partners and emit the [Deprecation HTTP response header](https://www.rfc-editor.org/rfc/rfc9745.html). No removal date has been set.

| v1 operation | v2 migration path |
| --- | --- |
| `GET /generateKey` | Use `POST /crypto/v2/keys` to provision a recipient key. Distribute only its public descriptor. |
| `POST /getSharedKey` | Use the v2 encrypt and decrypt flow. Rahasya derives the shared secret internally. |
| `POST /encrypt` | Use `POST /crypto/v2/encrypt` and send the complete returned envelope to the recipient. |
| `POST /decrypt` | Use `POST /crypto/v2/decrypt` for v2 envelopes. Route existing v1 ciphertext to its original v1 endpoint. |

## Post-quantum encryption v2 pilot

The Java service exposes an opt-in single-shot HPKE API at `/crypto/v2`.
The default suite `rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2` uses standalone ML-KEM-1024 (`0x0042`), HKDF-SHA512 (`0x0003`), and AES-256-GCM (`0x0002`). Java uses Bouncy Castle 1.87. The profile still has pilot status. A CNSA 2.0 compliance claim requires evaluating the actual protocol, cryptographic modules, authentication, and deployment.

The `-pilot-n` suffix identifies the revision of a Rahasya pilot suite. Once the corresponding profile is approved, its production suite ID will omit the pilot suffix. Treat the approved ID as a new suite when migrating. The full suite ID is used to derive `kid` and to construct the envelope's authenticated data. Register recipient descriptors under the approved ID and use the original pilot ID and matching recipient key for any remaining pilot envelopes.

| Suite ID | Raw public key | Encapsulation |
| --- | ---: | ---: |
| `rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2` | 1,568 bytes | 1,568 bytes |
| `rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1` | 1,216 bytes | 1,120 bytes |
| `rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1` | 32 bytes | 32 bytes |

| Setting | What it controls |
| --- | --- |
| `RAHASYA_CRYPTO_V2_ENABLED` | Temporary rollout switch. Set it to `true` to register the v2 routes. With `false` or unset, v2 is disabled even if a token is configured. |
| `RAHASYA_CRYPTO_V2_TOKEN` | Bearer credential for v2 requests. When v2 is enabled, Rahasya requires an independently generated, high-entropy URL-safe token of at least 32 characters at startup. |

Rahasya logs a startup warning when the pilot is enabled. To pause the rollout, set `RAHASYA_CRYPTO_V2_ENABLED=false` and restart. Restarting discards in-memory pilot keys, so finish any outstanding decryptions first if they need those keys. Keep the flag in deployments that rely on v2 until a release explicitly removes the switch, then remove it from the deployment configuration.

Use the token over a trusted channel. It grants pilot operator access to the entire v2 instance. Deploy one instance per trust boundary and distribute recipient descriptors through an authenticated channel before enrolling a peer.

| Endpoint | Request and result |
| --- | --- |
| `GET /crypto/v2/capabilities` | Lists enabled suites, per-suite formats and `decryptOnly` restrictions, and the maximum plaintext size. |
| `POST /crypto/v2/keys` | Send `suite` and `audience` to create a local recipient key. To register a peer’s authenticated descriptor for encryption, also send its `publicKey` and `expiresAt`. Verify the returned `kid` against that descriptor. |
| `GET /crypto/v2/keys/{kid}` | Returns the unexpired public descriptor. |
| `POST /crypto/v2/encrypt` | Send `context` and `plaintext`. The optional `kid` and `suite` constrain selection. Returns `header`, `enc` and `ciphertext`. |
| `POST /crypto/v2/decrypt` | Send `envelope` and `expectedContext`. Returns `plaintext` after verifying the envelope with the local recipient key. |

Both context objects have `transaction`, `audience` and `purpose` string fields. Use opaque identifiers of 1–128 ASCII characters matching `[A-Za-z0-9._-]+`. Obtain the expected values from trusted application state. Keep sensitive metadata out of the header. Binary fields are unpadded base64url. Plaintext is limited to 1 MiB. The ciphertext includes the 16-byte authentication tag. Rahasya derives the GCM nonce internally, with a new encapsulation for every encryption call.

For interoperability, HPKE uses Base mode with the ASCII `info` label `Rahasya/crypto/v2`. The associated data is the ASCII encoding of the decimal `header.version`, `header.suite`, `header.kid`, `header.context.transaction`, `header.context.audience`, `header.context.purpose` and `header.messageId`, in that order, with a single LF between fields and no trailing LF. To compute `kid`, hash the ASCII suite ID, one LF, and the raw public key bytes. Encode the full digest as unpadded base64url. The ML-KEM-1024 suite uses SHA-512 and produces an 86-character `kid`. X-Wing and standalone X25519 retain SHA-256 and produce 43-character identifiers.

The pilot keeps up to 256 keys in memory. Local keys expire after one hour. Imported descriptors must expire within one hour. Restarting the service discards its keys, so route v2 calls to the same instance for the lifetime of a pilot key. This custody model does not establish secure erasure or recipient forward secrecy. Base mode relies on the application for sender authentication and replay prevention. Complete independent interoperability testing of the exact AES suite and a cryptographic review before production rollout. [HPKE](https://www.rfc-editor.org/rfc/rfc9180.html) · [IETF hybrid HPKE draft](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05)

### Partner migration

The default policy permits only the ML-KEM-1024 pilot suite. Provision new ML-KEM-1024 recipient keys and distribute their descriptors before switching peers. Enable the existing X-Wing suite for partners that still use the ML-KEM-768 + X25519 hybrid. Enable standalone X25519 only in a recipient audience's `decrypt` policy. Decryption requires the matching recipient private key. For ciphertext produced by `/ecc/v1` or `/x25519/v1`, use the corresponding v1 decrypt endpoint with the original key and nonce inputs.

The ML-KEM-1024 `pilot-2` suite replaces the earlier unpublished profiles. If you tested them, use the corresponding earlier build and its original recipient key to open those envelopes before switching. Register fresh recipient descriptors with the `pilot-2` suite ID and allow 86 characters for its `kid`.

```yaml
rahasya:
  crypto:
    v2:
      policy:
        defaults:
          encrypt: [rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2]
          decrypt: [rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2]
        partners:
          partner-a:
            encrypt: [rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1]
            decrypt:
              - rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1
              - rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1
```

Partner entries replace both default lists. Omit a list or set it to `[]` to disable that operation for the entry. Use trusted configuration and register the partner's authenticated public key under the matching audience. Encryption uses the first permitted suite with a valid key, preferring the key with the latest expiry within that suite. An explicit `kid` or `suite` still has to satisfy policy. With no matching key, the API returns HTTP 409. An encryption or decryption failure never retries another suite.

Remove standalone X25519 from all existing `encrypt` lists before upgrading. The service rejects that configuration at startup. For future suite migrations, order suites eligible for encryption by preference. To retire one, remove it from `encrypt` and retain it in `decrypt` for the agreed window. The policy uses the recipient audience for both operations. Sender authorization remains the application's responsibility.

The service logs WARN on startup for enabled pilot and classical compatibility profiles. It also warns once per suite and use category per process for non-preferred encryption or decrypt-only use. Warning lines contain the suite and operation category. The current pilot loads policy at startup and stores keys in memory. Retaining decryptability across policy restarts requires durable key custody before production rollout.

Each registry entry pins a suite ID, encoding sizes and HPKE algorithms. A future profile such as HQC needs a provider implementation, a new immutable suite ID and interoperability validation. It can then be rolled out by audience using the same API and envelope fields.

## Interoperability tests

The [standalone test suite](tests/README.md) covers C, Java, Node.js, and Rust. CI runs the suite on native Linux `amd64` and `arm64` runners. Docker releases are configured to publish both architectures under one tag. The Rust crate links against a Rahasya C shared library built for the target architecture.

For ML-DSA-87 JWS and detached signatures, see [v2 signing and Docker setup](docs/signing-v2.md).
