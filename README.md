# Rahasya

[![Codacy Badge](https://app.codacy.com/project/badge/Grade/8d51e12ebfff45c1a212af0f38aaa0cc)](https://www.codacy.com/gh/Sahamati/rahasya/dashboard?utm_source=github.com&amp;utm_medium=referral&amp;utm_content=Sahamati/rahasya&amp;utm_campaign=Badge_Grade)

Rahasya provides encryption and signing for Account Aggregator integrations. Run the Java or Rust HTTP service, or embed the C/C++, Node.js, or Rust library. A separate Java JAR supports existing applications that embed the legacy ECDH API.

[Protocol](#protocol) · [Repository layout](#repository-layout) · [Migration](#migrate-from-v1) · [Downloads](#download-packages) · [Tests](#interoperability-tests) · [Contributing](#contributing)

## Protocol

### Legacy v1

The Financial Information User (FIU) and Financial Information Provider (FIP) exchange public key material and 32-byte nonces through the Account Aggregator (AA). They derive a shared secret using legacy ECDH over Curve25519 or X25519. Rahasya v1 XORs the two nonce inputs and uses the first 20 bytes as the HKDF-SHA256 salt and the last 12 bytes as the AES-256-GCM IV. The ciphertext carries its authentication tag. Reusing the same shared secret and mixed nonce repeats the GCM key and IV. Use the [legacy wire specification](protocol.md#legacy-v1) for existing sessions and the [v2 migration guide](docs/v2-migration.md) for rollout.

### Post-quantum encryption v2 pilot

1. The FIU provisions a recipient key and sends an authenticated descriptor with the FI request. The descriptor carries its suite, key format, audience, public key, and `kid`. The FIU retains the private key.
2. The FIP checks consent and the descriptor, chooses a permitted suite, and seals each FI payload in a single-shot HPKE Base context. Each seal uses a fresh KEM encapsulation. HPKE derives the AES key and nonce internally.
3. The AA relays the envelope intact. It carries `header`, `enc` (the KEM encapsulation), and `ciphertext` with its 16-byte authentication tag. Public keys, encapsulations, ciphertext, and HTTP plaintext fields use unpadded base64url.
4. The FIU derives the expected transaction, audience, and purpose from its trusted state, then opens the envelope with the matching private key. The application authenticates the sender, validates consent, and handles replay.

The HPKE `info` label is `Rahasya/crypto/v2`. The authenticated header binds the version, suite ID, `kid`, transaction, audience, purpose, and message ID. The `kid` is a suite-specific hash of the suite ID and raw public key. The header is visible to relays, so use opaque identifiers. The [wire specification](protocol.md#envelope-and-associated-data) defines exact byte encodings. The AA field mapping is a pilot proposal. [ReBIT change request](request-for-spec-changes.md)

#### Encryption profiles

All v2 encryption profiles use AES-256-GCM. The ordered suite policy defaults to ML-KEM-1024 and can enable compatibility suites per audience.

| Suite ID | KEM | HPKE KDF | `kid` hash | Use |
| --- | --- | --- | --- | --- |
| `rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2` | ML-KEM-1024 | HKDF-SHA512 | SHA-512 | Default pilot |
| `rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1` | X-Wing (ML-KEM-768 + X25519) | HKDF-SHA256 | SHA-256 | Hybrid compatibility pilot |
| `rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1` | DHKEM(X25519, HKDF-SHA256) | HKDF-SHA256 | SHA-256 | Decrypt existing classical v2 envelopes |

The `-pilot-n` suffix identifies a Rahasya pilot revision. An approved production profile will use a separate suite ID without the suffix. Keep each original suite ID and matching key for its existing envelopes because the ID is bound into `kid` and the authenticated header. [Suite registry and wire sizes](protocol.md#suite-registry)

#### Signing and service operation

Use ML-DSA-87 to sign and verify compact JWS or detached signatures. Each purpose has a distinct key. The Java and Rust services use wrapped private key files, with separately mounted unlock secrets, and expose a public JWK set to authorized callers. The surrounding AA integration defines the signed bytes and trusted verification keys. [Signing API and key provisioning](docs/signing-v2.md)

In Java and Rust, enable the encryption pilot with `RAHASYA_CRYPTO_V2_ENABLED=true` and configure a high-entropy bearer token. The services allow up to 256 in-memory recipient keys, expire local keys after one hour, and discard them on restart. The two service guides explain startup and signing configuration. [Java service](docs/java-library.md#configure-and-debug-the-java-service) · [Rust service](rust-service/README.md)

| Encryption operation | HTTP route |
| --- | --- |
| Check enabled suites and payload limits | `GET /crypto/v2/capabilities` |
| Create a recipient key or register a peer descriptor | `POST /crypto/v2/keys` |
| Read an unexpired public descriptor | `GET /crypto/v2/keys/{kid}` |
| Seal plaintext using the application context and optional suite or key selector | `POST /crypto/v2/encrypt` |
| Verify and open the envelope using trusted `expectedContext` | `POST /crypto/v2/decrypt` |

Signing routes under `/crypto/v2` use a separate bearer credential. Use `POST /jws/sign` and `POST /jws/verify` for compact JWS, `POST /detached/sign` and `POST /detached/verify` for detached signatures, and `GET /signing/jwks` for public verification keys.

### Standards and drafts

| Reference | Where Rahasya uses it |
| --- | --- |
| [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) and [IETF post-quantum HPKE draft](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) | HPKE Base mode and the pilot post-quantum and hybrid KEM profiles |
| [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html), [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html), [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648.html) | X25519, HKDF, and Base64 or base64url encodings |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) | ML-KEM, ML-DSA, and AES-GCM |
| [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html), [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html), [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517.html), [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html) | JWS signatures, JWE key wrapping, JWK representation, and JOSE algorithms |
| [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html), [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) | ML-DSA private-key encoding and ML-DSA in JOSE |
| [RFC 9745](https://www.rfc-editor.org/rfc/rfc9745.html) | Deprecation header on legacy Java HTTP routes |

## Repository layout

| Location | Contents and language guide |
| --- | --- |
| [`src/main/java/`](src/main/java/) and [`src/legacyJava/java/`](src/legacyJava/java/) | Spring Boot application and separate legacy embedded JAR. [Java build, run, and debugging](docs/java-library.md) |
| [`c/`](c/) | C/C++ native SDK and its headers. [Build, link, and debug](c/README.md) |
| [`node/`](node/) | In-process Node.js package and signing key CLI. [Build, install, and debug](node/README.md) |
| [`rust/`](rust/) | Embeddable Rust crate backed by the C SDK. [Build, link, and debug](rust/README.md) |
| [`rust-service/`](rust-service/) | Rust v2 HTTP service and Docker image. [Build, run, and debug](rust-service/README.md) |
| [`tests/`](tests/) and [`src/test/java/`](src/test/java/) | Cross-language fixtures, container contract tests, and Java regression tests. [Test guide](tests/README.md) |
| [`docs/`](docs/) and [`protocol.md`](protocol.md) | Migration, signing, Java usage, and wire protocol |
| [`.github/workflows/`](.github/workflows/) | Multi-architecture builds, test runs, and release automation |

## Migrate from v1

Use the [migration guide](docs/v2-migration.md) to plan rollout, run a two-instance smoke test, and prepare rollback. The Java service still exposes deprecated `/ecc/v1` and `/x25519/v1` routes for existing peers. For new exchanges, create or register a recipient with `POST /crypto/v2/keys`, seal with `POST /crypto/v2/encrypt`, and open the complete envelope with `POST /crypto/v2/decrypt`. Route outstanding v1 ciphertext to its original v1 endpoint using its original key and nonce inputs.

### Partner migration

Configure allowed encryption and decryption suites per recipient audience. Partner entries replace both default lists. Encryption uses the first permitted suite with a valid key, prefers the latest expiry within that suite, and returns HTTP 409 when no permitted key matches. An explicit `kid` or suite must satisfy policy. Failures do not trigger fallback to a different suite.

Remove classical standalone X25519 from `encrypt` lists before upgrading. To retire any profile, remove it from encryption and keep it available for decryption for the agreed window. Keep the original private key for outstanding envelopes. [Java policy example](docs/java-library.md#configure-and-debug-the-java-service) · [Rust policy configuration](rust-service/README.md#run-the-rust-image)

## Run with Docker

Use the [Java image](docs/java-library.md#java-image) for both v1 and v2 HTTP routes or the [Rust image](rust-service/README.md) for v2. Both use versioned Docker Hub tags with Linux amd64 and ARM64 variants.

### Switching runtimes during a security incident

The Java and Rust services implement the same v2 API and encryption and signing formats. When a vulnerability affects one implementation or runtime, switch v2 traffic to the unaffected implementation while patching the affected deployment. Apply mitigations for shared components wherever they are used.

Configure and test both images in advance. Issue fresh recipient keys on the replacement instance for new sessions. Existing sessions need the original instance's in-memory keys. Restart those sessions if the affected instance must be taken offline.

## Download packages

Open a version on [GitHub Releases](https://github.com/Sahamati/rahasya/releases) and expand **Assets**. For unreleased builds, open the relevant [GitHub Actions run](https://github.com/Sahamati/rahasya/actions) and look under **Artifacts**. Builds run on a fork publish their artifacts on that fork's Actions run.

| Format | Asset or tag | Architecture |
| --- | --- | --- |
| Java JARs | `forwardsecrecy.jar`, `rahasya_ecc25519_x25519.jar` | Same JARs for amd64 and ARM64 |
| C SDK | `rahasya-c-linux-amd64.tar.gz`, `rahasya-c-linux-arm64.tar.gz` | Choose the matching Linux SDK |
| Node.js package | `rahasya-<package-version>.tgz` | Same tarball for amd64 and ARM64 |
| Rust crate | `rahasya-<crate-version>.crate` | Same source package for both architectures. Link the matching C SDK. |
| [Docker Hub images](https://hub.docker.com/r/gsasikumar/forwardsecrecy/tags) | `gsasikumar/forwardsecrecy:<version>`, `gsasikumar/forwardsecrecy:rust-<version>` | Docker selects the Linux amd64 or ARM64 variant |

The release workflow publishes Docker images when a GitHub release is published. Stable tags must point to a commit on `main`. Prerelease tags such as `v2.0.0-rc.1` carry their suffix through to the image tag. The workflow skips existing image tags. If GitHub immutable releases are enabled, attach the build artifacts to the draft before publishing. [Release workflow](.github/workflows/dockerpublish.yml) · [Docker tag immutability](https://docs.docker.com/docker-hub/repos/manage/hub-images/immutable-tags/) · [GitHub immutable releases](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository)

## Interoperability tests

From the repository root, use JDK 27, Node.js 26, Rust 1.96, CMake and the native dependencies in the [test guide](tests/README.md). On a native Linux amd64 or ARM64 host, the same commands build the pinned native dependencies and run the full suite.

```sh
sh tests/build-native-deps.sh "$PWD/build/native-deps"
RAHASYA_TEST_RUST=1 sh tests/run.sh \
  -DCMAKE_PREFIX_PATH="$PWD/build/native-deps/sodium" \
  -DOpenSSL_DIR="$PWD/build/native-deps/boringssl/lib/cmake/OpenSSL"
```

The suite checks legacy vectors, v2 encryption and signing across Java, C, Node.js, and Rust, and rejection of invalid inputs. CI also runs [HTTP interoperability tests](tests/container-contract.py) against the Java and Rust containers on both Linux architectures. Use the language guides for individual builds and tests.

## Contributing

Open a feature branch and submit a pull request. Describe behavior or wire-format changes and run the relevant language tests. For changes to cryptography, key handling, or envelope encoding, run the cross-language suite with test keys and check both architectures in CI. Get review approval before merging. [Contribution guidelines](.github/CONTRIBUTING.md) · [Contributor project notes](AGENTS.md)
